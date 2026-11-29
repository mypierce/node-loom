package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"github.com/shirou/gopsutil/v4/cpu"
	"github.com/shirou/gopsutil/v4/disk"
	"github.com/shirou/gopsutil/v4/host"
	"github.com/shirou/gopsutil/v4/mem"
	psnet "github.com/shirou/gopsutil/v4/net"

	"pulse-relay/internal/proto"
)

type collector struct {
	previous map[string]psnet.IOCountersStat
	sampled  time.Time
}

func (c *collector) network(ctx context.Context) (proto.Metrics, error) {
	counters, err := psnet.IOCountersWithContext(ctx, true)
	if err != nil {
		return proto.Metrics{}, err
	}
	now := time.Now()
	interfaces, err := net.Interfaces()
	if err != nil {
		return proto.Metrics{}, err
	}
	loopback := make(map[string]bool)
	for _, nic := range interfaces {
		loopback[nic.Name] = nic.Flags&net.FlagLoopback != 0
	}
	next := make(map[string]psnet.IOCountersStat, len(counters))
	var sample proto.Metrics
	var received, sent uint64
	for _, counter := range counters {
		if loopback[counter.Name] {
			continue
		}
		next[counter.Name] = counter
		sample.RXTotal += counter.BytesRecv
		sample.TXTotal += counter.BytesSent
		if prev, ok := c.previous[counter.Name]; ok {
			if counter.BytesRecv >= prev.BytesRecv {
				received += counter.BytesRecv - prev.BytesRecv
			}
			if counter.BytesSent >= prev.BytesSent {
				sent += counter.BytesSent - prev.BytesSent
			}
		}
	}
	if elapsed := now.Sub(c.sampled).Seconds(); !c.sampled.IsZero() && elapsed > 0 {
		sample.RXBPS = uint64(float64(received) / elapsed)
		sample.TXBPS = uint64(float64(sent) / elapsed)
	}
	c.previous, c.sampled = next, now
	return sample, nil
}

func (c *collector) collect(ctx context.Context, panel string, config *proto.ApplyConfig) (proto.Metrics, error) {
	result, err := c.network(ctx)
	if err != nil {
		return proto.Metrics{}, fmt.Errorf("network counters: %w", err)
	}
	cpus, err := cpu.PercentWithContext(ctx, 0, false)
	if err != nil {
		return proto.Metrics{}, fmt.Errorf("CPU usage: %w", err)
	}
	if len(cpus) == 0 {
		return proto.Metrics{}, errors.New("CPU usage returned no samples")
	}
	result.CPUPct = max(0, min(100, cpus[0]))
	memory, err := mem.VirtualMemoryWithContext(ctx)
	if err != nil {
		return proto.Metrics{}, fmt.Errorf("memory: %w", err)
	}
	result.MemUsed, result.MemTotal = memory.Used, memory.Total
	usage, err := disk.UsageWithContext(ctx, "/")
	if err != nil {
		return proto.Metrics{}, fmt.Errorf("disk usage: %w", err)
	}
	result.DiskUsed, result.DiskTotal = usage.Used, usage.Total
	if result.UptimeSec, err = host.UptimeWithContext(ctx); err != nil {
		return proto.Metrics{}, fmt.Errorf("uptime: %w", err)
	}

	tcpCtx, cancel := context.WithTimeout(ctx, time.Second)
	connections, err := psnet.ConnectionsWithContext(tcpCtx, "tcp")
	cancel()
	if err != nil {
		slog.Debug("collect TCP connections", "error", err)
	}
	for _, connection := range connections {
		if connection.Status != "LISTEN" {
			result.TCPConns++
		}
	}

	result.Pings = collectPings(ctx, panel, config)
	if config != nil {
		result.PingVersion = config.Version
	}
	return result, nil
}

type pingEndpoint struct {
	address string
	quic    bool
}

type pingJob struct {
	endpoint pingEndpoint
	keys     []string
	latency  float64
}

func collectPings(ctx context.Context, panel string, config *proto.ApplyConfig) map[string]float64 {
	jobs := []pingJob{{endpoint: pingEndpoint{address: panel}, keys: []string{"panel"}}}
	index := map[pingEndpoint]int{jobs[0].endpoint: 0}
	if config != nil {
		for key, address := range config.PingTargets {
			endpoint := pingEndpoint{address: address, quic: config.PingProtocols[key] == proto.PingProtocolQUIC}
			i, ok := index[endpoint]
			if !ok {
				i = len(jobs)
				index[endpoint] = i
				jobs = append(jobs, pingJob{endpoint: endpoint})
			}
			jobs[i].keys = append(jobs[i].keys, key)
		}
	}

	work := make(chan *pingJob, len(jobs))
	for i := range jobs {
		work <- &jobs[i]
	}
	close(work)
	var workers sync.WaitGroup
	for range min(16, len(jobs)) {
		workers.Go(func() {
			for job := range work {
				job.latency = probeLatency(ctx, job.endpoint)
			}
		})
	}
	workers.Wait()

	pings := make(map[string]float64)
	for _, job := range jobs {
		for _, key := range job.keys {
			if key != "panel" || job.latency >= 0 {
				pings[key] = job.latency
			}
		}
	}
	return pings
}

func probeLatency(ctx context.Context, target pingEndpoint) float64 {
	if ctx.Err() != nil {
		return -1
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	network := "tcp"
	if target.quic {
		network = "udp"
	}
	dialer := net.Dialer{}
	started := time.Now()
	conn, err := dialer.DialContext(ctx, network, target.address)
	if err != nil {
		return -1
	}
	defer conn.Close()
	if target.quic && !probeQUIC(ctx, conn) {
		return -1
	}
	return float64(time.Since(started).Microseconds()) / 1000
}

// An unsupported version elicits a small QUIC Version Negotiation reply
// without completing a TLS handshake or using the proxy's credentials.
func probeQUIC(ctx context.Context, conn net.Conn) bool {
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var initial [1200]byte
	copy(initial[:], []byte{0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 8})
	initial[14] = 8
	destination, source := initial[6:14], initial[15:23]
	rand.Read(destination)
	rand.Read(source)
	if _, err := conn.Write(initial[:]); err != nil {
		return false
	}

	var reply [1500]byte
	for {
		n, err := conn.Read(reply[:])
		if err != nil {
			return false
		}
		if n >= 27 && (n-23)%4 == 0 && reply[0]&0x80 != 0 &&
			bytes.Equal(reply[1:5], []byte{0, 0, 0, 0}) &&
			reply[5] == 8 && bytes.Equal(reply[6:14], source) &&
			reply[14] == 8 && bytes.Equal(reply[15:23], destination) {
			return true
		}
	}
}
