package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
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

func (c *collector) collect(ctx context.Context, panel string) (proto.Metrics, error) {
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

	result.Pings = make(map[string]float64)
	dialer := net.Dialer{Timeout: time.Second}
	started := time.Now()
	if conn, err := dialer.DialContext(ctx, "tcp", panel); err == nil {
		result.Pings["panel"] = float64(time.Since(started).Microseconds()) / 1000
		conn.Close()
	}
	return result, nil
}
