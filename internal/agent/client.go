package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/proto"
	"pulse-relay/internal/version"
)

const (
	initialBackoff        = time.Second
	maxBackoff            = 30 * time.Second
	publicIPv6RouteTarget = "[2606:4700:4700::1111]:443"
)

func Run(ctx context.Context, server, token, name string, allowInsecure bool, sshPort int, terminalUser string, options SupervisorOptions) error {
	endpoint, panel, err := agentEndpoint(server)
	if err != nil {
		return err
	}
	if !allowInsecure && !strings.HasPrefix(endpoint, "wss://") {
		return errors.New("--server must use HTTPS or WSS (use --allow-insecure only on a trusted local network)")
	}
	if strings.TrimSpace(token) == "" {
		return errors.New("--token is required")
	}
	if sshPort < 0 || sshPort > 65535 {
		return errors.New("--ssh-port must be between 0 and 65535")
	}
	var terminal consoleAccess
	if strings.HasPrefix(endpoint, "wss://") {
		terminal = consoleAccess{endpoint: endpoint, token: token, port: sshPort, slots: make(chan struct{}, 4)}
		if terminalUser = strings.TrimSpace(terminalUser); terminalUser != "" {
			settings, err := configureLocalTerminal(terminalUser)
			if err != nil {
				slog.Warn("online terminal disabled", "error", err)
			} else {
				terminal.local = settings
			}
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		name, _ = os.Hostname()
		if name == "" {
			name = "nodeloom-agent"
		}
	}
	supervisor, err := NewSupervisor(options)
	if err != nil {
		return err
	}
	defer func() {
		if err := supervisor.Close(); err != nil {
			slog.Error("close process supervisor", "error", err)
		}
	}()

	backoff := initialBackoff
	var samples collector
	for ctx.Err() == nil {
		healthy, err := connect(ctx, endpoint, panel, token, name, &samples, supervisor, terminal)
		if ctx.Err() != nil {
			break
		}
		if healthy {
			backoff = initialBackoff
		}
		wait := backoff - rand.N(backoff/4)
		slog.Warn("agent disconnected", "error", err, "retry_in", wait)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(wait):
		}
		backoff = min(backoff*2, maxBackoff)
	}
	return nil
}

func agentEndpoint(server string) (string, string, error) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", "", errors.New("--server is required")
	}
	if !strings.Contains(server, "://") {
		server = "wss://" + server
	}
	endpoint, err := url.Parse(server)
	if err != nil || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.Fragment != "" || endpoint.RawQuery != "" || endpoint.ForceQuery {
		return "", "", errors.New("--server must be a valid panel URL")
	}
	switch endpoint.Scheme {
	case "http", "ws":
		endpoint.Scheme = "ws"
	case "https", "wss":
		endpoint.Scheme = "wss"
	default:
		return "", "", errors.New("--server must use http, https, ws, or wss")
	}
	if endpoint.Path != "" && endpoint.Path != "/" && endpoint.Path != proto.AgentPath {
		return "", "", fmt.Errorf("--server must point to the panel root or %s", proto.AgentPath)
	}
	endpoint.Path, endpoint.RawPath = proto.AgentPath, ""
	port := endpoint.Port()
	if port == "" {
		port = "80"
		if endpoint.Scheme == "wss" {
			port = "443"
		}
	}
	return endpoint.String(), net.JoinHostPort(endpoint.Hostname(), port), nil
}

func connect(ctx context.Context, endpoint, panel, token, name string, samples *collector, supervisor *Supervisor, terminal consoleAccess) (bool, error) {
	headers := http.Header{"Authorization": {"Bearer " + token}}
	dialer := websocket.Dialer{Proxy: http.ProxyFromEnvironment, HandshakeTimeout: 5 * time.Second}
	conn, response, err := dialer.DialContext(ctx, endpoint, headers)
	if err != nil {
		if response != nil {
			response.Body.Close()
			return false, fmt.Errorf("WebSocket handshake: %s", response.Status)
		}
		return false, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	ipv4, ipv6 := publicAddresses()
	registration := proto.Register{
		Hostname: name, OS: runtime.GOOS, Arch: runtime.GOARCH,
		IPv4: ipv4, IPv6: ipv6, LocalIPv4: localIPv4Address(),
		AgentVersion:      version.Current(),
		AgentSHA256:       currentExecutableSHA256(),
		SecureUpdates:     strings.HasPrefix(endpoint, "wss://"),
		SSHAvailable:      terminal.port > 0,
		TerminalAvailable: terminal.local != nil,
	}
	if err := writeMessage(conn, proto.Message[proto.Register]{Type: proto.TypeRegister, Data: registration}); err != nil {
		return false, err
	}
	slog.Info("agent connected", "server", endpoint, "name", name)
	readCtx, cancelRead := context.WithCancel(ctx)
	readErr := make(chan error, 1)
	acks := make(chan proto.ApplyAck)
	readDone := make(chan struct{})
	var updateError atomic.Pointer[string]
	go func() {
		defer close(readDone)
		readErr <- readConfigs(readCtx, endpoint, conn, supervisor, acks, &updateError, terminal)
	}()
	defer func() {
		cancelRead()
		conn.Close()
		<-readDone
	}()

	connectedAt := time.Now()
	ticker := time.NewTicker(proto.MetricsInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, ctx.Err()
		case err := <-readErr:
			return time.Since(connectedAt) >= proto.AgentTimeout, err
		case ack := <-acks:
			if err := writeMessage(conn, proto.Message[proto.ApplyAck]{Type: proto.TypeApplyAck, Data: ack}); err != nil {
				return time.Since(connectedAt) >= proto.AgentTimeout, err
			}
		case <-ticker.C:
			sampleCtx, cancel := context.WithTimeout(ctx, proto.MetricsInterval)
			metrics, err := samples.collect(sampleCtx, panel, supervisor.pings.Load())
			cancel()
			if err != nil {
				slog.Warn("collect metrics", "error", err)
				continue
			}
			if message := updateError.Load(); message != nil {
				metrics.AgentUpdateError = *message
			}
			if err := writeMessage(conn, proto.Message[proto.Metrics]{Type: proto.TypeMetrics, Data: metrics}); err != nil {
				return time.Since(connectedAt) >= proto.AgentTimeout, err
			}
		}
	}
}

func readConfigs(ctx context.Context, endpoint string, conn *websocket.Conn, supervisor *Supervisor, acks chan<- proto.ApplyAck,
	updateError *atomic.Pointer[string], terminal consoleAccess) error {
	for ctx.Err() == nil {
		var message proto.Message[json.RawMessage]
		if err := conn.ReadJSON(&message); err != nil {
			return err
		}
		switch message.Type {
		case proto.TypeApplyConfig:
			var config proto.ApplyConfig
			if err := json.Unmarshal(message.Data, &config); err != nil {
				return fmt.Errorf("decode apply_config: %w", err)
			}
			if config.Version == "" {
				return errors.New("apply_config requires a version")
			}
			ack := proto.ApplyAck{Version: config.Version, Success: true}
			if err := supervisor.Apply(ctx, config); err != nil {
				ack.Success, ack.Error = false, err.Error()
			}
			select {
			case acks <- ack:
			case <-ctx.Done():
				return ctx.Err()
			}
		case proto.TypeUpdateAgent:
			if runtime.GOOS != "linux" {
				continue
			}
			var update proto.UpdateAgent
			if err := json.Unmarshal(message.Data, &update); err != nil {
				slog.Warn("decode update_agent", "error", err)
				continue
			}
			if err := applyAgentUpdate(ctx, endpoint, update, conn, supervisor); err != nil {
				slog.Error("agent self-update failed", "version", update.Version, "error", err)
				message := err.Error()
				updateError.Store(&message)
			}
		case proto.TypeOpenSSH, proto.TypeOpenTerminal:
			var open proto.OpenConsole
			if err := json.Unmarshal(message.Data, &open); err == nil {
				terminal.open(ctx, open.ID, message.Type == proto.TypeOpenTerminal)
			}
		}
	}
	return ctx.Err()
}

func writeMessage[T any](conn *websocket.Conn, message proto.Message[T]) error {
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return err
	}
	return conn.WriteJSON(message)
}

func publicAddresses() (ipv4, ipv6 string) {
	// Let the kernel choose a source address for an Internet route. Connecting
	// a UDP socket without writing to it doesn't send a probe to the target.
	source := routeSourceAddress("udp6", publicIPv6RouteTarget)
	addresses, _ := net.InterfaceAddrs()
	return selectPublicAddresses(addresses, source)
}

func selectPublicAddresses(addresses []net.Addr, preferredIPv6 netip.Addr) (ipv4, ipv6 string) {
	if preferredIPv6.Is6() && preferredIPv6.IsGlobalUnicast() && !preferredIPv6.IsPrivate() {
		ipv6 = preferredIPv6.String()
	}
	carrierNAT := netip.MustParsePrefix("100.64.0.0/10")
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if !ip.IsGlobalUnicast() || ip.IsPrivate() || carrierNAT.Contains(ip) {
			continue
		}
		if ip.Is4() && ipv4 == "" {
			ipv4 = ip.String()
		}
		if ip.Is6() && ipv6 == "" {
			ipv6 = ip.String()
		}
	}
	return ipv4, ipv6
}

func localIPv4Address() string {
	if ip := routeSourceAddress("udp4", "1.1.1.1:80"); ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() {
		return ip.String()
	}
	addresses, _ := net.InterfaceAddrs()
	for _, address := range addresses {
		prefix, err := netip.ParsePrefix(address.String())
		if err != nil {
			continue
		}
		ip := prefix.Addr().Unmap()
		if ip.Is4() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsUnspecified() {
			return ip.String()
		}
	}
	return ""
}

func routeSourceAddress(network, destination string) netip.Addr {
	conn, err := net.Dial(network, destination)
	if err != nil {
		return netip.Addr{}
	}
	defer conn.Close()
	if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
		return addr.AddrPort().Addr().Unmap()
	}
	return netip.Addr{}
}
