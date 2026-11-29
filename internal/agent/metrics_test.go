package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"testing"
	"time"

	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
)

func TestCollectLandingPings(t *testing.T) {
	tcp, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcp.Close()
	udp, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	if err := udp.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	replied := make(chan error, 1)
	go func() {
		buf := make([]byte, 1500)
		n, addr, err := udp.ReadFrom(buf)
		if err != nil {
			replied <- err
			return
		}
		if n != 1200 || !bytes.Equal(buf[1:5], []byte{10, 10, 10, 10}) {
			replied <- fmt.Errorf("unexpected QUIC probe of %d bytes", n)
			return
		}
		reply := []byte{0x80, 0, 0, 0, 0, 8}
		reply = append(reply, buf[15:23]...)
		reply = append(reply, 8)
		reply = append(reply, buf[6:14]...)
		reply = append(reply, 0, 0, 0, 1)
		_, err = udp.WriteTo(reply, addr)
		replied <- err
	}()

	config := &proto.ApplyConfig{PingTargets: map[string]string{
		"realm": tcp.Addr().String(), "relay": tcp.Addr().String(), "hy2": udp.LocalAddr().String(), "unreachable": "127.0.0.1:0"},
		PingProtocols: map[string]string{"hy2": proto.PingProtocolQUIC}}
	pings := collectPings(t.Context(), tcp.Addr().String(), config)
	if err := <-replied; err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"panel", "realm", "relay", "hy2"} {
		if latency, ok := pings[key]; !ok || latency < 0 {
			t.Errorf("missing latency for %q: %+v", key, pings)
		}
	}
	if pings["unreachable"] != -1 || pings["realm"] != pings["relay"] {
		t.Fatalf("unexpected failed or shared samples: %+v", pings)
	}
}

func TestProbeHysteria2WithSingbox(t *testing.T) {
	binary := os.Getenv("PULSERELAY_TEST_SINGBOX")
	if binary == "" {
		t.Skip("set PULSERELAY_TEST_SINGBOX to probe a real Hysteria2 listener")
	}
	reservation, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	address := reservation.LocalAddr().(*net.UDPAddr)
	reservation.Close()

	parameters, err := compiler.Generate(db.Hysteria2, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(parameters)
	if err != nil {
		t.Fatal(err)
	}
	singbox, err := compiler.CompileSingbox([]db.Inbound{{ID: "hy2", InboundFields: db.InboundFields{
		Protocol: db.Hysteria2, ListenPort: address.Port, ConfigJSON: raw, Enabled: true,
	}}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSupervisor(SupervisorOptions{StateDir: t.TempDir(), SingboxBin: binary})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	config := proto.ApplyConfig{SingboxConfig: singbox}
	config.Version = proto.ConfigVersion(config)
	if err := s.Apply(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	target := pingEndpoint{address: net.JoinHostPort("127.0.0.1", strconv.Itoa(address.Port)), quic: true}
	if latency := probeLatency(t.Context(), target); latency < 0 {
		t.Fatal("the real Hysteria2 listener did not answer the QUIC probe")
	}
}
