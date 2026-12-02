package agent

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/gorilla/websocket"
	"pulse-relay/internal/proto"
	"pulse-relay/internal/sshconsole"
)

type consoleAccess struct {
	endpoint string
	token    string
	port     int
	local    *localTerminal
	slots    chan struct{}
}

func (a consoleAccess) open(ctx context.Context, id string, direct bool) {
	if id == "" || len(id) > 128 || (direct && a.local == nil) || (!direct && a.port == 0) {
		return
	}
	select {
	case a.slots <- struct{}{}:
		go func() {
			defer func() { <-a.slots }()
			a.serve(ctx, id, direct)
		}()
	default:
	}
}

func (a consoleAccess) serve(ctx context.Context, id string, direct bool) {
	endpoint, err := url.Parse(a.endpoint)
	if err != nil || endpoint.Scheme != "wss" {
		return
	}
	endpoint.Path, endpoint.RawPath = proto.AgentSSHPath, ""
	dialer := websocket.Dialer{Proxy: http.ProxyFromEnvironment, HandshakeTimeout: 5 * time.Second}
	conn, response, err := dialer.DialContext(ctx, endpoint.String(), http.Header{
		"Authorization":        {"Bearer " + a.token},
		proto.SSHRequestHeader: {id},
	})
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadLimit(proto.SSHFrameLimit)
	if direct {
		a.local.serve(ctx, conn)
		return
	}
	port := strconv.Itoa(a.port)
	tcpDialer := net.Dialer{Timeout: 3 * time.Second}
	tcp, err := tcpDialer.DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
	if err != nil {
		tcp, err = tcpDialer.DialContext(ctx, "tcp", net.JoinHostPort("::1", port))
		if err != nil {
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_ = conn.WriteJSON(proto.SSHFrame{Type: "error", Message: "探针无法连接本机 SSH 服务，端口 " + port})
			return
		}
	}
	defer tcp.Close()
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil ||
		conn.WriteJSON(proto.SSHFrame{Type: "ready"}) != nil {
		return
	}
	stream := sshconsole.NewStream(conn)
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(tcp, stream)
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(stream, tcp)
		done <- struct{}{}
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
}
