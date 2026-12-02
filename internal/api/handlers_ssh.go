package api

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
	"pulse-relay/internal/sshconsole"
	"pulse-relay/web"
)

type sshPending struct {
	nodeID string
	ready  chan *websocket.Conn
	done   <-chan struct{}
}

type sshBridge struct {
	mu      sync.Mutex
	pending map[string]sshPending
	slots   chan struct{}
}

var sshBrowserUpgrader = websocket.Upgrader{
	HandshakeTimeout: 5 * time.Second,
	CheckOrigin: func(r *http.Request) bool {
		origin := r.Header.Values("Origin")
		expected, ok := panelOrigin("https://" + r.Host)
		return ok && len(origin) == 1 && strings.EqualFold(origin[0], expected)
	},
}

func (s *server) consolePage(direct bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		origin, ok := panelOrigin("https://" + r.Host)
		if !ok {
			writeError(w, http.StatusBadRequest, "invalid console origin")
			return
		}
		node, err := s.store.Node(r.Context(), r.PathValue("id"))
		if err != nil {
			handleDBError(w, err)
			return
		}
		web.Console(w, r, node.Name, direct, "wss://"+strings.TrimPrefix(origin, "https://"))
	}
}

func (s *server) browserConsole(direct bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		s.openBrowserConsole(w, r, direct)
	}
}

func (s *server) openBrowserConsole(w http.ResponseWriter, r *http.Request, direct bool) {
	nodeID := r.PathValue("id")
	if _, err := s.store.Node(r.Context(), nodeID); err != nil {
		handleDBError(w, err)
		return
	}
	select {
	case s.ssh.slots <- struct{}{}:
		defer func() { <-s.ssh.slots }()
	default:
		writeError(w, http.StatusTooManyRequests, "too many SSH sessions")
		return
	}
	browser, err := sshBrowserUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer browser.Close()
	browser.SetReadLimit(proto.SSHFrameLimit)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	requestID := db.NewToken()
	pending := sshPending{nodeID: nodeID, ready: make(chan *websocket.Conn), done: ctx.Done()}
	s.ssh.mu.Lock()
	s.ssh.pending[requestID] = pending
	s.ssh.mu.Unlock()
	defer func() {
		s.ssh.mu.Lock()
		delete(s.ssh.pending, requestID)
		s.ssh.mu.Unlock()
	}()
	kind, label := proto.TypeOpenSSH, "SSH 终端"
	if direct {
		kind, label = proto.TypeOpenTerminal, "在线终端"
	}
	if s.hub == nil || !s.hub.RequestConsole(nodeID, kind, proto.OpenConsole{ID: requestID}) {
		sendSSHError(browser, "探针离线、忙碌，或尚未启用"+label)
		return
	}

	wait := time.NewTimer(10 * time.Second)
	defer wait.Stop()
	select {
	case <-ctx.Done():
	case <-wait.C:
		sendSSHError(browser, "等待探针连接"+label+"超时")
	case agent := <-pending.ready:
		defer agent.Close()
		s.serveConsole(ctx, r, browser, agent, direct)
	}
}

func (s *server) agentSSH(w http.ResponseWriter, r *http.Request) {
	node, ok := s.agentNode(w, r)
	if !ok {
		return
	}
	requestID := r.Header.Get(proto.SSHRequestHeader)
	s.ssh.mu.Lock()
	pending, found := s.ssh.pending[requestID]
	if found && pending.nodeID == node.ID {
		delete(s.ssh.pending, requestID)
	} else {
		found = false
	}
	s.ssh.mu.Unlock()
	if !found {
		writeError(w, http.StatusNotFound, "SSH request is no longer available")
		return
	}
	conn, err := agentUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(proto.SSHFrameLimit)
	select {
	case <-pending.done:
		return
	case pending.ready <- conn:
	}
	<-pending.done
}

func sendSSHError(conn *websocket.Conn, message string) {
	_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = conn.WriteJSON(proto.SSHFrame{Type: "error", Message: message})
}

func (s *server) serveConsole(ctx context.Context, r *http.Request, browser, agent *websocket.Conn, direct bool) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(ctx, func() {
		browser.Close()
		agent.Close()
	})
	defer stop()
	_ = agent.SetReadDeadline(time.Now().Add(8 * time.Second))
	var ready proto.SSHFrame
	if err := agent.ReadJSON(&ready); err != nil {
		sendSSHError(browser, "探针未能建立终端连接")
		return
	}
	if ready.Type != "ready" {
		if ready.Type == "error" && len(ready.Message) <= 200 {
			sendSSHError(browser, ready.Message)
		} else {
			sendSSHError(browser, "探针返回了无效的终端通道状态")
		}
		return
	}
	_ = agent.SetReadDeadline(time.Time{})
	go s.watchSSH(ctx, cancel, r, browser, agent)
	if direct {
		slog.Info("opened online terminal tunnel", "node_id", r.PathValue("id"))
		go relayTerminal(browser, agent, cancel)
		relayTerminal(agent, browser, cancel)
		return
	}
	_ = sshconsole.Run(ctx, browser, sshconsole.NewStream(agent))
}

func relayTerminal(from, to *websocket.Conn, cancel context.CancelFunc) {
	defer cancel()
	for {
		kind, data, err := from.ReadMessage()
		if err != nil || to.SetWriteDeadline(time.Now().Add(10*time.Second)) != nil || to.WriteMessage(kind, data) != nil {
			return
		}
	}
}

func (s *server) watchSSH(ctx context.Context, cancel context.CancelFunc, r *http.Request, browser, agent *websocket.Conn) {
	defer cancel()
	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if s.sessionToken(r) == "" {
				return
			}
			deadline := time.Now().Add(5 * time.Second)
			if browser.WriteControl(websocket.PingMessage, nil, deadline) != nil ||
				agent.WriteControl(websocket.PingMessage, nil, deadline) != nil {
				return
			}
		}
	}
}
