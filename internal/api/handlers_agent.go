package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
)

var agentUpgrader = websocket.Upgrader{HandshakeTimeout: 5 * time.Second}

func (s *server) agent(w http.ResponseWriter, r *http.Request) {
	auth := strings.Fields(r.Header.Get("Authorization"))
	if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") {
		writeError(w, http.StatusUnauthorized, "node token required")
		return
	}
	node, err := s.store.NodeByToken(r.Context(), auth[1])
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid node token")
		return
	}
	if err != nil {
		handleDBError(w, err)
		return
	}
	conn, err := agentUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(r.Context(), func() { conn.Close() })
	defer stop()
	conn.SetReadLimit(64 << 10)
	if err := conn.SetReadDeadline(time.Now().Add(proto.AgentTimeout)); err != nil {
		return
	}

	var message proto.Message[*proto.Register]
	if err := conn.ReadJSON(&message); err != nil {
		return
	}
	report := message.Data
	if message.Type != proto.TypeRegister || report == nil || strings.TrimSpace(report.Hostname) == "" ||
		strings.TrimSpace(report.Arch) == "" || strings.TrimSpace(report.OS) == "" {
		closeAgent(conn, websocket.ClosePolicyViolation, "register must be the first message")
		return
	}
	changes, err := s.registerAgent(r.Context(), node, conn, *report)
	if changes == nil {
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			slog.Error("register agent", "node_id", node.ID, "error", err)
		}
		closeAgent(conn, websocket.ClosePolicyViolation, "registration failed")
		return
	}
	defer s.hub.Detach(node.ID, conn)
	pushCtx, cancelPush := context.WithCancel(r.Context())
	pushDone := make(chan struct{})
	go func() {
		defer close(pushDone)
		s.hub.PushConfigs(pushCtx, node.ID, conn, changes, func(ctx context.Context) (proto.ApplyConfig, error) {
			inbounds, routes, landings, err := s.store.NodeConfigInputs(ctx, node.ID)
			if err != nil {
				slog.Error("load configuration inputs for agent", "node_id", node.ID, "error", err)
				return proto.ApplyConfig{}, errors.New("could not load node configuration")
			}
			return compiler.CompileNode(node.ID, inbounds, routes, landings)
		})
	}()
	defer func() {
		cancelPush()
		conn.Close()
		<-pushDone
	}()

	for {
		if err := conn.SetReadDeadline(time.Now().Add(proto.AgentTimeout)); err != nil {
			return
		}
		if !s.readAgentMessage(conn, node.ID) {
			return
		}
	}
}

func (s *server) registerAgent(ctx context.Context, node db.Node, conn *websocket.Conn, report proto.Register) (<-chan struct{}, error) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	current, err := s.store.Node(ctx, node.ID)
	if err != nil {
		return nil, err
	}
	var entries []string
	if current.PublicIPv4 != report.IPv4 || current.PublicIPv6 != report.IPv6 {
		entries, err = s.store.DependentEntries(ctx, node.ID, "")
		if err != nil {
			return nil, err
		}
	}
	if err := s.store.UpdateRegistration(ctx, node.ID, node.Token, report.Arch, report.IPv4, report.IPv6); err != nil {
		return nil, err
	}
	s.hub.ConfigChanged(entries...)
	return s.hub.Attach(node.ID, conn, report), nil
}

func (s *server) readAgentMessage(conn *websocket.Conn, id string) bool {
	var message proto.Message[json.RawMessage]
	if err := conn.ReadJSON(&message); err != nil {
		return false
	}
	switch message.Type {
	case proto.TypeMetrics:
		var metrics *proto.Metrics
		if err := json.Unmarshal(message.Data, &metrics); err != nil || metrics == nil ||
			metrics.CPUPct < 0 || metrics.CPUPct > 100 || metrics.TCPConns < 0 {
			closeAgent(conn, websocket.CloseInvalidFramePayloadData, "invalid metrics")
			return false
		}
		return s.hub.Report(id, conn, *metrics)
	case proto.TypeApplyAck:
		var ack *proto.ApplyAck
		if err := json.Unmarshal(message.Data, &ack); err != nil || ack == nil || ack.Version == "" {
			closeAgent(conn, websocket.CloseInvalidFramePayloadData, "invalid apply acknowledgement")
			return false
		}
		return s.hub.AckConfig(id, conn, *ack)
	default:
		closeAgent(conn, websocket.ClosePolicyViolation, "expected metrics or apply acknowledgement")
		return false
	}
}

func closeAgent(conn *websocket.Conn, code int, message string) {
	conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, message), time.Now().Add(time.Second))
}
