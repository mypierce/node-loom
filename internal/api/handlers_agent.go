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
	// Serialize registration with deletion so an authenticated upgrade cannot
	// recreate an in-memory node after its token has been deleted.
	s.registrationMu.Lock()
	err = s.store.UpdateRegistration(r.Context(), node.ID, node.Token, report.Arch, report.IPv4, report.IPv6)
	attached := err == nil && s.hub.Attach(node.ID, conn, *report)
	s.registrationMu.Unlock()
	if !attached {
		if err != nil && !errors.Is(err, db.ErrNotFound) {
			slog.Error("register agent", "node_id", node.ID, "error", err)
		}
		closeAgent(conn, websocket.ClosePolicyViolation, "registration failed")
		return
	}
	defer s.hub.Detach(node.ID, conn)

	for {
		if err := conn.SetReadDeadline(time.Now().Add(proto.AgentTimeout)); err != nil {
			return
		}
		if !s.readMetrics(conn, node.ID) {
			return
		}
	}
}

func (s *server) readMetrics(conn *websocket.Conn, id string) bool {
	var message proto.Message[json.RawMessage]
	if err := conn.ReadJSON(&message); err != nil {
		return false
	}
	if message.Type != proto.TypeMetrics {
		closeAgent(conn, websocket.ClosePolicyViolation, "expected metrics")
		return false
	}
	var metrics *proto.Metrics
	if err := json.Unmarshal(message.Data, &metrics); err != nil || metrics == nil ||
		metrics.CPUPct < 0 || metrics.CPUPct > 100 || metrics.TCPConns < 0 {
		closeAgent(conn, websocket.CloseInvalidFramePayloadData, "invalid metrics")
		return false
	}
	return s.hub.Report(id, conn, *metrics)
}

func closeAgent(conn *websocket.Conn, code int, message string) {
	conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, message), time.Now().Add(time.Second))
}
