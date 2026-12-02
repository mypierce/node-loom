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
	"pulse-relay/internal/geoip"
	"pulse-relay/internal/proto"
	"pulse-relay/internal/version"
)

var agentUpgrader = websocket.Upgrader{HandshakeTimeout: 5 * time.Second}

const geoIPRetryInterval = 2 * time.Minute

func (s *server) agentNode(w http.ResponseWriter, r *http.Request) (db.Node, bool) {
	auth := strings.Fields(r.Header.Get("Authorization"))
	if len(auth) != 2 || !strings.EqualFold(auth[0], "Bearer") {
		writeError(w, http.StatusUnauthorized, "node token required")
		return db.Node{}, false
	}
	node, err := s.store.NodeByToken(r.Context(), auth[1])
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid node token")
		return db.Node{}, false
	}
	if err != nil {
		handleDBError(w, err)
		return db.Node{}, false
	}
	return node, true
}

func (s *server) agent(w http.ResponseWriter, r *http.Request) {
	node, ok := s.agentNode(w, r)
	if !ok {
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
	var updateRetry <-chan time.Time
	sendUpdate := func() { s.maybeSendAgentUpdate(node.ID, conn, *report) }
	if report.OS == "linux" && report.SecureUpdates && report.AgentSHA256 != "" {
		sendUpdate()
		ticker := time.NewTicker(proto.AgentDownloadTimeout + time.Minute)
		defer ticker.Stop()
		updateRetry = ticker.C
	}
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
		}, updateRetry, sendUpdate)
	}()
	defer func() {
		cancelPush()
		conn.Close()
		<-pushDone
	}()

	var geoIPCheck time.Time
	if needsNodeGeoIP(node) {
		geoIPCheck = time.Now().Add(geoIPRetryInterval)
	}
	for {
		if now := time.Now(); !geoIPCheck.IsZero() && !now.Before(geoIPCheck) {
			if s.retryAgentGeoIP(r.Context(), node.ID, now) {
				geoIPCheck = now.Add(geoIPRetryInterval)
			} else {
				geoIPCheck = time.Time{}
			}
		}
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
	// Agents discover addresses on local interfaces. Keep the externally
	// discovered enrollment addresses when an interface is behind NAT.
	if report.IPv4 == "" && current.PublicIPv4 != "" {
		report.IPv4 = current.PublicIPv4
	}
	if report.IPv6 == "" && current.PublicIPv6 != "" {
		report.IPv6 = current.PublicIPv6
	}
	if report.LocalIPv4 == "" {
		report.LocalIPv4 = current.LocalIPv4
	}
	var entries []string
	if current.PublicIPv4 != report.IPv4 || current.PublicIPv6 != report.IPv6 {
		entries, err = s.store.DependentEntries(ctx, node.ID, "")
		if err != nil {
			return nil, err
		}
	}
	if err := s.store.UpdateRegistration(ctx, node.ID, node.Token, report.Arch, report.IPv4, report.IPv6, report.LocalIPv4); err != nil {
		return nil, err
	}
	s.hub.ConfigChanged(entries...)
	current.PublicIPv4, current.PublicIPv6 = report.IPv4, report.IPv6
	s.scheduleGeoIP(current, time.Now())
	return s.hub.Attach(node.ID, conn, report), nil
}

func needsNodeGeoIP(node db.Node) bool {
	return node.CountryCode == "" || node.Country == "" || node.ISP == ""
}

func (s *server) retryAgentGeoIP(ctx context.Context, id string, now time.Time) bool {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	node, err := s.store.Node(ctx, id)
	if err != nil {
		return !errors.Is(err, db.ErrNotFound)
	}
	return s.scheduleGeoIP(node, now)
}

// scheduleGeoIP requires topologyMu. A lookup has a shorter deadline than
// the retry interval, so reconnecting cannot start another lookup early.
func (s *server) scheduleGeoIP(node db.Node, now time.Time) bool {
	if !needsNodeGeoIP(node) {
		delete(s.geoRetryAfter, node.ID)
		return false
	}
	if !now.Before(s.geoRetryAfter[node.ID]) &&
		(geoip.PublicIP(node.PublicIPv4).IsValid() || geoip.PublicIP(node.PublicIPv6).IsValid()) {
		s.geoRetryAfter[node.ID] = now.Add(geoIPRetryInterval)
		go s.backfillGeoIP(node.ID, node.PublicIPv4, node.PublicIPv6)
	}
	return true
}

func (s *server) backfillGeoIP(id, ipv4, ipv6 string) {
	location := s.lookupGeoIP(s.ctx, ipv4, ipv6)
	if location == (db.NodeGeoIP{}) {
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	node, err := s.store.Node(s.ctx, id)
	if err == nil && node.PublicIPv4 == ipv4 && node.PublicIPv6 == ipv6 {
		err = s.store.UpdateNodeGeoIP(s.ctx, id, location)
	}
	if err != nil && !errors.Is(err, db.ErrNotFound) && s.ctx.Err() == nil {
		slog.Warn("save node GeoIP", "node_id", id, "error", err)
	}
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

func (s *server) maybeSendAgentUpdate(id string, conn *websocket.Conn, report proto.Register) {
	targetSHA256, ok := agentBinarySHA256(report.Arch)
	if !ok || targetSHA256 == report.AgentSHA256 {
		return
	}
	msg := proto.Message[proto.UpdateAgent]{
		Type: proto.TypeUpdateAgent,
		Data: proto.UpdateAgent{
			Path:    "/dl/agent/" + report.Arch,
			SHA256:  targetSHA256,
			Version: version.Current(),
		},
	}
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
		conn.Close()
		return
	}
	if err := conn.WriteJSON(msg); err != nil {
		slog.Warn("send agent update command", "node_id", id, "arch", report.Arch, "error", err)
		conn.Close()
		return
	}
	slog.Info("dispatched agent self-update", "node_id", id, "arch", report.Arch,
		"from_version", report.AgentVersion, "to_version", msg.Data.Version)
}
