package hub

import (
	"context"
	"log/slog"
	"maps"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
)

type Snapshot struct {
	Online       bool            `json:"online"`
	LastSeen     *time.Time      `json:"last_seen"`
	Agent        *proto.Register `json:"agent,omitempty"`
	AgentVersion string          `json:"agent_version,omitempty"`
	AgentSHA256  string          `json:"agent_sha256,omitempty"`
	Metrics      *proto.Metrics  `json:"metrics,omitempty"`
	Traffic      *db.Traffic     `json:"traffic,omitempty"`
	SyncStatus   string          `json:"sync_status"`
	SyncVersion  string          `json:"sync_version"`
	SyncError    string          `json:"sync_error"`
}

type nodeState struct {
	conn            *websocket.Conn
	lastSeen        time.Time
	agent           *proto.Register
	metrics         *proto.Metrics
	traffic         *db.Traffic
	configChanges   chan struct{}
	consoleRequests chan proto.Message[proto.OpenConsole]
	configRevision  uint64
	configAcks      []configDelivery
	configRetryAt   time.Time
	syncStatus      string
	syncVersion     string
	syncError       string
}

type Hub struct {
	mu      sync.RWMutex
	flushMu sync.Mutex
	nodes   map[string]nodeState
	dirty   map[string]db.Traffic
	closed  bool
}

func New(totals map[string]db.Traffic) *Hub {
	h := &Hub{nodes: make(map[string]nodeState), dirty: make(map[string]db.Traffic)}
	for id, total := range totals {
		h.nodes[id] = nodeState{traffic: &total}
	}
	return h
}

func (h *Hub) Attach(id string, conn *websocket.Conn, registration proto.Register) <-chan struct{} {
	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return nil
	}
	state := h.nodes[id]
	previous := state.conn
	state.conn = conn
	state.agent = &registration
	state.metrics = nil
	state.lastSeen = time.Now().UTC()
	state.configChanges = make(chan struct{}, 1)
	state.consoleRequests = nil
	if registration.SSHAvailable || registration.TerminalAvailable {
		state.consoleRequests = make(chan proto.Message[proto.OpenConsole], 4)
	}
	state.configAcks = nil
	state.queueConfig()
	h.nodes[id] = state
	h.mu.Unlock()
	if previous != nil {
		previous.Close()
	}
	return state.configChanges
}

func (h *Hub) Report(id string, conn *websocket.Conn, metrics proto.Metrics) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	state, ok := h.nodes[id]
	if !ok || state.conn != conn {
		return false
	}
	metrics.Pings = maps.Clone(metrics.Pings)
	if metrics.Pings == nil {
		metrics.Pings = make(map[string]float64)
	}
	state.metrics = &metrics
	state.lastSeen = time.Now().UTC()
	totals := db.Traffic{RXTotal: metrics.RXTotal, TXTotal: metrics.TXTotal}
	if state.traffic == nil || *state.traffic != totals {
		state.traffic = &totals
		h.dirty[id] = totals
	}
	h.nodes[id] = state
	return true
}

func (h *Hub) Detach(id string, conn *websocket.Conn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if state, ok := h.nodes[id]; ok && state.conn == conn {
		state.conn = nil
		state.configChanges = nil
		state.consoleRequests = nil
		state.configAcks = nil
		h.nodes[id] = state
	}
}

func (h *Hub) Remove(id string) {
	h.mu.Lock()
	conn := h.nodes[id].conn
	delete(h.nodes, id)
	delete(h.dirty, id)
	h.mu.Unlock()
	if conn != nil {
		conn.Close()
	}
}

func (h *Hub) Close() {
	h.mu.Lock()
	h.closed = true
	var connections []*websocket.Conn
	for id, state := range h.nodes {
		if state.conn != nil {
			connections = append(connections, state.conn)
			state.conn = nil
			state.configChanges = nil
			state.consoleRequests = nil
			state.configAcks = nil
			h.nodes[id] = state
		}
	}
	h.mu.Unlock()
	for _, conn := range connections {
		conn.Close()
	}
}

func (h *Hub) Snapshots() map[string]Snapshot {
	h.mu.RLock()
	defer h.mu.RUnlock()
	now := time.Now()
	result := make(map[string]Snapshot, len(h.nodes))
	for id, state := range h.nodes {
		snapshot := Snapshot{Online: state.conn != nil && now.Sub(state.lastSeen) < proto.AgentTimeout,
			SyncStatus: state.syncStatus, SyncVersion: state.syncVersion, SyncError: state.syncError}
		if snapshot.SyncStatus == "" {
			snapshot.SyncStatus = SyncPending
		}
		if !state.lastSeen.IsZero() {
			snapshot.LastSeen = &state.lastSeen
		}
		if state.agent != nil {
			registration := *state.agent
			snapshot.Agent = &registration
			snapshot.AgentVersion = registration.AgentVersion
			snapshot.AgentSHA256 = registration.AgentSHA256
		}
		if state.metrics != nil {
			metrics := *state.metrics
			metrics.Pings = maps.Clone(metrics.Pings)
			snapshot.Metrics = &metrics
		}
		if state.traffic != nil {
			traffic := *state.traffic
			snapshot.Traffic = &traffic
		}
		result[id] = snapshot
	}
	return result
}

func (h *Hub) Run(ctx context.Context, store *db.Store) {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			flushCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := h.Flush(flushCtx, store)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Error("save traffic totals", "error", err)
			}
		}
	}
}

func (h *Hub) Flush(ctx context.Context, store *db.Store) error {
	h.flushMu.Lock()
	defer h.flushMu.Unlock()
	h.mu.RLock()
	totals := maps.Clone(h.dirty)
	h.mu.RUnlock()
	if len(totals) == 0 {
		return nil
	}
	if err := store.SaveTraffic(ctx, totals); err != nil {
		return err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, saved := range totals {
		if current, ok := h.dirty[id]; ok && current == saved {
			delete(h.dirty, id)
		}
	}
	return nil
}
