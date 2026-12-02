package hub

import (
	"context"
	"slices"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/proto"
)

const (
	SyncPending              = "pending"
	SyncSynced               = "synced"
	SyncError                = "error"
	maxUnacknowledgedConfigs = 64
	configRetryDelay         = 30 * time.Second
)

type configDelivery struct {
	version  string
	revision uint64
}

func (state *nodeState) queueConfig() {
	state.configRevision++
	state.syncStatus, state.syncVersion, state.syncError = SyncPending, "", ""
	state.configRetryAt = time.Time{}
	select {
	case state.configChanges <- struct{}{}:
	default:
	}
}

func (h *Hub) ConfigChanged(ids ...string) {
	if len(ids) == 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	queued := make(map[string]bool, len(ids))
	for _, id := range ids {
		if id == "" { // An external entry has no Agent.
			continue
		}
		if state, ok := h.nodes[id]; ok && state.conn != nil && !queued[id] {
			state.queueConfig()
			h.nodes[id] = state
			queued[id] = true
		}
	}
}

// RequestConsole queues a session on the node's current control connection.
func (h *Hub) RequestConsole(id string, kind string, request proto.OpenConsole) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	state := h.nodes[id]
	if state.conn == nil || state.agent == nil || time.Since(state.lastSeen) >= proto.AgentTimeout {
		return false
	}
	switch kind {
	case proto.TypeOpenSSH:
		if !state.agent.SSHAvailable {
			return false
		}
	case proto.TypeOpenTerminal:
		if !state.agent.TerminalAvailable {
			return false
		}
	default:
		return false
	}
	select {
	case state.consoleRequests <- proto.Message[proto.OpenConsole]{Type: kind, Data: request}:
		return true
	default:
		return false
	}
}

// PushConfigs serializes configuration pushes, update retries, and SSH requests.
func (h *Hub) PushConfigs(ctx context.Context, id string, conn *websocket.Conn, changes <-chan struct{},
	compile func(context.Context) (proto.ApplyConfig, error), updateRetry <-chan time.Time, sendUpdate func()) {
	h.mu.RLock()
	state := h.nodes[id]
	h.mu.RUnlock()
	if state.conn != conn {
		return
	}
	retry := time.NewTicker(5 * time.Second)
	defer retry.Stop()
	var handledRevision uint64
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-updateRetry:
			sendUpdate()
			continue
		case open := <-state.consoleRequests:
			if !writeControlData(conn, open) {
				return
			}
			continue
		case <-changes:
		case <-retry.C:
		}
		h.mu.RLock()
		state := h.nodes[id]
		h.mu.RUnlock()
		if state.conn != conn {
			return
		}
		if state.configRevision == handledRevision && (state.configRetryAt.IsZero() || time.Now().Before(state.configRetryAt)) {
			continue
		}
		if len(state.configAcks) >= maxUnacknowledgedConfigs {
			conn.Close()
			return
		}
		compileCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		config, err := compile(compileCtx)
		cancel()
		if err == nil {
			config.Version = proto.ConfigVersion(config)
		}
		if !h.recordConfig(id, conn, state.configRevision, config.Version, err) {
			continue
		}
		handledRevision = state.configRevision
		if err != nil {
			continue
		}
		message := proto.Message[proto.ApplyConfig]{Type: proto.TypeApplyConfig, Data: config}
		if !writeControlData(conn, message) {
			return
		}
	}
}

func writeControlData(conn *websocket.Conn, message any) bool {
	if conn.SetWriteDeadline(time.Now().Add(5*time.Second)) == nil && conn.WriteJSON(message) == nil {
		return true
	}
	conn.Close()
	return false
}

func (h *Hub) recordConfig(id string, conn *websocket.Conn, revision uint64, version string, err error) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	state := h.nodes[id]
	if state.conn != conn || state.configRevision != revision {
		return false
	}
	if state.syncStatus != SyncError || state.syncVersion != version {
		state.syncStatus, state.syncError = SyncPending, ""
	}
	state.syncVersion = version
	if err != nil {
		state.syncStatus, state.syncError = SyncError, err.Error()
		state.configRetryAt = time.Now().Add(configRetryDelay)
	} else {
		state.configRetryAt = time.Time{}
		state.configAcks = append(state.configAcks, configDelivery{version: version, revision: revision})
	}
	h.nodes[id] = state
	return true
}

func (h *Hub) AckConfig(id string, conn *websocket.Conn, ack proto.ApplyAck) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	state := h.nodes[id]
	if state.conn != conn {
		return false
	}
	state.lastSeen = time.Now().UTC()
	// The agent applies configs in delivery order. A repeated digest can refer
	// to an earlier delivery, so use the first matching delivery's revision.
	index := slices.IndexFunc(state.configAcks, func(delivery configDelivery) bool { return delivery.version == ack.Version })
	if index >= 0 {
		delivery := state.configAcks[index]
		state.configAcks = slices.Delete(state.configAcks, 0, index+1)
		if delivery.revision == state.configRevision {
			if ack.Success {
				state.syncStatus, state.syncError = SyncSynced, ""
				state.configRetryAt = time.Time{}
			} else {
				state.configRetryAt = time.Now().Add(configRetryDelay)
				state.syncStatus, state.syncError = SyncError, ack.Error
				if state.syncError == "" {
					state.syncError = "agent could not apply the config"
				}
			}
		}
	}
	h.nodes[id] = state
	return true
}
