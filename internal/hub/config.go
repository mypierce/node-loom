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
)

type configDelivery struct {
	version  string
	revision uint64
}

func (state *nodeState) queueConfig() {
	state.configRevision++
	state.syncStatus, state.syncVersion, state.syncError = SyncPending, "", ""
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

// PushConfigs serializes configuration pushes and update retries on the
// connection. The buffered wakeup coalesces configuration changes.
func (h *Hub) PushConfigs(ctx context.Context, id string, conn *websocket.Conn, changes <-chan struct{},
	compile func(context.Context) (proto.ApplyConfig, error), updateRetry <-chan time.Time, sendUpdate func()) {
	var handledRevision uint64
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
			return
		case <-updateRetry:
			sendUpdate()
			continue
		case <-changes:
		}
		h.mu.RLock()
		state := h.nodes[id]
		h.mu.RUnlock()
		if state.conn != conn {
			return
		}
		if state.configRevision == handledRevision {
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
		if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Second)); err != nil {
			conn.Close()
			return
		}
		if err := conn.WriteJSON(message); err != nil {
			conn.Close()
			return
		}
	}
}

func (h *Hub) recordConfig(id string, conn *websocket.Conn, revision uint64, version string, err error) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	state := h.nodes[id]
	if state.conn != conn || state.configRevision != revision {
		return false
	}
	state.syncStatus, state.syncVersion, state.syncError = SyncPending, version, ""
	if err != nil {
		state.syncStatus, state.syncError = SyncError, err.Error()
	} else {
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
			} else {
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
