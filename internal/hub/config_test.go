package hub

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/proto"
)

func TestPushConfigsHandlesUpdateRetryWithoutConfigChange(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	retry := make(chan time.Time, 1)
	retry <- time.Now()
	retried := false
	New(nil).PushConfigs(ctx, "", nil, nil, nil, retry, func() {
		retried = true
		cancel()
	})
	if !retried {
		t.Fatal("update retry did not run on the existing connection")
	}
}

func TestRejectedConfigRetriesOnTheSameConnection(t *testing.T) {
	connections := make(chan *websocket.Conn, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err == nil {
			connections <- conn
		}
	}))
	defer server.Close()
	client, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	conn := <-connections
	defer conn.Close()

	h := New(nil)
	const nodeID = "fixture-agent"
	changes := h.Attach(nodeID, conn, proto.Register{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.PushConfigs(ctx, nodeID, conn, changes, func(context.Context) (proto.ApplyConfig, error) {
			return proto.ApplyConfig{SingboxConfig: []byte(`{"inbounds":[]}`)}, nil
		}, nil, nil)
	}()
	defer func() { cancel(); <-done }()
	readConfig := func() proto.ApplyConfig {
		t.Helper()
		if err := client.SetReadDeadline(time.Now().Add(7 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var message proto.Message[proto.ApplyConfig]
		if err := client.ReadJSON(&message); err != nil || message.Type != proto.TypeApplyConfig {
			t.Fatalf("could not read config: %v, %v", message.Type, err)
		}
		return message.Data
	}
	first := readConfig()
	h.AckConfig(nodeID, conn, proto.ApplyAck{Version: first.Version, Error: "temporary startup failure"})
	h.mu.Lock()
	state := h.nodes[nodeID]
	delayed := state.configRetryAt.After(time.Now())
	state.configRetryAt = time.Now().Add(-time.Second)
	h.nodes[nodeID] = state
	h.mu.Unlock()
	if !delayed || h.Snapshots()[nodeID].SyncStatus != SyncError {
		t.Fatal("rejected configuration was not scheduled for a delayed retry")
	}
	retry := readConfig()
	if retry.Version != first.Version || h.Snapshots()[nodeID].SyncStatus != SyncError {
		t.Fatal("retry changed the version or cleared the reason before confirmation")
	}
	h.AckConfig(nodeID, conn, proto.ApplyAck{Version: retry.Version, Success: true})
	if snapshot := h.Snapshots()[nodeID]; snapshot.SyncStatus != SyncSynced || snapshot.SyncError != "" {
		t.Fatalf("retry was not acknowledged: %+v", snapshot)
	}
}
