package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/agent"
	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
	"pulse-relay/internal/hub"
	"pulse-relay/internal/proto"
)

func TestLegacyTrojanInbound(t *testing.T) {
	panel, store, _ := startTestServer(t)
	session := loginCookie(t, panel)
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: "Landing"})
	if err != nil {
		t.Fatal(err)
	}
	config, err := compiler.Generate(db.Trojan, "test.example.com")
	if err != nil {
		t.Fatal(err)
	}
	fields := db.InboundFields{Name: "Trojan", Protocol: db.Trojan, ListenPort: 2443,
		ConfigJSON: json.RawMessage(jsonBody(t, config)), Enabled: true}
	path := "/api/nodes/" + node.ID + "/inbounds"
	rejected := decodeBody[map[string]string](t, doRequest(t, panel, "POST", path, jsonBody(t, fields), session, 400))
	if rejected["error"] != db.ErrLegacyTrojan.Error() {
		t.Fatalf("new Trojan inbound rejection = %q", rejected["error"])
	}

	const id = "legacy-trojan"
	_, err = store.ExecContext(t.Context(), `INSERT INTO inbounds
		(id, node_id, name, protocol, listen_port, config_json, enabled, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, node.ID, fields.Name, fields.Protocol, fields.ListenPort,
		string(fields.ConfigJSON), fields.Enabled, time.Now().Unix())
	if err != nil {
		t.Fatal(err)
	}
	legacyPath := "/api/inbounds/" + id
	fields.Name = "Existing Trojan"
	saved := decodeBody[db.Inbound](t, doRequest(t, panel, "PUT", legacyPath, jsonBody(t, fields), session, 200))
	if saved.Protocol != db.Trojan || !saved.Enabled || saved.Name != fields.Name {
		t.Fatalf("existing Trojan edit was not saved: %+v", saved)
	}
	reality, err := compiler.Generate(db.VLESSReality, "")
	if err != nil {
		t.Fatal(err)
	}
	replacement := fields
	replacement.Protocol = db.VLESSReality
	replacement.ConfigJSON = json.RawMessage(jsonBody(t, reality))
	doRequest(t, panel, "PUT", legacyPath, jsonBody(t, replacement), session, 200).Body.Close()
	rejected = decodeBody[map[string]string](t, doRequest(t, panel, "PUT", legacyPath, jsonBody(t, fields), session, 400))
	if rejected["error"] != db.ErrLegacyTrojan.Error() {
		t.Fatalf("conversion to Trojan rejection = %q", rejected["error"])
	}
}

func TestInboundAPIAndWebSocketVersions(t *testing.T) {
	panel, store, agents := startTestServer(t)
	session := loginCookie(t, panel)
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: "Line node", Role: "line"})
	if err != nil {
		t.Fatal(err)
	}
	path := "/api/nodes/" + node.ID + "/inbounds"
	doRequest(t, panel, "GET", path, "", nil, 401).Body.Close()
	doRequest(t, panel, "POST", "/api/tools/keygen", `{"protocol":"hy2"}`, nil, 401).Body.Close()
	doRequest(t, panel, "GET", "/api/nodes/missing/inbounds", "", session, 404).Body.Close()
	doRequest(t, panel, "POST", "/api/tools/keygen", `{"protocol":"unsupported"}`, session, 400).Body.Close()

	conn, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(panel.URL, "http")+proto.AgentPath,
		http.Header{"Authorization": {"Bearer " + node.Token}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	sendWS(t, conn, proto.Message[proto.Register]{Type: proto.TypeRegister,
		Data: proto.Register{Hostname: "test", OS: "linux", Arch: "arm64"}})
	initial := readApply(t, conn)
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.SyncStatus == hub.SyncPending && status.SyncVersion == initial.Version
	})
	sendAck(t, conn, initial.Version, true, "")
	waitFor(t, func() bool { return agents.Snapshots()[node.ID].SyncStatus == hub.SyncSynced })

	keygen := decodeBody[struct {
		Protocol string          `json:"protocol"`
		Config   json.RawMessage `json:"config_json"`
	}](t, doRequest(t, panel, "POST", "/api/tools/keygen", `{"protocol":"hy2","server_name":"test.example.com"}`, session, 200))
	if keygen.Protocol != db.Hysteria2 || compiler.ValidateParameters(keygen.Protocol, keygen.Config) != nil {
		t.Fatal("keygen did not return parameters usable in the inbound API")
	}
	fields := db.InboundFields{Name: "TLS inbound", Protocol: keygen.Protocol, ListenPort: 2443,
		ConfigJSON: keygen.Config, Enabled: true}
	doRequest(t, panel, "POST", "/api/nodes/missing/inbounds", jsonBody(t, fields), session, 404).Body.Close()
	invalidPort := fields
	invalidPort.ListenPort = 0
	rangeError := decodeBody[map[string]string](t, doRequest(t, panel, "POST", path, jsonBody(t, invalidPort), session, 400))
	if rangeError["error"] != db.ErrInboundPort.Error() {
		t.Fatalf("port validation message = %q", rangeError["error"])
	}
	inbound := decodeBody[db.Inbound](t, doRequest(t, panel, "POST", path, jsonBody(t, fields), session, 201))
	if inbound.NodeID != node.ID || inbound.ID == "" || !inbound.Enabled {
		t.Fatal("missing created inbound metadata")
	}
	created := readApply(t, conn)
	if created.Version == initial.Version || !bytes.Contains(created.SingboxConfig, []byte(`"listen_port":2443`)) {
		t.Fatal("create did not push a versioned inbound config to a line node")
	}
	sendAck(t, conn, initial.Version, true, "")
	sendWS(t, conn, proto.Message[proto.Metrics]{Type: proto.TypeMetrics, Data: proto.Metrics{CPUPct: 42}})
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.Metrics != nil && status.Metrics.CPUPct == 42
	})
	if status := agents.Snapshots()[node.ID]; status.SyncStatus != hub.SyncPending || status.SyncVersion != created.Version {
		t.Fatal("stale ACK replaced the pending version")
	}
	sendAck(t, conn, created.Version, false, "mock check error")
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.SyncStatus == hub.SyncError && status.SyncError == "mock check error"
	})
	metrics := decodeBody[[]nodeMetrics](t, doRequest(t, panel, "GET", "/api/nodes/metrics", "", session, 200))
	if len(metrics) != 1 || metrics[0].SyncStatus != hub.SyncError || metrics[0].SyncVersion != created.Version ||
		metrics[0].SyncError != "mock check error" {
		t.Fatal("sync error is missing from the dashboard API")
	}

	list := decodeBody[[]db.Inbound](t, doRequest(t, panel, "GET", path, "", session, 200))
	if len(list) != 1 || list[0].ID != inbound.ID {
		t.Fatal("inbound list did not contain the created service")
	}
	conflict := decodeBody[map[string]string](t, doRequest(t, panel, "POST", path, jsonBody(t, fields), session, 409))
	if conflict["error"] != db.ErrPortConflict.Error() {
		t.Fatalf("duplicate port message = %q", conflict["error"])
	}

	otherFields := fields
	otherFields.Enabled = false
	otherFields.ListenPort = 2444
	otherFields.ConfigJSON = json.RawMessage("{}")
	other := decodeBody[db.Inbound](t, doRequest(t, panel, "POST", path, jsonBody(t, otherFields), session, 201))
	sendAck(t, conn, readApply(t, conn).Version, true, "")
	servicePath := "/api/inbounds/" + inbound.ID
	doRequest(t, panel, "PUT", servicePath, jsonBody(t, otherFields), session, 409).Body.Close()
	doRequest(t, panel, "PUT", servicePath, jsonBody(t, invalidPort), session, 400).Body.Close()
	fields.Enabled = false
	saved := decodeBody[db.Inbound](t, doRequest(t, panel, "PUT", servicePath, jsonBody(t, fields), session, 200))
	if saved.Enabled || readApply(t, conn).Version != initial.Version {
		t.Fatal("disabling the last active inbound did not push the empty configuration")
	}
	fields.Enabled = true
	doRequest(t, panel, "PUT", servicePath, jsonBody(t, fields), session, 200).Body.Close()
	if readApply(t, conn).Version != created.Version {
		t.Fatal("re-enabling the inbound did not restore its configuration")
	}
	doRequest(t, panel, "DELETE", servicePath, "", session, 204).Body.Close()
	if removed := readApply(t, conn); removed.Version != initial.Version {
		t.Fatal("delete did not push the empty configuration")
	}
	// A delayed ACK for the earlier empty config must not acknowledge this deletion.
	sendAck(t, conn, initial.Version, true, "")
	sendWS(t, conn, proto.Message[proto.Metrics]{Type: proto.TypeMetrics, Data: proto.Metrics{CPUPct: 43}})
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.Metrics != nil && status.Metrics.CPUPct == 43
	})
	if status := agents.Snapshots()[node.ID]; status.SyncStatus != hub.SyncPending || status.SyncVersion != initial.Version {
		t.Fatal("earlier delivery with the same digest acknowledged a later configuration")
	}
	sendAck(t, conn, created.Version, true, "")
	sendAck(t, conn, initial.Version, true, "")
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.SyncStatus == hub.SyncSynced && status.SyncVersion == initial.Version && status.SyncError == ""
	})
	doRequest(t, panel, "DELETE", servicePath, "", session, 404).Body.Close()
	list = decodeBody[[]db.Inbound](t, doRequest(t, panel, "GET", path, "", session, 200))
	if len(list) != 1 || list[0].ID != other.ID || list[0].Enabled {
		t.Fatal("delete removed the wrong inbound")
	}
}

func TestAgentAppliesAndReportsConfig(t *testing.T) {
	panel, store, agents := startTestServer(t)
	session := loginCookie(t, panel)
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: "Dual role", Role: "both"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	binary := filepath.Join(dir, "mock-sing-box")
	const script = `#!/bin/sh
set -eu
case "$1" in
  check)
    if grep -q '"listen_port":2999' "$3"; then
      echo 'mock rejected listen port 2999' >&2
      exit 1
    fi
    ;;
  run)
    trap 'exit 0' TERM
    while :; do sleep 0.05; done
    ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		done <- agent.Run(ctx, panel.URL, node.Token, "integration-agent", true, 0, "", agent.SupervisorOptions{StateDir: dir, SingboxBin: binary})
	}()
	defer func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Error(err)
			}
		case <-time.After(10 * time.Second):
			t.Error("agent did not exit")
		}
	}()

	activeVersion := func() string { return agents.Snapshots()[node.ID].SyncVersion }
	waitFor(t, func() bool { return agents.Snapshots()[node.ID].SyncStatus == hub.SyncSynced })
	initial := activeVersion()
	parameters, err := compiler.Generate(db.Shadowsocks, "")
	if err != nil {
		t.Fatal(err)
	}
	fields := db.InboundFields{Name: "Shadowsocks", Protocol: db.Shadowsocks, ListenPort: 2443,
		ConfigJSON: json.RawMessage(jsonBody(t, parameters)), Enabled: true}
	path := "/api/nodes/" + node.ID + "/inbounds"
	inbound := decodeBody[db.Inbound](t, doRequest(t, panel, "POST", path, jsonBody(t, fields), session, 201))
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.SyncStatus == hub.SyncSynced && status.SyncVersion != initial
	})
	configPath := filepath.Join(dir, "config.json")
	activeConfig, err := os.ReadFile(configPath)
	if err != nil || proto.ConfigVersion(proto.ApplyConfig{SingboxConfig: activeConfig}) != activeVersion() ||
		!bytes.Contains(activeConfig, []byte(`"listen_port":2443`)) {
		t.Fatalf("active file does not contain synced config: %v", err)
	}
	fields.ListenPort = 2999
	doRequest(t, panel, "PUT", "/api/inbounds/"+inbound.ID, jsonBody(t, fields), session, 200).Body.Close()
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.SyncStatus == hub.SyncError && strings.Contains(status.SyncError, "mock rejected listen port 2999")
	})
	after, err := os.ReadFile(configPath)
	if err != nil || !bytes.Equal(after, activeConfig) || activeVersion() == proto.ConfigVersion(proto.ApplyConfig{SingboxConfig: after}) {
		t.Fatal("failed version replaced the running config or was shown as the applied version")
	}
	doRequest(t, panel, "DELETE", "/api/inbounds/"+inbound.ID, "", session, 204).Body.Close()
	waitFor(t, func() bool {
		status := agents.Snapshots()[node.ID]
		return status.SyncStatus == hub.SyncSynced && status.SyncVersion == initial && status.SyncError == ""
	})

	// Reality keygen with empty SNI returns a valid random Reality configuration.
	realityKeygen := decodeBody[struct {
		Protocol string          `json:"protocol"`
		Config   json.RawMessage `json:"config_json"`
	}](t, doRequest(t, panel, "POST", "/api/tools/keygen", `{"protocol":"vless-reality"}`, session, 200))
	if realityKeygen.Protocol != db.VLESSReality || compiler.ValidateParameters(realityKeygen.Protocol, realityKeygen.Config) != nil {
		t.Fatalf("reality keygen invalid: %+v", realityKeygen)
	}
}

func jsonBody(t *testing.T, value any) string {
	t.Helper()
	body, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(body)
}

func readApply(t *testing.T, conn *websocket.Conn) proto.ApplyConfig {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var message proto.Message[proto.ApplyConfig]
	if err := conn.ReadJSON(&message); err != nil {
		t.Fatal(err)
	}
	if message.Type != proto.TypeApplyConfig || !json.Valid(message.Data.SingboxConfig) ||
		message.Data.Version != proto.ConfigVersion(message.Data) {
		t.Fatal("expected a config bundle matching its SHA256 version")
	}
	return message.Data
}

func sendAck(t *testing.T, conn *websocket.Conn, version string, success bool, errMessage string) {
	t.Helper()
	sendWS(t, conn, proto.Message[proto.ApplyAck]{Type: proto.TypeApplyAck,
		Data: proto.ApplyAck{Version: version, Success: success, Error: errMessage}})
}
