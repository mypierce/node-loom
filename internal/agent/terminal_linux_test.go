package agent

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/proto"
)

func TestConfigureTerminalRejectsRoot(t *testing.T) {
	if terminal, err := configureLocalTerminal("root"); err == nil || terminal != nil {
		t.Fatal("root must not be usable for the online terminal")
	}
}

func TestOnlineTerminalRunsAsConfiguredAccount(t *testing.T) {
	username := os.Getenv("NODELOOM_TEST_TERMINAL_USER")
	if username == "" {
		t.Skip("set NODELOOM_TEST_TERMINAL_USER to a local non-root test account")
	}
	settings, err := configureLocalTerminal(username)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NODELOOM_NODE_TOKEN", "fixture-secret")
	done := make(chan struct{})
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer close(done)
		defer conn.Close()
		settings.serve(r.Context(), conn)
	}))
	defer server.Close()
	conn, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(server.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	var response proto.SSHFrame
	if err := conn.ReadJSON(&response); err != nil || response.Type != "ready" {
		t.Fatalf("unexpected online terminal response: %+v, %v", response, err)
	}
	if err := conn.WriteJSON(proto.SSHFrame{Type: "start", User: "root", Rows: 24, Cols: 80}); err != nil {
		t.Fatal(err)
	}
	if err := conn.ReadJSON(&response); err != nil || response.Type != "connected" {
		t.Fatalf("online terminal did not start: %+v, %v", response, err)
	}
	if err := conn.WriteJSON(proto.SSHFrame{Type: "resize", Rows: 40, Cols: 100}); err != nil {
		t.Fatal(err)
	}
	command := "printf 'uid=%s secret=%s size=%s\\n' \"$(id -u)\" \"${NODELOOM_NODE_TOKEN:-unset}\" \"$(stty size)\"\n"
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte(command)); err != nil {
		t.Fatal(err)
	}
	var output strings.Builder
	want := "uid=" + settings.account.Uid + " secret=unset size=40 100"
	for !strings.Contains(output.String(), want) && output.Len() < 8192 {
		kind, data, err := conn.ReadMessage()
		if err != nil || kind != websocket.BinaryMessage {
			t.Fatalf("PTY read failed: %v, output=%q", err, output.String())
		}
		output.Write(data)
	}
	if !strings.Contains(output.String(), want) {
		t.Fatalf("PTY has wrong identity, environment or size: %q", output.String())
	}
	if err := conn.WriteMessage(websocket.BinaryMessage, []byte("sleep 60\n")); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("online terminal did not stop after the browser disconnected")
	}
}
