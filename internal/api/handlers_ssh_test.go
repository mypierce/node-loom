package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
	"pulse-relay/internal/sshconsole"
)

func TestSSHBridgeRequiresPanelSessionOriginAndMatchingAgent(t *testing.T) {
	panel, store, _ := startTestServer(t)
	secure := httptest.NewTLSServer(panel.Config.Handler)
	defer secure.Close()
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: "SSH target"})
	if err != nil {
		t.Fatal(err)
	}
	other, err := store.CreateNode(t.Context(), db.NodeFields{Name: "Other node"})
	if err != nil {
		t.Fatal(err)
	}
	dialer := websocket.Dialer{TLSClientConfig: secure.Client().Transport.(*http.Transport).TLSClientConfig}
	wsURL := "wss" + strings.TrimPrefix(secure.URL, "https")
	dial := func(path string, headers http.Header, status int) *websocket.Conn {
		t.Helper()
		conn, resp, err := dialer.DialContext(t.Context(), wsURL+path, headers)
		if status == http.StatusSwitchingProtocols {
			if err != nil {
				t.Fatalf("dial %s: %v", path, err)
			}
			t.Cleanup(func() { conn.Close() })
			_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			return conn
		}
		if conn != nil {
			conn.Close()
		}
		if resp == nil || resp.StatusCode != status {
			t.Fatalf("dial %s: expected %d, response=%v error=%v", path, status, resp, err)
		}
		resp.Body.Close()
		return nil
	}

	session := loginCookie(t, secure)
	terminal := "/api/nodes/" + node.ID + "/ssh/socket"
	dial(terminal, http.Header{"Origin": {secure.URL}}, 401)
	cookie := "nodeloom_session=" + session.Value
	dial(terminal, http.Header{"Origin": {"https://other.example"}, "Cookie": {cookie}}, 403)
	page := doRequest(t, secure, "GET", "/nodes/"+node.ID+"/ssh", "", session, 200)
	if body := readResponse(t, page); !strings.Contains(string(body), node.Name) || page.Header.Get("Content-Security-Policy") == "" {
		t.Fatal("terminal page was not served with its content security policy")
	}

	auth := http.Header{"Authorization": {"Bearer " + node.Token}}
	control := dial(proto.AgentPath, auth, 101)
	sendWS(t, control, proto.Message[proto.Register]{Type: proto.TypeRegister, Data: proto.Register{
		Hostname: "target", OS: "linux", Arch: "arm64", SSHAvailable: true, TerminalAvailable: true,
	}})
	readApply(t, control)
	browser := dial(terminal, http.Header{"Origin": {secure.URL}, "Cookie": {cookie}}, 101)
	var request proto.Message[proto.OpenConsole]
	if err := control.ReadJSON(&request); err != nil || request.Type != proto.TypeOpenSSH || request.Data.ID == "" {
		t.Fatalf("open SSH request not sent on control socket: %v", err)
	}
	dial(proto.AgentSSHPath, http.Header{"Authorization": {"Bearer " + other.Token}, proto.SSHRequestHeader: {request.Data.ID}}, 404)
	auth.Set(proto.SSHRequestHeader, request.Data.ID)
	tunnel := dial(proto.AgentSSHPath, auth, 101)
	dial(proto.AgentSSHPath, auth, 404)

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatal(err)
	}
	sendWS(t, tunnel, proto.SSHFrame{Type: "ready"})
	tunnelDone := make(chan struct{})
	go func() {
		defer close(tunnelDone)
		serveTestSSHOnTunnel(tunnel, key)
	}()
	login := proto.SSHFrame{Type: "login", User: "user", Password: "fixture-only", Rows: 20, Cols: 80}
	sendWS(t, browser, login)
	var hostKey proto.SSHFrame
	if err := browser.ReadJSON(&hostKey); err != nil || hostKey.Type != "fingerprint" ||
		hostKey.Fingerprint != ssh.FingerprintSHA256(key.PublicKey()) {
		t.Fatalf("SSH host key was not verified on the encrypted tunnel: %+v, %v", hostKey, err)
	}
	sendWS(t, browser, proto.SSHFrame{Type: "confirm", Fingerprint: hostKey.Fingerprint})
	var connected proto.SSHFrame
	if err := browser.ReadJSON(&connected); err != nil || connected.Type != "connected" {
		t.Fatalf("SSH login did not authenticate: %+v, %v", connected, err)
	}
	if err := browser.WriteMessage(websocket.BinaryMessage, []byte("hello terminal")); err != nil {
		t.Fatal(err)
	}
	if kind, data, err := browser.ReadMessage(); err != nil || kind != websocket.BinaryMessage || string(data) != "hello terminal" {
		t.Fatalf("SSH output was not relayed: %v", err)
	}
	browser.Close()
	select {
	case <-tunnelDone:
	case <-time.After(2 * time.Second):
		t.Fatal("SSH tunnel remained open after the browser disconnected")
	}

	page = doRequest(t, secure, "GET", "/nodes/"+node.ID+"/terminal", "", session, 200)
	if body := string(readResponse(t, page)); !strings.Contains(body, `data-mode="terminal"`) || strings.Contains(body, `id="password"`) {
		t.Fatal("online terminal should open without an SSH login form")
	}
	control.SetReadDeadline(time.Now().Add(5 * time.Second))
	browserTerminal := dial("/api/nodes/"+node.ID+"/terminal/socket", http.Header{
		"Origin": {secure.URL}, "Cookie": {cookie},
	}, 101)
	if err := control.ReadJSON(&request); err != nil || request.Type != proto.TypeOpenTerminal || request.Data.ID == "" {
		t.Fatalf("online terminal request not sent on control socket: %v", err)
	}
	auth.Set(proto.SSHRequestHeader, request.Data.ID)
	terminalTunnel := dial(proto.AgentSSHPath, auth, 101)
	sendWS(t, terminalTunnel, proto.SSHFrame{Type: "ready"})
	start := proto.SSHFrame{Type: "start", Rows: 20, Cols: 80}
	sendWS(t, browserTerminal, start)
	var forwarded proto.SSHFrame
	if err := terminalTunnel.ReadJSON(&forwarded); err != nil || forwarded != start {
		t.Fatalf("online terminal start did not reach the agent: %v", err)
	}
	if err := terminalTunnel.WriteMessage(websocket.BinaryMessage, []byte("local PTY output")); err != nil {
		t.Fatal(err)
	}
	if kind, data, err := browserTerminal.ReadMessage(); err != nil || kind != websocket.BinaryMessage || string(data) != "local PTY output" {
		t.Fatalf("online terminal output did not reach the browser: %v", err)
	}
}

func serveTestSSHOnTunnel(tunnel *websocket.Conn, hostKey ssh.Signer) {
	config := &ssh.ServerConfig{PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		if meta.User() != "user" || string(password) != "fixture-only" {
			return nil, errors.New("invalid credentials")
		}
		return nil, nil
	}}
	config.AddHostKey(hostKey)
	conn, channels, requests, err := ssh.NewServerConn(sshconsole.NewStream(tunnel), config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		terminal, terminalRequests, err := channel.Accept()
		if err != nil {
			return
		}
		defer terminal.Close()
		go func() {
			for req := range terminalRequests {
				_ = req.Reply(req.Type == "pty-req" || req.Type == "shell" || req.Type == "window-change", nil)
			}
		}()
		_, _ = io.Copy(terminal, terminal)
		return
	}
}
