package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/db"
	"pulse-relay/internal/geoip"
	"pulse-relay/internal/hub"
	"pulse-relay/internal/proto"
)

const testPassword = "phase-one-test"

func startTestServer(t *testing.T) (*httptest.Server, *db.Store, *hub.Hub) {
	t.Helper()
	return startTestServerWithGeoIP(t, geoip.New(geoip.Options{Transport: testGeoIPTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("no GeoIP fixture for this test")
	})}))
}

type testGeoIPTransport func(*http.Request) (*http.Response, error)

func (f testGeoIPTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func startTestServerWithGeoIP(t *testing.T, resolver *geoip.Resolver) (*httptest.Server, *db.Store, *hub.Hub) {
	t.Helper()
	return startTestServerWithClients(t, resolver, externalHTTPClient())
}

func startTestServerWithClients(t *testing.T, resolver *geoip.Resolver, client *http.Client) (*httptest.Server, *db.Store, *hub.Hub) {
	t.Helper()
	t.Setenv("NODELOOM_ADMIN_PASS", testPassword)
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	agents := hub.New(nil)
	router, err := newRouterWithExternalClient(t.Context(), store, agents, false, resolver, client)
	if err != nil {
		t.Fatal(err)
	}
	panel := httptest.NewServer(router)
	t.Cleanup(panel.Close)
	t.Cleanup(agents.Close)
	return panel, store, agents
}

func doRequest(t *testing.T, panel *httptest.Server, method, path, body string, cookie *http.Cookie, status int) *http.Response {
	t.Helper()
	return doRequestWithHeaders(t, panel, method, path, body, cookie, status, nil)
}

func doRequestWithHeaders(t *testing.T, panel *httptest.Server, method, path, body string, cookie *http.Cookie, status int, headers http.Header) *http.Response {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	t.Cleanup(cancel)
	req, err := http.NewRequestWithContext(ctx, method, panel.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if headers != nil {
		req.Header = headers
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	response, err := panel.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != status {
		body, _ := io.ReadAll(response.Body)
		response.Body.Close()
		t.Fatalf("%s %s = %d, want %d: %s", method, path, response.StatusCode, status, body)
	}
	return response
}

func decodeBody[T any](t *testing.T, response *http.Response) T {
	t.Helper()
	defer response.Body.Close()
	var result T
	if err := json.NewDecoder(response.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}
	return result
}

func loginCookie(t *testing.T, panel *httptest.Server) *http.Cookie {
	t.Helper()
	response := doRequest(t, panel, "POST", "/api/login", `{"password":"`+testPassword+`"}`, nil, 204)
	defer response.Body.Close()
	cookies := response.Cookies()
	if len(cookies) != 1 || cookies[0].Value == "" || !cookies[0].HttpOnly ||
		cookies[0].SameSite != http.SameSiteStrictMode || cookies[0].MaxAge <= 0 {
		t.Fatal("login did not issue an HttpOnly session cookie with an expiry")
	}
	return cookies[0]
}

func TestAuthLoginAndLogout(t *testing.T) {
	panel, _, _ := startTestServer(t)
	page := doRequest(t, panel, "GET", "/", "", nil, 200)
	content, err := io.ReadAll(page.Body)
	page.Body.Close()
	if err != nil || !strings.Contains(string(content), "探针总览") {
		t.Fatalf("embedded dashboard unavailable: %v", err)
	}
	for _, name := range []string{"tailwind-4.3.5.js", "dashboard.js", "alpine-3.17.6.js"} {
		path := "/assets/dashboard/" + name
		if !strings.Contains(string(content), `src="`+path+`"`) {
			t.Errorf("dashboard does not reference embedded %s", name)
		}
		asset := doRequest(t, panel, "GET", path, "", nil, 200)
		if body := readResponse(t, asset); len(body) == 0 || !strings.HasPrefix(asset.Header.Get("Content-Type"), "text/javascript") {
			t.Errorf("dashboard script %s unavailable", name)
		}
	}
	doRequest(t, panel, "GET", "/api/nodes", "", nil, 401).Body.Close()
	doRequest(t, panel, "GET", "/api/nodes/metrics", "", nil, 401).Body.Close()
	doRequest(t, panel, "POST", "/api/login", `{"password":"wrong"}`, nil, 401).Body.Close()
	session := loginCookie(t, panel)
	nodes := decodeBody[[]db.Node](t, doRequest(t, panel, "GET", "/api/nodes", "", session, 200))
	if nodes == nil || len(nodes) != 0 {
		t.Fatalf("initial nodes = %v, want []", nodes)
	}
	doRequestWithHeaders(t, panel, "POST", "/api/logout", "", session, 403,
		http.Header{"Origin": {"https://other.example"}}).Body.Close()
	response := doRequest(t, panel, "POST", "/api/logout", "", session, 204)
	defer response.Body.Close()
	cookies := response.Cookies()
	if len(cookies) != 1 || !cookies[0].HttpOnly || cookies[0].MaxAge >= 0 {
		t.Fatal("logout did not expire the browser cookie")
	}
	doRequest(t, panel, "GET", "/api/nodes", "", session, 401).Body.Close()
}

func TestPasswordLoginRateLimit(t *testing.T) {
	panel, _, _ := startTestServer(t)
	for range loginPeerLimit {
		doRequest(t, panel, "POST", "/api/login", `{"password":"wrong"}`, nil, 401).Body.Close()
	}
	headers := http.Header{"X-Forwarded-For": {"198.51.100.1"}}
	resp := doRequestWithHeaders(t, panel, "POST", "/api/login", `{"password":"`+testPassword+`"}`, nil, 429, headers)
	resp.Body.Close()
	if resp.Header.Get("Retry-After") == "" || len(resp.Cookies()) != 0 {
		t.Fatalf("throttled login headers = %v", resp.Header)
	}
}

func TestAgentUpdateRequiresSecureUpdateSupport(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("dist", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("dist/nodeloom-agent-linux-amd64", []byte("new version"), 0o600); err != nil {
		t.Fatal(err)
	}
	panel, store, agents := startTestServer(t)
	tlsPanel := httptest.NewTLSServer(panel.Config.Handler)
	defer tlsPanel.Close()
	session := loginCookie(t, tlsPanel)
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: "Agent"})
	if err != nil {
		t.Fatal(err)
	}
	dialer := websocket.Dialer{
		TLSClientConfig:  tlsPanel.Client().Transport.(*http.Transport).TLSClientConfig,
		HandshakeTimeout: 5 * time.Second,
	}
	for _, tc := range []struct {
		supportsUpdates bool
		firstMessage    string
	}{
		{false, proto.TypeApplyConfig},
		{true, proto.TypeUpdateAgent},
	} {
		conn, _, err := dialer.DialContext(t.Context(), "wss"+strings.TrimPrefix(tlsPanel.URL, "https")+proto.AgentPath,
			http.Header{"Authorization": {"Bearer " + node.Token}})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		sendWS(t, conn, proto.Message[proto.Register]{Type: proto.TypeRegister, Data: proto.Register{
			Hostname: "test", OS: "linux", Arch: "amd64", AgentSHA256: "previous", SecureUpdates: tc.supportsUpdates,
		}})
		if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Fatal(err)
		}
		var message proto.Message[json.RawMessage]
		if err := conn.ReadJSON(&message); err != nil || message.Type != tc.firstMessage {
			t.Fatalf("first message for secure_updates=%v was %q, want %q: %v", tc.supportsUpdates, message.Type, tc.firstMessage, err)
		}
		if tc.supportsUpdates {
			const failure = "receive agent binary: connection closed"
			sendWS(t, conn, proto.Message[proto.Metrics]{Type: proto.TypeMetrics, Data: proto.Metrics{AgentUpdateError: failure}})
			waitFor(t, func() bool {
				snapshot := agents.Snapshots()[node.ID]
				return snapshot.Metrics != nil && snapshot.Metrics.AgentUpdateError == failure
			})
			items := decodeBody[[]nodeMetrics](t, doRequest(t, tlsPanel, "GET", "/api/nodes/metrics", "", session, 200))
			if len(items) != 1 || !items[0].AgentUpdateAutomatic || items[0].Metrics == nil || items[0].Metrics.AgentUpdateError != failure {
				t.Fatalf("agent update error not returned by metrics API: %+v", items)
			}
		}
	}
}

func TestAgentWebSocketLifecycle(t *testing.T) {
	panel, store, agents := startTestServer(t)
	session := loginCookie(t, panel)
	create := doRequest(t, panel, "POST", "/api/nodes", `{"name":"Seoul","role":"line","region":"KR","tags":"CN2"}`, session, 201)
	node := decodeBody[nodeWithToken](t, create)
	path := "/api/nodes/" + node.ID
	if node.ID == "" || node.Token == "" || create.Header.Get("Location") != path {
		t.Fatal("node creation did not return credentials and location")
	}
	if got := decodeBody[nodeWithToken](t, doRequest(t, panel, "GET", path, "", session, 200)); got.Token != node.Token {
		t.Fatal("node detail did not return its token")
	}
	put := decodeBody[db.Node](t, doRequest(t, panel, "PUT", path, `{"name":"Seoul","role":"both","region":"KR","tags":"KR-IX"}`, session, 200))
	if put.Role != "both" || put.Tags != "KR-IX" {
		t.Fatalf("updated node = %+v", put)
	}

	wsURL := "ws" + strings.TrimPrefix(panel.URL, "http") + proto.AgentPath
	dial := func(token string, expected int) *websocket.Conn {
		t.Helper()
		header := make(http.Header)
		if token != "" {
			header.Set("Authorization", "Bearer "+token)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		conn, response, err := websocket.DefaultDialer.DialContext(ctx, wsURL, header)
		if expected == 101 {
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			return conn
		}
		if conn != nil {
			conn.Close()
		}
		if response == nil {
			t.Fatalf("expected status %d, dial failed: %v", expected, err)
		}
		defer response.Body.Close()
		if err == nil || response.StatusCode != expected {
			t.Fatalf("WebSocket handshake = %d, err = %v", response.StatusCode, err)
		}
		return nil
	}
	dial("", 401)
	dial("invalid-token", 401)
	unregistered := dial(node.Token, 101)
	sendWS(t, unregistered, proto.Message[proto.Metrics]{Type: proto.TypeMetrics, Data: proto.Metrics{}})
	expectClosed(t, unregistered, websocket.ClosePolicyViolation)

	snapshot := func() nodeMetrics {
		t.Helper()
		response := doRequest(t, panel, "GET", "/api/nodes/metrics", "", session, 200)
		// Decode the token separately so an accidental JSON credential leak is visible.
		list := decodeBody[[]struct {
			nodeMetrics
			Token string `json:"token"`
		}](t, response)
		if len(list) != 1 || list[0].ID != node.ID || list[0].Token != "" {
			t.Fatalf("unexpected metrics response: %+v", list)
		}
		return list[0].nodeMetrics
	}
	if got := snapshot(); got.Online || got.LastSeen != nil || got.Metrics != nil {
		t.Fatalf("unregistered node snapshot = %+v", got)
	}

	conn := dial(node.Token, 101)
	registration := proto.Register{Hostname: "kr-seoul", OS: "linux", Arch: "arm64", IPv4: "193.0.0.2"}
	sendWS(t, conn, proto.Message[proto.Register]{Type: proto.TypeRegister, Data: registration})
	readApply(t, conn)
	waitFor(t, func() bool {
		got := snapshot()
		return got.Online && got.LastSeen != nil && got.PublicIPv4 == registration.IPv4 &&
			got.Arch == "arm64" && got.Agent != nil && got.Agent.Hostname == registration.Hostname
	})
	before := snapshot().LastSeen
	metrics := proto.Metrics{
		CPUPct: 12.4, MemUsed: 128, MemTotal: 256, DiskUsed: 512, DiskTotal: 1024,
		RXBPS: 12, TXBPS: 24, RXTotal: 4096, TXTotal: 8192,
		UptimeSec: 60, TCPConns: 2, Pings: map[string]float64{"panel": 38.5},
	}
	sendWS(t, conn, proto.Message[proto.Metrics]{Type: proto.TypeMetrics, Data: metrics})
	waitFor(t, func() bool {
		got := snapshot()
		return got.Online && got.LastSeen.After(*before) && got.Metrics != nil && got.Metrics.RXBPS == metrics.RXBPS &&
			got.Metrics.CPUPct == metrics.CPUPct && got.Metrics.Pings["panel"] == 38.5 && got.Traffic.RXTotal == metrics.RXTotal
	})
	if err := agents.Flush(t.Context(), store); err != nil {
		t.Fatal(err)
	}
	saved, err := store.LoadTraffic(t.Context())
	if err != nil || saved[node.ID] != (db.Traffic{RXTotal: 4096, TXTotal: 8192}) {
		t.Fatalf("stored traffic = %v, err = %v", saved, err)
	}
	restored := hub.New(saved).Snapshots()[node.ID]
	if restored.Online || restored.LastSeen != nil || restored.Metrics != nil || restored.Traffic == nil || *restored.Traffic != saved[node.ID] {
		t.Fatalf("restored snapshot = %+v", restored)
	}

	replacement := dial(node.Token, 101)
	registration.Hostname = "replacement"
	sendWS(t, replacement, proto.Message[proto.Register]{Type: proto.TypeRegister, Data: registration})
	expectClosed(t, conn, websocket.CloseAbnormalClosure)
	waitFor(t, func() bool {
		got := snapshot()
		return got.Online && got.Agent != nil && got.Agent.Hostname == "replacement" && got.Metrics == nil
	})
	replacement.Close()
	waitFor(t, func() bool {
		got := snapshot()
		return !got.Online && got.LastSeen != nil && got.Traffic.RXTotal == metrics.RXTotal
	})

	conn = dial(node.Token, 101)
	sendWS(t, conn, proto.Message[proto.Register]{Type: proto.TypeRegister, Data: registration})
	readApply(t, conn)
	waitFor(t, func() bool { return snapshot().Online })
	doRequest(t, panel, "DELETE", path, "", session, 204).Body.Close()
	expectClosed(t, conn, websocket.CloseAbnormalClosure)
	dial(node.Token, 401)
	if list := decodeBody[[]nodeMetrics](t, doRequest(t, panel, "GET", "/api/nodes/metrics", "", session, 200)); len(list) != 0 {
		t.Fatalf("deleted node still appears: %+v", list)
	}
}

func waitFor(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if ready() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out waiting for the agent snapshot")
}

func sendWS(t *testing.T, conn *websocket.Conn, message any) {
	t.Helper()
	if err := conn.SetWriteDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := conn.WriteJSON(message); err != nil {
		t.Fatal(err)
	}
}

func expectClosed(t *testing.T, conn *websocket.Conn, expectedCode int) {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, _, err := conn.ReadMessage(); !websocket.IsCloseError(err, expectedCode) {
		t.Fatalf("WebSocket close = %v, want code %d", err, expectedCode)
	}
}
