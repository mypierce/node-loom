package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"pulse-relay/internal/db"
	"pulse-relay/internal/geoip"
	"pulse-relay/internal/hub"
	"pulse-relay/internal/proto"
)

func mockKoreaGeoIP(t *testing.T, onLookup func(*http.Request)) *geoip.Resolver {
	t.Helper()
	return geoip.New(geoip.Options{Transport: testGeoIPTransport(func(req *http.Request) (*http.Response, error) {
		onLookup(req)
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader(`{"success":true,"country_code":"KR","country":"South Korea","connection":{"isp":"AS31898 Oracle Corporation"}}`)),
		}, nil
	})})
}

func TestEnrollAgentIdempotencyAndRotation(t *testing.T) {
	panel, store, _ := startTestServerWithGeoIP(t, mockKoreaGeoIP(t, func(req *http.Request) {
		if req.URL.Path != "/8.8.8.8" {
			t.Errorf("GeoIP lookup = %s", req.URL)
		}
	}))
	const path = "/api/agent/enroll"
	const rotatePath = "/api/settings/enroll-token/rotate"
	cookie := loginCookie(t, panel)
	settings := decodeBody[panelSettings](t, doRequest(t, panel, "GET", "/api/settings", "", cookie, 200))
	call := func(request enrollRequest, status int) enrollResponse {
		t.Helper()
		body, err := json.Marshal(request)
		if err != nil {
			t.Fatal(err)
		}
		return decodeBody[enrollResponse](t, doRequest(t, panel, "POST", path, string(body), nil, status))
	}

	input := enrollRequest{
		EnrollToken: "wrong", MachineID: "host-1", Hostname: "seoul", OS: "linux", Arch: "amd64", IPv4: "8.8.8.8",
	}
	call(input, 401)
	input.EnrollToken = settings.EnrollToken
	created := call(input, 201)
	if created.NodeID == "" || created.NodeToken == "" || created.Name != "🇰🇷 KR · Oracle" ||
		created.NodeGeoIP != (db.NodeGeoIP{CountryCode: "KR", Country: "South Korea", ISP: "Oracle"}) {
		t.Fatalf("unexpected new node: %+v", created)
	}
	input.Name, input.Role, input.Arch, input.IPv4, input.LocalIPv4 = "Changed", "line", "arm64", "8.8.4.4", "10.0.0.15"
	if got := call(input, 200); got != created {
		t.Fatalf("repeat enrollment changed the returned node: %+v", got)
	}
	node, err := store.NodeByMachineID(t.Context(), input.MachineID)
	if err != nil || node.PublicIPv4 != "8.8.4.4" || node.LocalIPv4 != "10.0.0.15" || !node.IsNAT || node.Arch != "arm64" || node.Role != "both" {
		t.Fatalf("stored enrolled node = %+v, %v", node, err)
	}
	if nodes, err := store.ListNodes(t.Context()); err != nil || len(nodes) != 1 {
		t.Fatalf("expected one enrolled node, got %d, %v", len(nodes), err)
	}

	doRequest(t, panel, "POST", rotatePath, "", nil, 401).Body.Close()
	rotated := decodeBody[panelSettings](t, doRequest(t, panel, "POST", rotatePath, "", cookie, 200))
	if rotated.EnrollToken == "" || rotated.EnrollToken == settings.EnrollToken || rotated.SubToken != settings.SubToken {
		t.Fatal("rotation did not issue an independent enrollment token")
	}
	call(input, 401)
	doRequest(t, panel, "GET", "/install.sh?enroll="+settings.EnrollToken, "", nil, 401).Body.Close()
	input.EnrollToken = rotated.EnrollToken
	if got := call(input, 200); got != created {
		t.Fatalf("rotation changed existing node: %+v", got)
	}

	// A node behind NAT cannot discover the enrollment address on a local interface.
	conn := dialEnrolledAgent(t, panel, created.NodeToken, "")
	conn.Close()
	node, err = store.Node(t.Context(), created.NodeID)
	if err != nil || node.PublicIPv4 != "8.8.4.4" {
		t.Fatalf("registration discarded the enrolled address: %+v, %v", node, err)
	}
}

func TestRegisterAgentBackfillsGeoIP(t *testing.T) {
	panel, store, _ := startTestServerWithGeoIP(t, mockKoreaGeoIP(t, func(req *http.Request) {
		if req.URL.Path != "/8.8.8.8" {
			t.Errorf("GeoIP lookup = %s", req.URL)
		}
	}))
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: "Manually named"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateNodeGeoIP(t.Context(), node.ID, db.NodeGeoIP{CountryCode: "KR", Country: "Existing country name"}); err != nil {
		t.Fatal(err)
	}
	conn := dialEnrolledAgent(t, panel, node.Token, "8.8.8.8")
	conn.Close()
	waitFor(t, func() bool {
		current, err := store.Node(t.Context(), node.ID)
		return err == nil && current.ISP == "Oracle" && current.CountryCode == "KR" &&
			current.Country == "Existing country name" && current.Name == "Manually named"
	})
}

func TestEnrollNameAfterGeoIPBackfill(t *testing.T) {
	t.Setenv("NODELOOM_ADMIN_PASS", testPassword)
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	token, err := store.EnrollmentToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	const generated = "🇰🇷 KR · Oracle"
	for _, tc := range []struct {
		label, hostname, explicitName, editedName, fallback, want string
		reenroll, retry                                           bool
	}{
		{label: "hostname", hostname: "seoul", fallback: "seoul", want: generated},
		{label: "no hostname", fallback: "Node-Loom Agent", want: generated},
		{label: "explicit hostname", hostname: "seoul", explicitName: "seoul", fallback: "seoul", want: "seoul"},
		{label: "panel edit", hostname: "seoul", editedName: "My Seoul Node", fallback: "seoul", want: "My Seoul Node"},
		{label: "re-enrollment", hostname: "seoul", fallback: "seoul", want: generated, reenroll: true},
		{label: "retry after agent lookup fails", hostname: "seoul", fallback: "seoul", want: generated, retry: true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			var geoIPReady atomic.Bool
			timedOut := make(chan struct{}, 4)
			resolver := geoip.New(geoip.Options{Transport: testGeoIPTransport(func(*http.Request) (*http.Response, error) {
				if !geoIPReady.Load() {
					timedOut <- struct{}{}
					return nil, context.DeadlineExceeded
				}
				return &http.Response{
					StatusCode: http.StatusOK,
					Body:       io.NopCloser(strings.NewReader(`{"success":true,"country_code":"KR","country":"South Korea","connection":{"isp":"Oracle"}}`)),
				}, nil
			})})
			s := &server{
				ctx: t.Context(), store: store, hub: hub.New(nil), geoIP: resolver,
				geoRetryAfter: make(map[string]time.Time),
			}
			body, err := json.Marshal(enrollRequest{
				EnrollToken: token, MachineID: tc.label, Hostname: tc.hostname, Name: tc.explicitName, IPv4: "8.8.8.8",
			})
			if err != nil {
				t.Fatal(err)
			}
			enroll := func(wantStatus int) enrollResponse {
				t.Helper()
				req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/agent/enroll", strings.NewReader(string(body)))
				req.Header.Set("Content-Type", "application/json")
				response := httptest.NewRecorder()
				s.enrollAgent(response, req)
				if response.Code != wantStatus {
					t.Fatalf("enroll status = %d, want %d: %s", response.Code, wantStatus, response.Body)
				}
				return decodeBody[enrollResponse](t, response.Result())
			}
			created := enroll(http.StatusCreated)
			if created.Name != tc.fallback || created.NodeGeoIP != (db.NodeGeoIP{}) {
				t.Fatalf("node after GeoIP timeout = %+v", created)
			}
			node, err := store.Node(t.Context(), created.NodeID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.editedName != "" {
				node.Name = tc.editedName
				if _, err := store.UpdateNode(t.Context(), node.ID, node.NodeFields); err != nil {
					t.Fatal(err)
				}
			}
			if tc.retry {
				if _, err := s.registerAgent(t.Context(), node, nil, proto.Register{Arch: "arm64"}); err != nil {
					t.Fatal(err)
				}
				for range 4 {
					select {
					case <-timedOut:
					case <-time.After(2 * time.Second):
						t.Fatal("enrollment and first Agent lookup did not finish")
					}
				}
				geoIPReady.Store(true)
				s.topologyMu.Lock()
				retryAfter := s.geoRetryAfter[node.ID]
				s.topologyMu.Unlock()
				if retryAfter.IsZero() || !s.retryAgentGeoIP(t.Context(), node.ID, retryAfter.Add(-time.Nanosecond)) {
					t.Fatal("GeoIP retries were not kept active after a transient failure")
				}
				s.topologyMu.Lock()
				unchanged := s.geoRetryAfter[node.ID].Equal(retryAfter)
				s.topologyMu.Unlock()
				if !unchanged || !s.retryAgentGeoIP(t.Context(), node.ID, retryAfter) {
					t.Fatal("GeoIP lookup did not respect the retry deadline")
				}
			} else if tc.reenroll {
				geoIPReady.Store(true)
				updated := enroll(http.StatusOK)
				if updated.NodeID != created.NodeID || updated.NodeToken != created.NodeToken || updated.Name != tc.want {
					t.Fatalf("node after re-enrollment = %+v", updated)
				}
			} else {
				geoIPReady.Store(true)
				if _, err := s.registerAgent(t.Context(), node, nil, proto.Register{Arch: "arm64"}); err != nil {
					t.Fatal(err)
				}
			}
			if !tc.reenroll {
				waitFor(t, func() bool {
					current, err := store.Node(t.Context(), node.ID)
					return err == nil && current.ISP == "Oracle"
				})
			}
			current, err := store.Node(t.Context(), node.ID)
			if err != nil || current.Name != tc.want ||
				current.NodeGeoIP != (db.NodeGeoIP{CountryCode: "KR", Country: "South Korea", ISP: "Oracle"}) {
				t.Fatalf("node after GeoIP backfill = %+v, %v; want name %q", current, err, tc.want)
			}
		})
	}
}

func TestSuggestNodeName(t *testing.T) {
	panel, store, _ := startTestServerWithGeoIP(t, mockKoreaGeoIP(t, func(req *http.Request) {
		if req.URL.Path != "/8.8.8.8" {
			t.Errorf("unexpected GeoIP lookup = %s", req.URL)
		}
	}))
	ctx := t.Context()
	cookie := loginCookie(t, panel)
	for _, test := range []struct {
		name, address, want string
		location            db.NodeGeoIP
		status              int
	}{
		{name: "stored GeoIP", want: "🇭🇰 HK · Wawo", location: db.NodeGeoIP{CountryCode: "HK", ISP: "Wawo"}, status: 200},
		{name: "look up public IP", address: "8.8.8.8", want: "🇰🇷 KR · Oracle", status: 200},
		{name: "private IP only", address: "192.168.0.5", status: 422},
	} {
		t.Run(test.name, func(t *testing.T) {
			node, err := store.EnrollNode(ctx, db.NodeFields{Name: "wrong-hostname", Role: "landing"},
				"wrong-hostname", test.name, "arm64", test.address, "", "", test.location)
			if err != nil {
				t.Fatal(err)
			}
			path := "/api/nodes/" + node.ID
			doRequest(t, panel, "GET", path+"/suggested-name", "", nil, 401).Body.Close()
			result := decodeBody[map[string]string](t, doRequest(t, panel, "GET", path+"/suggested-name", "", cookie, test.status))
			if result["name"] != test.want {
				t.Fatalf("suggested name = %q, want %q", result["name"], test.want)
			}
			current, err := store.Node(ctx, node.ID)
			if err != nil || current != node {
				t.Fatalf("preview changed the stored node: %+v, %v", current, err)
			}
			if test.status == 200 {
				node.Name = test.want
				body, err := json.Marshal(node.NodeFields)
				if err != nil {
					t.Fatal(err)
				}
				doRequest(t, panel, "PUT", path, string(body), cookie, 200).Body.Close()
				current, err := store.Node(ctx, node.ID)
				if err != nil || current != node {
					t.Fatalf("save did not preserve node settings: %+v, %v", current, err)
				}
			}
		})
	}
}

func TestConcurrentEnrollmentWithPeerIP(t *testing.T) {
	panel, store, _ := startTestServerWithGeoIP(t, mockKoreaGeoIP(t, func(req *http.Request) {
		if req.URL.Path != "/2606:4700::1111" {
			t.Errorf("GeoIP used an address other than the peer: %s", req.URL)
		}
	}))
	token, err := store.EnrollmentToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	input := `{"enroll_token":"` + token + `","machine_id":"concurrent-host","hostname":"host"}`
	const attempts = 8
	start := make(chan struct{})
	responses := make(chan *httptest.ResponseRecorder, attempts)
	for range attempts {
		go func() {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/agent/enroll", strings.NewReader(input))
			req.RemoteAddr = "[2606:4700::1111]:1234"
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Forwarded-For", "8.8.8.8")
			response := httptest.NewRecorder()
			<-start
			panel.Config.Handler.ServeHTTP(response, req)
			responses <- response
		}()
	}
	close(start)
	var first enrollResponse
	var created int
	for i := range attempts {
		response := <-responses
		switch response.Code {
		case http.StatusCreated:
			created++
		case http.StatusOK:
		default:
			t.Errorf("enroll attempt returned %d: %s", response.Code, response.Body)
		}
		var current enrollResponse
		if err := json.Unmarshal(response.Body.Bytes(), &current); err != nil {
			t.Errorf("decode enrollment response: %v", err)
		}
		if i == 0 {
			first = current
		}
		if current != first || current.NodeID == "" || current.NodeToken == "" {
			t.Error("concurrent enrollment returned inconsistent credentials")
		}
	}
	node, err := store.NodeByMachineID(t.Context(), "concurrent-host")
	if err != nil || node.PublicIPv6 != "2606:4700::1111" || created != 1 {
		t.Fatalf("expected one new node with the peer address, got created=%d, address=%q, err=%v", created, node.PublicIPv6, err)
	}
}

func dialEnrolledAgent(t *testing.T, panel *httptest.Server, token, ipv4 string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(panel.URL, "http") + proto.AgentPath
	conn, response, err := websocket.DefaultDialer.DialContext(t.Context(), wsURL, http.Header{"Authorization": {"Bearer " + token}})
	if err != nil {
		if response != nil {
			response.Body.Close()
		}
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	report := proto.Register{Hostname: "enrollment-test", OS: "linux", Arch: "arm64", IPv4: ipv4}
	sendWS(t, conn, proto.Message[proto.Register]{Type: proto.TypeRegister, Data: report})
	readApply(t, conn)
	return conn
}
