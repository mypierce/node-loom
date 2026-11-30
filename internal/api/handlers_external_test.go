package api

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
	"pulse-relay/internal/geoip"
)

func TestExternalAPIRefreshAndAgentDelivery(t *testing.T) {
	var feed atomic.Value
	feed.Store("socks5://username:secret@exit.example.org:1080#External")
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("User-Agent") != "Clash.Meta (Node-Loom)" {
			t.Error("missing Clash user agent")
		}
		fmt.Fprint(w, feed.Load().(string))
	}))
	defer origin.Close()
	resolver := geoip.New(geoip.Options{Transport: testGeoIPTransport(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("no GeoIP test data")
	})})
	panel, store, agents := startTestServerWithClients(t, resolver, origin.Client())
	session := loginCookie(t, panel)
	const sources = "/api/external-sources"
	const nodes = "/api/external-nodes"
	doRequest(t, panel, "GET", sources, "", nil, 401).Body.Close()
	doRequest(t, panel, "GET", nodes, "", nil, 401).Body.Close()
	doRequest(t, panel, "POST", nodes+"/import", `{"links":"file:///private"}`, session, 400).Body.Close()
	doRequest(t, panel, "POST", sources, `{"name":"Bad","url":"file:///private"}`, session, 400).Body.Close()
	manual := decodeBody[[]db.ExternalNode](t, doRequest(t, panel, "POST", nodes+"/import",
		`{"links":"http://front.example.org:3128#Manual","role":"line"}`, session, 201))
	if len(manual) != 1 || manual[0].Role != "line" || manual[0].SourceID != "" {
		t.Fatalf("manual import = %+v", manual)
	}

	sourceFields := db.ExternalSourceFields{Name: "Feed", URL: origin.URL}
	source := decodeBody[db.ExternalSource](t, doRequest(t, panel, "POST", sources, jsonBody(t, sourceFields), session, 201))
	path := sources + "/" + source.ID
	synced := decodeBody[db.ExternalSource](t, doRequest(t, panel, "POST", path+"/sync", "", session, 200))
	if synced.LastSyncedAt == 0 || synced.LastError != "" {
		t.Fatalf("sync status = %+v", synced)
	}
	list := decodeBody[[]db.ExternalNode](t, doRequest(t, panel, "GET", nodes, "", session, 200))
	var remote db.ExternalNode
	for _, node := range list {
		if node.SourceID == source.ID {
			remote = node
		}
	}
	if len(list) != 2 || remote.Port != 1080 {
		t.Fatalf("refreshed nodes = %+v", list)
	}
	line, inbound := createRouteNode(t, store, "Line", 8443)
	entry, baseline := connectRouteAgent(t, panel, line, "198.51.100.2")
	r := db.RouteFields{Name: "External relay", Mode: db.RelaySingbox, EntryNodeID: line.ID,
		EntryInboundID: inbound.ID, LandingType: db.External, LandingExternalID: remote.ID, Enabled: true}
	route := decodeBody[db.Route](t, doRequest(t, panel, "POST", "/api/routes", jsonBody(t, r), session, 201))
	afterCreate := readAndAckRouteConfig(t, entry)
	if afterCreate.PingTargets[route.ID] != "exit.example.org:1080" || !strings.Contains(string(afterCreate.SingboxConfig), `"type":"socks"`) {
		t.Fatalf("agent relay after sync: %+v", afterCreate)
	}
	feed.Store("socks5://username:rotated@exit.example.org:1081#External")
	doRequest(t, panel, "POST", path+"/sync", "", session, 200).Body.Close()
	updated := readAndAckRouteConfig(t, entry)
	if updated.PingTargets[route.ID] != "exit.example.org:1081" || !strings.Contains(string(updated.SingboxConfig), `"password":"rotated"`) {
		t.Fatalf("agent relay after feed update: %+v", updated)
	}
	feed.Store("proxies: [{type: socks5}]")
	doRequest(t, panel, "POST", path+"/sync", "", session, 502).Body.Close()
	failed := decodeBody[[]db.ExternalSource](t, doRequest(t, panel, "GET", sources, "", session, 200))
	if len(failed) != 1 || failed[0].LastError == "" || failed[0].LastSyncedAt < synced.LastSyncedAt {
		t.Fatalf("failed fetch status: %+v", failed)
	}
	if node, err := store.ExternalNode(t.Context(), remote.ID); err != nil || node.Port != 1081 {
		t.Fatalf("failed sync replaced existing endpoint: %+v, %v", node, err)
	}

	doRequest(t, panel, "PUT", nodes+"/"+remote.ID, `{"enabled":false,"role":"both"}`, session, 200).Body.Close()
	disabled := readAndAckRouteConfig(t, entry)
	if disabled.PingTargets[route.ID] != "" || !strings.Contains(string(disabled.SingboxConfig), `"action":"reject"`) {
		t.Fatalf("disabled landing did not close the relay: %+v", disabled)
	}
	doRequest(t, panel, "PUT", nodes+"/"+remote.ID, `{"enabled":true}`, session, 200).Body.Close()
	if reenabled := readAndAckRouteConfig(t, entry); reenabled.Version != updated.Version {
		t.Fatalf("reenabled route: %+v", reenabled)
	}
	feed.Store("proxies: []")
	doRequest(t, panel, "POST", path+"/sync", "", session, 200).Body.Close()
	if removed := readAndAckRouteConfig(t, entry); removed.Version != baseline.Version {
		t.Fatalf("refresh did not remove dropped endpoints: %+v", removed)
	}
	if _, err := store.Route(t.Context(), route.ID); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("refresh left a route for a removed endpoint: %v", err)
	}

	// Use the background worker's scheduling path directly to avoid waiting for its minute tick.
	feed.Store("socks5://new.example.org:1080#New")
	sourceFields.AutoSyncHours = 1
	doRequest(t, panel, "PUT", path, jsonBody(t, sourceFields), session, 200).Body.Close()
	if _, err := store.Exec("UPDATE external_sources SET last_attempt_at = ? WHERE id = ?", time.Now().Add(-2*time.Hour).Unix(), source.ID); err != nil {
		t.Fatal(err)
	}
	worker := server{store: store, hub: agents, externalHTTP: origin.Client(), syncingSources: make(map[string]bool)}
	worker.syncDueExternalSources(t.Context())
	list = decodeBody[[]db.ExternalNode](t, doRequest(t, panel, "GET", nodes, "", session, 200))
	for _, node := range list {
		if node.SourceID == source.ID {
			remote = node
		}
	}
	if remote.Server != "new.example.org" || remote.ID == r.LandingExternalID {
		t.Fatalf("scheduled sync did not import the new node: %+v", list)
	}
	r.Mode, r.EntryInboundID, r.EntryListenPort, r.LandingExternalID = db.RelayRealm, "", 34567, remote.ID
	doRequest(t, panel, "POST", "/api/routes", jsonBody(t, r), session, 201).Body.Close()
	if realm := readAndAckRouteConfig(t, entry); !strings.Contains(realm.RealmConfig, `remote = "new.example.org:1080"`) {
		t.Fatalf("scheduled landing not configured in Realm: %+v", realm)
	}
	doRequest(t, panel, "DELETE", path, "", session, 204).Body.Close()
	if deleted := readAndAckRouteConfig(t, entry); deleted.Version != baseline.Version {
		t.Fatalf("delete did not clear Agent config: %+v", deleted)
	}

	r.LandingExternalID = manual[0].ID
	doRequest(t, panel, "POST", "/api/routes", jsonBody(t, r), session, 201).Body.Close()
	readAndAckRouteConfig(t, entry)
	doRequest(t, panel, "DELETE", nodes+"/"+manual[0].ID, "", session, 204).Body.Close()
	if deleted := readAndAckRouteConfig(t, entry); deleted.Version != baseline.Version {
		t.Fatalf("manual node delete did not clear Agent config: %+v", deleted)
	}
}

func TestExternalFetchLimitsAndPublicAddresses(t *testing.T) {
	for _, address := range []string{"127.0.0.1", "10.0.0.5", "169.254.169.254", "100.64.2.3", "::1", "::ffff:192.168.0.1", "fe80::1", "fd00::1", "64:ff9b::a00:1"} {
		if publicExternalIP(netip.MustParseAddr(address)) {
			t.Errorf("accepted nonpublic address %s", address)
		}
	}
	for _, address := range []string{"8.8.8.8", "198.18.0.2", "2606:4700:4700::1111"} {
		if !publicExternalIP(netip.MustParseAddr(address)) {
			t.Errorf("rejected public address %s", address)
		}
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/large" {
			io.WriteString(w, strings.Repeat("A", maxExternalBody+1))
		} else {
			http.Error(w, "feed unavailable", http.StatusServiceUnavailable)
		}
	}))
	defer origin.Close()
	fetch := func(url string, client *http.Client, want string) {
		t.Helper()
		source := db.ExternalSource{ExternalSourceFields: db.ExternalSourceFields{URL: url}}
		if _, err := fetchExternalSubscription(t.Context(), client, source); err == nil ||
			!strings.Contains(err.Error(), want) || strings.Contains(err.Error(), "secret-token") {
			t.Fatalf("fetch got %v, want %s without the URL token", err, want)
		}
	}
	fetch(origin.URL+"?token=secret-token", externalHTTPClient(), "public address")
	fetch(origin.URL+"/large", origin.Client(), "4 MiB")
	fetch(origin.URL+"/unavailable", origin.Client(), "HTTP 503")
}

func TestExternalProbeAPILoopback(t *testing.T) {
	panel, store, _ := startTestServer(t)
	session := loginCookie(t, panel)
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer plain.Close()
	secured := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) }))
	defer secured.Close()
	hostPort := strings.TrimPrefix(plain.URL, "http://")
	request := func(link string) db.ExternalNode {
		t.Helper()
		nodes := decodeBody[[]db.ExternalNode](t, doRequest(t, panel, "POST", "/api/external-nodes/import",
			jsonBody(t, map[string]string{"links": link}), session, 201))
		return nodes[0]
	}
	run := func(node db.ExternalNode) db.ExternalNode {
		t.Helper()
		path := "/api/external-nodes/" + node.ID + "/probe"
		probed := decodeBody[db.ExternalNode](t, doRequest(t, panel, "POST", path, "", session, 200))
		saved, err := store.ExternalNode(t.Context(), node.ID)
		if err != nil || probed.LastCheckedAt == 0 || saved.LastCheckedAt != probed.LastCheckedAt ||
			saved.LatencyMS != probed.LatencyMS || saved.LastError != probed.LastError {
			t.Fatalf("probe not saved: %+v, %+v, %v", probed, saved, err)
		}
		return probed
	}
	proxy := request("socks5://" + hostPort)
	if got := run(proxy); got.LatencyMS < 0 || got.LastError != "" {
		t.Fatalf("TCP probe = %+v", got)
	}
	if got := run(request(secured.URL + "?insecure=1")); got.LatencyMS < 0 || got.LastError != "" {
		t.Fatalf("TLS probe = %+v", got)
	}
	if got := run(request("https://" + hostPort + "?insecure=1")); got.LatencyMS != -1 || !strings.Contains(got.LastError, "TLS:") {
		t.Fatalf("plaintext server passed TLS probing: %+v", got)
	}
	plain.Close()
	if got := run(proxy); got.LatencyMS != -1 || !strings.Contains(got.LastError, "connection refused") {
		t.Fatalf("refused probe = %+v", got)
	}
	if _, err := probeExternal(t.Context(), proxy); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("refusal error = %v", err)
	}
}

func TestExternalProbeQUIC(t *testing.T) {
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	replied := make(chan error, 1)
	go func() {
		var datagram [1200]byte
		n, remote, err := listener.ReadFromUDP(datagram[:])
		if err != nil {
			replied <- err
			return
		}
		if n != len(datagram) {
			replied <- fmt.Errorf("received %d bytes, wanted 1200", n)
			return
		}
		reply := []byte{0xc0, 0, 0, 0, 0, 8}
		reply = append(reply, datagram[15:23]...)
		reply = append(reply, datagram[5:14]...)
		reply = append(reply, 0, 0, 0, 1)
		_, err = listener.WriteToUDP(reply, remote)
		replied <- err
	}()
	fields, err := compiler.ParseExternalLink("hy2://test@" + listener.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	if latency, err := probeExternal(t.Context(), db.ExternalNode{ExternalNodeFields: fields}); err != nil || latency < 0 {
		t.Fatalf("QUIC probe failed: %f, %v", latency, err)
	}
	if err := <-replied; err != nil {
		t.Fatal(err)
	}
}
