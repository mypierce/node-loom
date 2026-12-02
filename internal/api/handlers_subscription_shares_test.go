package api

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"pulse-relay/internal/db"
)

func TestPersonalSubscriptions(t *testing.T) {
	panel, store, _ := startTestServer(t)
	session := loginCookie(t, panel)
	ctx := t.Context()
	const collection = "/api/subscription/shares"

	direct := func(name, ipv4, ipv6 string) db.Route {
		t.Helper()
		node, inbound := createRouteNode(t, store, name, 8443)
		if err := store.UpdateRegistration(ctx, node.ID, node.Token, "arm64", ipv4, ipv6, ""); err != nil {
			t.Fatal(err)
		}
		route, err := store.CreateRoute(ctx, db.RouteFields{
			Name: name, Mode: db.Direct, Enabled: true, EntryNodeID: node.ID, EntryInboundID: inbound.ID,
		})
		if err != nil {
			t.Fatal(err)
		}
		return route
	}
	a := direct("Alpha", "192.0.2.1", "2001:db8::1")
	b := direct("Beta", "192.0.2.2", "")
	chain, err := store.CreateRoute(ctx, db.RouteFields{
		Name: "Chain", Mode: db.ClientChain, Enabled: true,
		EntryNodeID: a.EntryNodeID, EntryInboundID: a.EntryInboundID,
		LandingNodeID: b.EntryNodeID, LandingInboundID: b.EntryInboundID,
	})
	if err != nil {
		t.Fatal(err)
	}

	doRequest(t, panel, "GET", collection, "", nil, 401).Body.Close()
	fields := db.SubscriptionShareFields{Name: "Alice", RouteIDs: []string{a.ID, a.ID}, Enabled: true}
	share := decodeBody[db.SubscriptionShare](t, doRequest(t, panel, "POST", collection, jsonBody(t, fields), session, 201))
	if len(share.RouteIDs) != 1 || share.RouteIDs[0] != a.ID {
		t.Fatalf("unexpected share %+v", share)
	}
	path := collection + "/" + share.ID
	doRequest(t, panel, "GET", path+"/token", "", nil, 401).Body.Close()
	getToken := func(method, suffix string) string {
		t.Helper()
		return decodeBody[struct{ Token string }](t, doRequest(t, panel, method, path+suffix, "", session, 200)).Token
	}
	token := getToken("GET", "/token")
	link := "/sub/" + token
	list := string(readResponse(t, doRequest(t, panel, "GET", collection, "", session, 200)))
	if token == "" || strings.Contains(list, token) {
		t.Fatal("share token missing or exposed in the list")
	}

	clash := string(readResponse(t, doRequest(t, panel, "GET", link+"?target=clash", "", nil, 200)))
	if !strings.Contains(clash, "Alpha · IPv4") || !strings.Contains(clash, "Alpha · IPv6") ||
		strings.Contains(clash, "Beta") || strings.Contains(clash, "Chain") {
		t.Fatalf("unexpected selective Clash profile: %s", clash)
	}
	split := string(readResponse(t, doRequest(t, panel, "GET", link+"?target=clash&rules=cn-split", "", nil, 200)))
	if !strings.Contains(split, "RULE-SET,nodeloom-cn-domains,DIRECT") || !strings.Contains(split, "Alpha · IPv4") ||
		strings.Contains(split, "Beta") || strings.Contains(split, "Chain") {
		t.Fatal("online rules did not preserve personal subscription's route selection")
	}
	uri := readResponse(t, doRequest(t, panel, "GET", link+"?target=v2ray", "", nil, 200))
	decoded, err := base64.StdEncoding.DecodeString(string(uri))
	if err != nil || len(strings.Split(string(decoded), "\n")) != 2 || strings.Contains(string(decoded), "192.0.2.2") {
		t.Fatalf("unexpected selective URI profile (%v)", err)
	}

	// A failed update must preserve the old assignment and token.
	fields.RouteIDs = []string{"missing"}
	doRequest(t, panel, "PUT", path, jsonBody(t, fields), session, 400).Body.Close()
	if got := readResponse(t, doRequest(t, panel, "GET", link+"?target=clash", "", nil, 200)); string(got) != clash {
		t.Fatal("failed update changed subscription")
	}
	fields.RouteIDs = []string{chain.ID}
	doRequest(t, panel, "PUT", path, jsonBody(t, fields), session, 200).Body.Close()
	chainProfile := string(readResponse(t, doRequest(t, panel, "GET", link+"?target=clash", "", nil, 200)))
	if !strings.Contains(chainProfile, "dialer-proxy:") || !strings.Contains(chainProfile, "Chain · IPv4") ||
		strings.Contains(chainProfile, "Alpha") || strings.Contains(chainProfile, "Beta") {
		t.Fatal("chain share is missing its dialer or publishes separate direct routes")
	}
	if got := readResponse(t, doRequest(t, panel, "GET", link+"?target=v2ray", "", nil, 200)); len(got) != 0 {
		t.Fatal("client chain was exported in a single URI")
	}

	fields.RouteIDs, fields.ExpiresAt = []string{b.ID}, time.Now().Add(time.Hour).Unix()
	doRequest(t, panel, "PUT", path, jsonBody(t, fields), session, 200).Body.Close()
	response := doRequest(t, panel, "GET", link+"?target=clash", "", nil, 200)
	filename := response.Header.Get("Content-Disposition")
	if !strings.HasPrefix(filename, `attachment; filename="Node-Loom-Share-`) ||
		!strings.HasSuffix(filename, `.yaml"`) || strings.Contains(filename, fields.Name) {
		t.Errorf("personal profile should have an independent filename: %q", filename)
	}
	if got := response.Header.Get("Subscription-Userinfo"); !strings.HasSuffix(got, fmt.Sprint("expire=", fields.ExpiresAt)) {
		t.Errorf("unexpected expiration header %q", got)
	}
	if got := string(readResponse(t, response)); !strings.Contains(got, "Beta") || strings.Contains(got, "Alpha") {
		t.Fatal("changing the assignment did not update the original link")
	}

	fields.Enabled = false
	doRequest(t, panel, "PUT", path, jsonBody(t, fields), session, 200).Body.Close()
	doRequest(t, panel, "GET", link+"?target=clash", "", nil, 401).Body.Close()
	fields.Enabled, fields.ExpiresAt = true, time.Now().Add(-time.Hour).Unix()
	doRequest(t, panel, "PUT", path, jsonBody(t, fields), session, 200).Body.Close()
	doRequest(t, panel, "GET", link+"?target=clash", "", nil, 401).Body.Close()

	fields.ExpiresAt = 0
	doRequest(t, panel, "PUT", path, jsonBody(t, fields), session, 200).Body.Close()
	rotated := getToken("POST", "/rotate")
	doRequest(t, panel, "GET", link+"?target=clash", "", nil, 401).Body.Close()
	newLink := "/sub/" + rotated + "?target=clash"
	response = doRequest(t, panel, "GET", newLink, "", nil, 200)
	if next := response.Header.Get("Content-Disposition"); next == filename || strings.Contains(next, rotated) {
		t.Errorf("replacement share link did not get an independent filename: %q", next)
	}
	response.Body.Close()
	if _, err := store.DeleteRoute(ctx, b.ID); err != nil {
		t.Fatal(err)
	}
	if got := string(readResponse(t, doRequest(t, panel, "GET", newLink, "", nil, 200))); strings.Contains(got, "Beta") {
		t.Fatal("deleted route remained in the share")
	}

	global, err := store.Setting(ctx, db.SubToken)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(readResponse(t, doRequest(t, panel, "GET", "/sub/"+global.Value+"?target=clash", "", nil, 200))); !strings.Contains(got, "Alpha") {
		t.Fatal("personal share changed the administrator subscription")
	}
}

func TestRouteEndpointOptionsOmitCredentials(t *testing.T) {
	panel, store, _ := startTestServer(t)
	node, inbound := createRouteNode(t, store, "Managed", 8443)
	session := loginCookie(t, panel)
	doRequest(t, panel, "POST", "/api/external-nodes/import", `{"links":"socks5://test:secret@exit.example.test:1080#External"}`, session, 201).Body.Close()
	const path = "/api/route-options"
	doRequest(t, panel, "GET", path, "", nil, 401).Body.Close()
	response := readResponse(t, doRequest(t, panel, "GET", path, "", session, 200))
	for _, value := range []string{node.ID, inbound.ID, "Managed", "exit.example.test"} {
		if !strings.Contains(string(response), value) {
			t.Errorf("endpoint options missing %q", value)
		}
	}
	if strings.Contains(string(response), "secret") || strings.Contains(string(response), "config_json") {
		t.Fatal("endpoint options exposed credentials")
	}
}
