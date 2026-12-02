package api

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
)

func TestSubscriptionAPIAndTokenRotation(t *testing.T) {
	panel, store, _ := startTestServer(t)
	for _, endpoint := range []struct{ method, path, body string }{
		{"GET", "/api/settings", ""}, {"PUT", "/api/settings", `{"panel_external_url":""}`},
		{"POST", "/api/settings/sub-token/rotate", ""}, {"GET", "/api/subscription/preview", ""},
	} {
		doRequest(t, panel, endpoint.method, endpoint.path, endpoint.body, nil, 401).Body.Close()
	}
	session := loginCookie(t, panel)
	initial := decodeBody[panelSettings](t, doRequest(t, panel, "GET", "/api/settings", "", session, 200))
	if initial.SubToken == "" || initial.PanelExternalURL != "" {
		t.Fatalf("initial settings = %+v", initial)
	}
	settings := decodeBody[panelSettings](t, doRequest(t, panel, "PUT", "/api/settings",
		`{"panel_external_url":" https://[2001:db8::1]:8443/ "}`, session, 200))
	if settings.PanelExternalURL != "https://[2001:db8::1]:8443" || settings.SubToken != initial.SubToken {
		t.Fatalf("settings were not saved correctly: %+v", settings)
	}
	for _, input := range []string{`{}`, `{"sub_token":"override"}`, `{"panel_external_url":"https://example.test/panel"}`,
		`{"panel_external_url":"https://a@example.test"}`, `{"panel_external_url":"https://example.test/#"}`,
		`{"panel_external_url":"https://example.test:65536"}`, `{"panel_external_url":"https://example.test;id"}`,
		`{"panel_external_url":"file:///tmp/panel"}`} {
		doRequest(t, panel, "PUT", "/api/settings", input, session, 400).Body.Close()
	}
	for _, token := range []string{strings.ToLower(initial.SubToken), "wrong"} {
		doRequest(t, panel, "GET", "/sub/"+url.PathEscape(token)+"?target=clash", "", session, 401).Body.Close()
	}
	path := "/sub/" + settings.SubToken
	doRequest(t, panel, "GET", path+"?target=other", "", nil, 400).Body.Close()
	doRequest(t, panel, "GET", path+"?target=clash&rules=unknown", "", nil, 400).Body.Close()
	doRequest(t, panel, "GET", path+"?target=v2ray&rules=cn-split", "", nil, 400).Body.Close()

	entry, entryInbound := createRouteNode(t, store, "Entry", 8443)
	landing, landingInbound := createRouteNode(t, store, "Landing", 443)
	ctx := t.Context()
	if err := store.UpdateRegistration(ctx, entry.ID, entry.Token, "arm64", "", "2001:db8::10", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.UpdateRegistration(ctx, landing.ID, landing.Token, "amd64", "192.0.2.20", "", ""); err != nil {
		t.Fatal(err)
	}
	direct := db.RouteFields{Name: "Direct", Mode: db.Direct, Enabled: true, EntryNodeID: entry.ID, EntryInboundID: entryInbound.ID}
	chain := db.RouteFields{Name: "Chain", Mode: db.ClientChain, Enabled: true, SortOrder: 1,
		EntryNodeID: entry.ID, EntryInboundID: entryInbound.ID, LandingNodeID: landing.ID, LandingInboundID: landingInbound.ID}
	disabled := chain
	disabled.Name, disabled.Enabled = "Disabled", false
	for _, route := range []db.RouteFields{chain, direct, disabled} {
		if _, err := store.CreateRoute(ctx, route); err != nil {
			t.Fatal(err)
		}
	}
	preview := decodeBody[[]compiler.PublishedRoute](t,
		doRequest(t, panel, "GET", "/api/subscription/preview", "", session, 200))
	if len(preview) != 2 || preview[0].Name != "Direct" || preview[0].Address != "[2001:db8::10]:8443" ||
		preview[1].Mode != db.ClientChain || preview[1].Address != "192.0.2.20:443" {
		t.Fatalf("preview = %+v", preview)
	}

	response := doRequest(t, panel, "GET", path+"?target=clash", "", nil, 200)
	filename := response.Header.Get("Content-Disposition")
	if response.Header.Get("Content-Type") != "text/yaml; charset=utf-8" || response.Header.Get("Subscription-Userinfo") == "" ||
		!strings.HasPrefix(filename, `attachment; filename="Node-Loom-`) || !strings.HasSuffix(filename, `.yaml"`) ||
		strings.Contains(filename, settings.SubToken) ||
		response.Header.Get("Profile-Update-Interval") != "24" || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("Clash headers = %v", response.Header)
	}
	head := doRequest(t, panel, "HEAD", path+"?target=clash", "", nil, 200)
	if got := head.Header.Get("Content-Disposition"); got != filename {
		t.Errorf("HEAD filename = %q, want %q", got, filename)
	}
	head.Body.Close()
	type clashProfile struct {
		Proxies       []map[string]any          `yaml:"proxies"`
		Mode          string                    `yaml:"mode"`
		Rules         []string                  `yaml:"rules"`
		RuleProviders map[string]map[string]any `yaml:"rule-providers"`
	}
	var profile clashProfile
	if err := yaml.Unmarshal(readResponse(t, response), &profile); err != nil {
		t.Fatal(err)
	}
	if len(profile.Proxies) != 3 || profile.Proxies[0]["name"] != "Direct" ||
		profile.Proxies[2]["dialer-proxy"] != profile.Proxies[1]["name"] {
		t.Fatalf("Clash proxies = %+v", profile.Proxies)
	}
	if len(profile.RuleProviders) != 0 || profile.Mode != "" {
		t.Fatal("existing Clash URL unexpectedly opted in to online rules")
	}
	var split clashProfile
	if err := yaml.Unmarshal(readResponse(t, doRequest(t, panel, "GET", path+"?target=clash&rules=cn-split", "", nil, 200)), &split); err != nil {
		t.Fatal(err)
	}
	wantRules := []string{"RULE-SET,nodeloom-non-cn-domains,节点选择", "RULE-SET,nodeloom-cn-domains,DIRECT",
		"RULE-SET,nodeloom-cn-ips,DIRECT,no-resolve", "MATCH,节点选择"}
	if split.Mode != "rule" || len(split.Rules) < len(wantRules) || !slices.Equal(split.Rules[len(split.Rules)-len(wantRules):], wantRules) ||
		len(split.Proxies) != len(profile.Proxies) || len(split.RuleProviders) != 3 {
		t.Fatalf("unexpected online rule configuration: mode %q, rules %v, providers %v", split.Mode, split.Rules, split.RuleProviders)
	}
	if provider := split.RuleProviders["nodeloom-cn-ips"]; provider["behavior"] != "ipcidr" || provider["proxy"] != "节点选择" ||
		provider["format"] != "mrs" || provider["interval"] != 86400 {
		t.Fatalf("unexpected IP rule provider: %v", provider)
	}
	response = doRequest(t, panel, "GET", path+"?target=v2ray", "", nil, 200)
	if response.Header.Get("Content-Type") != "text/plain; charset=utf-8" || response.Header.Get("X-NodeLoom-Skipped-Count") != "1" {
		t.Fatalf("URI headers = %v", response.Header)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(readResponse(t, response)))
	if err != nil || !strings.HasPrefix(string(decoded), "ss://") || !strings.HasSuffix(string(decoded), "@[2001:db8::10]:8443#Direct") {
		t.Fatalf("URI subscription = %q (%v)", decoded, err)
	}

	rotated := decodeBody[panelSettings](t, doRequest(t, panel, "POST", "/api/settings/sub-token/rotate", "", session, 200))
	if rotated.SubToken == "" || rotated.SubToken == settings.SubToken || rotated.PanelExternalURL != settings.PanelExternalURL {
		t.Fatalf("rotated settings = %+v", rotated)
	}
	for _, format := range []string{"clash", "v2ray"} {
		doRequest(t, panel, "GET", path+"?target="+format, "", nil, 401).Body.Close()
		doRequest(t, panel, "GET", "/sub/"+rotated.SubToken+"?target="+format, "", nil, 200).Body.Close()
	}
	cleared := decodeBody[panelSettings](t, doRequest(t, panel, "PUT", "/api/settings",
		`{"panel_external_url":""}`, session, 200))
	if cleared.PanelExternalURL != "" || cleared.SubToken != rotated.SubToken {
		t.Fatalf("cleared settings = %+v", cleared)
	}

	routes := decodeBody[[]db.RouteTopology](t, doRequest(t, panel, "GET", "/api/routes", "", session, 200))
	var directID string
	for _, route := range routes {
		if route.Mode == db.Direct {
			directID = route.ID
		}
	}
	doRequest(t, panel, "GET", "/api/routes/"+directID+"/export", "", nil, 401).Body.Close()
	doRequest(t, panel, "GET", "/api/routes/missing/export", "", session, 404).Body.Close()
	exported := decodeBody[compiler.RouteExport](t, doRequest(t, panel, "GET", "/api/routes/"+directID+"/export", "", session, 200))
	if exported.RouteID != directID || len(exported.Links) != 1 || !strings.HasPrefix(exported.Links[0].URI, "ss://") ||
		!strings.Contains(exported.Clash, "Direct") {
		t.Fatalf("unexpected route export response: %+v", exported)
	}
}

func readResponse(t *testing.T, response *http.Response) []byte {
	t.Helper()
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return body
}
