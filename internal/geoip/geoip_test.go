package geoip

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestLookupProvidersAndCache(t *testing.T) {
	var primary, fallback atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/who/8.8.8.8":
			primary.Add(1)
			fmt.Fprint(w, `{"success":true,"country_code":"kr","country":"South Korea","connection":{"isp":"AS31898 Oracle Corporation"}}`)
		case "/who/2606:4700::1111":
			primary.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
		case "/info/2606:4700::1111/json":
			fallback.Add(1)
			fmt.Fprint(w, `{"country":"US","org":" AS13335 Cloudflare, Inc. "}`)
		default:
			t.Errorf("unexpected GeoIP request %s", req.URL)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer mock.Close()
	resolver := New(Options{
		IPWhoURL: mock.URL + "/who/{ip}", IPInfoURL: mock.URL + "/info/{ip}/json",
		Transport: mock.Client().Transport,
	})
	for _, tc := range []struct {
		ip   string
		want Result
	}{
		{"8.8.8.8", Result{"KR", "South Korea", "Oracle"}},
		{"::ffff:8.8.8.8", Result{"KR", "South Korea", "Oracle"}},
		{"2606:4700::1111", Result{"US", "US", "Cloudflare"}},
		{"2606:4700:0:0:0:0:0:1111", Result{"US", "US", "Cloudflare"}},
		{"192.168.1.5", Result{}},
		{"100.64.2.1", Result{}},
		{"localhost", Result{}},
	} {
		if got := resolver.Lookup(t.Context(), tc.ip); got != tc.want {
			t.Errorf("Lookup(%q) = %+v, want %+v", tc.ip, got, tc.want)
		}
	}
	if primary.Load() != 2 || fallback.Load() != 1 {
		t.Fatalf("lookup counts = %d, %d", primary.Load(), fallback.Load())
	}
}

func TestCountryFlagAndCleanISP(t *testing.T) {
	for code, want := range map[string]string{" kr ": "🇰🇷", "HK": "🇭🇰", "": "", "USA": "", "K1": ""} {
		if got := CountryFlag(code); got != want {
			t.Errorf("CountryFlag(%q) = %q, want %q", code, got, want)
		}
	}
	for name, want := range map[string]string{
		"AS1234: DMIT Inc.": "DMIT", "Vultr LLC": "Vultr", "Example Co., Ltd.": "Example", "AS1234": "",
	} {
		if got := cleanISP(name); got != want {
			t.Errorf("cleanISP(%q) = %q, want %q", name, got, want)
		}
	}
}
