package web

import (
	"embed"
	"net/http"
	"strings"
)

//go:embed index.html
var indexHTML []byte

//go:embed dashboard/*
var dashboardFiles embed.FS

func Index(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// Alpine evaluates expressions in HTML attributes. Limit scripts to the
	// embedded same-origin files and allow expression evaluation.
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self' 'unsafe-eval'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	if r.Method != http.MethodHead {
		w.Write(indexHTML)
	}
}

func DashboardScript(w http.ResponseWriter, r *http.Request) {
	asset := r.PathValue("asset")
	if !strings.HasSuffix(asset, ".js") || strings.Contains(asset, "/") {
		http.NotFound(w, r)
		return
	}
	body, err := dashboardFiles.ReadFile("dashboard/" + asset)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if asset == "dashboard.js" {
		w.Header().Set("Cache-Control", "no-cache")
	} else {
		w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	}
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}
