package web

import (
	"embed"
	"html/template"
	"net/http"
)

//go:embed ssh/*
var sshFiles embed.FS

var sshHTML = template.Must(template.ParseFS(sshFiles, "ssh/index.html"))

func Console(w http.ResponseWriter, r *http.Request, nodeName string, direct bool, wsOrigin string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self' "+wsOrigin+"; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'none'")
	if r.Method != http.MethodHead {
		_ = sshHTML.Execute(w, struct {
			Name   string
			Direct bool
		}{nodeName, direct})
	}
}

func SSHAsset(w http.ResponseWriter, r *http.Request) {
	asset := r.PathValue("asset")
	var contentType, path string
	switch asset {
	case "terminal.js":
		contentType, path = "text/javascript; charset=utf-8", "ssh/terminal.js"
	case "terminal.css":
		contentType, path = "text/css; charset=utf-8", "ssh/terminal.css"
	case "xterm.js", "addon-fit.js":
		contentType, path = "text/javascript; charset=utf-8", "ssh/vendor/"+asset
	case "xterm.css":
		contentType, path = "text/css; charset=utf-8", "ssh/vendor/"+asset
	default:
		http.NotFound(w, r)
		return
	}
	body, err := sshFiles.ReadFile(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-cache")
	if r.Method != http.MethodHead {
		w.Write(body)
	}
}
