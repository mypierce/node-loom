package api

import (
	"bytes"
	"errors"
	"log/slog"
	"net/http"
	"os"

	"pulse-relay/internal/db"
	"pulse-relay/scripts"
)

func (s *server) installAgent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	node, err := s.store.NodeByToken(ctx, r.URL.Query().Get("token"))
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid node token")
		return
	}
	if err != nil {
		handleDBError(w, err)
		return
	}
	setting, err := s.store.Setting(ctx, db.PanelExternalURL)
	if err != nil {
		handleDBError(w, err)
		return
	}
	raw := setting.Value
	if raw == "" {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		raw = scheme + "://" + r.Host
	}
	origin, ok := panelOrigin(raw)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid panel origin")
		return
	}

	var body bytes.Buffer
	data := struct{ PanelURL, NodeToken string }{origin, node.Token}
	if err := scripts.InstallAgent.Execute(&body, data); err != nil {
		slog.Error("render agent installer", "error", err)
		writeError(w, http.StatusInternalServerError, "installer rendering failed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(body.Bytes())
}

func (s *server) downloadAgent(w http.ResponseWriter, r *http.Request) {
	arch := r.PathValue("arch")
	if arch != "amd64" && arch != "arm64" {
		http.NotFound(w, r)
		return
	}
	filename := "pulserelay-agent-linux-" + arch
	dist, err := os.OpenRoot("dist")
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer dist.Close()
	info, err := dist.Stat(filename)
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	file, err := dist.Open(filename)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	http.ServeContent(w, r, filename, info.ModTime(), file)
}
