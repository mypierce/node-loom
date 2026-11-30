package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"sync"
	"time"

	"pulse-relay/internal/db"
	"pulse-relay/internal/geoip"
	"pulse-relay/internal/hub"
	"pulse-relay/internal/proto"
	"pulse-relay/web"
)

type server struct {
	ctx          context.Context
	store        *db.Store
	hub          *hub.Hub
	geoIP        *geoip.Resolver
	passwordHash string
	secureCookie bool
	sessionsMu   sync.Mutex
	sessions     map[string]time.Time
	topologyMu   sync.Mutex      // Serializes mutations and their dependency notifications.
	geoAttempted map[string]bool // Guarded by topologyMu.
}

func NewRouter(ctx context.Context, store *db.Store, agents *hub.Hub, secureCookie bool) (http.Handler, error) {
	return newRouter(ctx, store, agents, secureCookie, geoip.New(geoip.Options{}))
}

func newRouter(ctx context.Context, store *db.Store, agents *hub.Hub, secureCookie bool, resolver *geoip.Resolver) (http.Handler, error) {
	setting, err := store.Setting(ctx, db.AdminPasswordHash)
	if err != nil {
		return nil, err
	}
	s := &server{
		ctx: ctx, store: store, hub: agents, geoIP: resolver, passwordHash: setting.Value,
		secureCookie: secureCookie, sessions: make(map[string]time.Time),
		geoAttempted: make(map[string]bool),
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", web.Index)
	mux.HandleFunc("GET "+proto.AgentPath, s.agent)
	mux.HandleFunc("POST /api/agent/enroll", s.enrollAgent)
	mux.HandleFunc("GET /sub/{sub_token}", s.subscription)
	mux.HandleFunc("GET /install.sh", s.installAgent)
	mux.HandleFunc("GET /dl/agent/{arch}", s.downloadAgent)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/nodes", s.requireLogin(s.listNodes))
	mux.HandleFunc("POST /api/nodes", s.requireLogin(s.createNode))
	mux.HandleFunc("GET /api/nodes/{id}", s.requireLogin(s.getNode))
	mux.HandleFunc("PUT /api/nodes/{id}", s.requireLogin(s.updateNode))
	mux.HandleFunc("DELETE /api/nodes/{id}", s.requireLogin(s.deleteNode))
	mux.HandleFunc("GET /api/nodes/metrics", s.requireLogin(s.metrics))
	mux.HandleFunc("GET /api/nodes/{id}/inbounds", s.requireLogin(s.listInbounds))
	mux.HandleFunc("POST /api/nodes/{id}/inbounds", s.requireLogin(s.createInbound))
	mux.HandleFunc("PUT /api/inbounds/{id}", s.requireLogin(s.updateInbound))
	mux.HandleFunc("DELETE /api/inbounds/{id}", s.requireLogin(s.deleteInbound))
	mux.HandleFunc("GET /api/routes", s.requireLogin(s.listRoutes))
	mux.HandleFunc("POST /api/routes", s.requireLogin(s.createRoute))
	mux.HandleFunc("PUT /api/routes/{id}", s.requireLogin(s.updateRoute))
	mux.HandleFunc("DELETE /api/routes/{id}", s.requireLogin(s.deleteRoute))
	mux.HandleFunc("POST /api/tools/keygen", s.requireLogin(s.keygen))
	mux.HandleFunc("GET /api/settings", s.requireLogin(s.getSettings))
	mux.HandleFunc("PUT /api/settings", s.requireLogin(s.updateSettings))
	mux.HandleFunc("POST /api/settings/sub-token/rotate", s.requireLogin(s.rotateSubToken))
	mux.HandleFunc("POST /api/settings/enroll-token/rotate", s.requireLogin(s.rotateEnrollToken))
	mux.HandleFunc("GET /api/subscription/preview", s.requireLogin(s.subscriptionPreview))

	protection := http.NewCrossOriginProtection()
	protection.SetDenyHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusForbidden, "cross-origin request")
	}))
	return protection.Handler(mux), nil
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(data); err != nil {
		slog.Debug("write API response", "error", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}

func readJSON(w http.ResponseWriter, r *http.Request, dst any) bool {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "application/json required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(dst); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	if err := decoder.Decode(new(any)); !errors.Is(err, io.EOF) {
		writeError(w, http.StatusBadRequest, "expected one JSON object")
		return false
	}
	return true
}

func handleDBError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrNotFound):
		writeError(w, http.StatusNotFound, "not found")
	case errors.Is(err, db.ErrPortConflict), errors.Is(err, db.ErrRouteInboundConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, db.ErrNodeName), errors.Is(err, db.ErrNodeRole),
		errors.Is(err, db.ErrInboundName), errors.Is(err, db.ErrInboundProtocol),
		errors.Is(err, db.ErrInboundPort), errors.Is(err, db.ErrInboundConfig),
		errors.Is(err, db.ErrRouteName), errors.Is(err, db.ErrRouteMode),
		errors.Is(err, db.ErrRouteFields), errors.Is(err, db.ErrRouteReference):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		slog.Error("database request failed", "error", err)
		writeError(w, http.StatusInternalServerError, "database error")
	}
}
