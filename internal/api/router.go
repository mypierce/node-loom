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
	ctx                    context.Context
	store                  *db.Store
	hub                    *hub.Hub
	geoIP                  *geoip.Resolver
	passwordHash           string
	passwordAttempts       passwordAttempts
	secureCookie           bool
	sessionsMu             sync.Mutex
	sessions               map[string]time.Time
	passkeyUserID          []byte
	loginChallenges        passkeyChallenges
	registrationChallenges passkeyChallenges
	passkeysMu             sync.Mutex           // Serializes credential validation, counter updates and deletion.
	topologyMu             sync.Mutex           // Serializes mutations and their dependency notifications.
	geoRetryAfter          map[string]time.Time // Guarded by topologyMu.
	externalHTTP           *http.Client
	syncingSources         map[string]bool // Guarded by topologyMu.
	ssh                    sshBridge
}

func NewRouter(ctx context.Context, store *db.Store, agents *hub.Hub, secureCookie bool) (http.Handler, error) {
	return newRouter(ctx, store, agents, secureCookie, geoip.New(geoip.Options{}))
}

func newRouter(ctx context.Context, store *db.Store, agents *hub.Hub, secureCookie bool, resolver *geoip.Resolver) (http.Handler, error) {
	return newRouterWithExternalClient(ctx, store, agents, secureCookie, resolver, externalHTTPClient())
}

func newRouterWithExternalClient(ctx context.Context, store *db.Store, agents *hub.Hub, secureCookie bool,
	resolver *geoip.Resolver, client *http.Client) (http.Handler, error) {
	setting, err := store.Setting(ctx, db.AdminPasswordHash)
	if err != nil {
		return nil, err
	}
	passkeyUser, err := store.Setting(ctx, db.PasskeyUserID)
	if err != nil {
		return nil, err
	}
	s := &server{
		ctx: ctx, store: store, hub: agents, geoIP: resolver, passwordHash: setting.Value,
		secureCookie: secureCookie, sessions: make(map[string]time.Time),
		passkeyUserID: []byte(passkeyUser.Value),
		geoRetryAfter: make(map[string]time.Time), externalHTTP: client, syncingSources: make(map[string]bool),
		ssh: sshBridge{pending: make(map[string]sshPending), slots: make(chan struct{}, 16)},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", web.Index)
	mux.HandleFunc("GET /assets/dashboard/{asset}", web.DashboardScript)
	mux.HandleFunc("GET "+proto.AgentPath, s.agent)
	mux.HandleFunc("GET "+proto.AgentSSHPath, s.agentSSH)
	mux.HandleFunc("GET /nodes/{id}/ssh", s.requireLogin(s.consolePage(false)))
	mux.HandleFunc("GET /nodes/{id}/terminal", s.requireLogin(s.consolePage(true)))
	mux.HandleFunc("GET /api/nodes/{id}/ssh/socket", s.requireLogin(s.browserConsole(false)))
	mux.HandleFunc("GET /api/nodes/{id}/terminal/socket", s.requireLogin(s.browserConsole(true)))
	mux.HandleFunc("GET /assets/ssh/{asset}", web.SSHAsset)
	mux.HandleFunc("POST /api/agent/enroll", s.enrollAgent)
	mux.HandleFunc("GET /sub/{sub_token}", s.subscription)
	mux.HandleFunc("GET /install.sh", s.installAgent)
	mux.HandleFunc("GET /dl/agent/{arch}", s.downloadAgent)
	mux.HandleFunc("POST /api/login", s.login)
	mux.HandleFunc("POST /api/logout", s.logout)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/login/passkey/begin", s.beginPasskeyLogin)
	mux.HandleFunc("POST /api/login/passkey/finish", s.finishPasskeyLogin)
	mux.HandleFunc("GET /api/passkeys", s.requireLogin(s.listPasskeys))
	mux.HandleFunc("POST /api/passkeys/register/begin", s.requireLogin(s.beginPasskeyRegistration))
	mux.HandleFunc("POST /api/passkeys/register/finish", s.requireLogin(s.finishPasskeyRegistration))
	mux.HandleFunc("DELETE /api/passkeys/{id}", s.requireLogin(s.deletePasskey))
	mux.HandleFunc("GET /api/nodes", s.requireLogin(s.listNodes))
	mux.HandleFunc("POST /api/nodes", s.requireLogin(s.createNode))
	mux.HandleFunc("GET /api/nodes/{id}", s.requireLogin(s.getNode))
	mux.HandleFunc("GET /api/nodes/{id}/suggested-name", s.requireLogin(s.suggestNodeName))
	mux.HandleFunc("PUT /api/nodes/{id}", s.requireLogin(s.updateNode))
	mux.HandleFunc("DELETE /api/nodes/{id}", s.requireLogin(s.deleteNode))
	mux.HandleFunc("GET /api/nodes/metrics", s.requireLogin(s.metrics))
	mux.HandleFunc("GET /api/nodes/{id}/inbounds", s.requireLogin(s.listInbounds))
	mux.HandleFunc("POST /api/nodes/{id}/inbounds", s.requireLogin(s.createInbound))
	mux.HandleFunc("PUT /api/inbounds/{id}", s.requireLogin(s.updateInbound))
	mux.HandleFunc("DELETE /api/inbounds/{id}", s.requireLogin(s.deleteInbound))
	mux.HandleFunc("GET /api/routes", s.requireLogin(s.listRoutes))
	mux.HandleFunc("GET /api/route-options", s.requireLogin(s.listRouteOptions))
	mux.HandleFunc("POST /api/routes", s.requireLogin(s.createRoute))
	mux.HandleFunc("POST /api/routes/batch", s.requireLogin(s.batchRoutes))
	mux.HandleFunc("PUT /api/routes/{id}", s.requireLogin(s.updateRoute))
	mux.HandleFunc("DELETE /api/routes/{id}", s.requireLogin(s.deleteRoute))
	mux.HandleFunc("GET /api/routes/{id}/export", s.requireLogin(s.exportRoute))
	mux.HandleFunc("POST /api/tools/keygen", s.requireLogin(s.keygen))
	mux.HandleFunc("GET /api/settings", s.requireLogin(s.getSettings))
	mux.HandleFunc("PUT /api/settings", s.requireLogin(s.updateSettings))
	mux.HandleFunc("POST /api/settings/sub-token/rotate", s.requireLogin(s.rotateSubToken))
	mux.HandleFunc("POST /api/settings/enroll-token/rotate", s.requireLogin(s.rotateEnrollToken))
	mux.HandleFunc("GET /api/subscription/preview", s.requireLogin(s.subscriptionPreview))
	mux.HandleFunc("GET /api/subscription/shares", s.requireLogin(s.listSubscriptionShares))
	mux.HandleFunc("POST /api/subscription/shares", s.requireLogin(s.saveSubscriptionShare))
	mux.HandleFunc("PUT /api/subscription/shares/{id}", s.requireLogin(s.saveSubscriptionShare))
	mux.HandleFunc("GET /api/subscription/shares/{id}/token", s.requireLogin(s.subscriptionShareToken))
	mux.HandleFunc("POST /api/subscription/shares/{id}/rotate", s.requireLogin(s.subscriptionShareToken))

	mux.HandleFunc("GET /api/external-sources", s.requireLogin(s.listExternalSources))
	mux.HandleFunc("POST /api/external-sources", s.requireLogin(s.createExternalSource))
	mux.HandleFunc("PUT /api/external-sources/{id}", s.requireLogin(s.updateExternalSource))
	mux.HandleFunc("POST /api/external-sources/{id}/sync", s.requireLogin(s.syncExternalSource))
	mux.HandleFunc("DELETE /api/external-sources/{id}", s.requireLogin(s.deleteExternalSource))
	mux.HandleFunc("GET /api/external-nodes", s.requireLogin(s.listExternalNodes))
	mux.HandleFunc("POST /api/external-nodes/import", s.requireLogin(s.importExternalNodes))
	mux.HandleFunc("PUT /api/external-nodes/{id}", s.requireLogin(s.updateExternalNode))
	mux.HandleFunc("DELETE /api/external-nodes/{id}", s.requireLogin(s.deleteExternalNode))
	mux.HandleFunc("POST /api/external-nodes/{id}/probe", s.requireLogin(s.probeExternalNode))
	go s.runExternalSync(ctx)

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
	return readJSONLimit(w, r, dst, 8<<10)
}

func readJSONLimit(w http.ResponseWriter, r *http.Request, dst any, limit int64) bool {
	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "application/json required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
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
	case errors.Is(err, db.ErrPortConflict), errors.Is(err, db.ErrRouteInboundConflict), errors.Is(err, db.ErrExternalStale):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, db.ErrNodeName), errors.Is(err, db.ErrNodeRole), errors.Is(err, db.ErrNodeNATMode),
		errors.Is(err, db.ErrInboundName), errors.Is(err, db.ErrInboundProtocol), errors.Is(err, db.ErrLegacyTrojan),
		errors.Is(err, db.ErrInboundPort), errors.Is(err, db.ErrInboundConfig),
		errors.Is(err, db.ErrRouteName), errors.Is(err, db.ErrRouteMode),
		errors.Is(err, db.ErrRouteFields), errors.Is(err, db.ErrRouteReference), errors.Is(err, db.ErrShareFields),
		errors.Is(err, db.ErrExternalSource), errors.Is(err, db.ErrExternalNode):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		slog.Error("database request failed", "error", err)
		writeError(w, http.StatusInternalServerError, "database error")
	}
}
