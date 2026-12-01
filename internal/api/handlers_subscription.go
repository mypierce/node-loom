package api

import (
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
)

func (s *server) subscription(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	raw := r.PathValue("sub_token")
	if strings.HasPrefix(raw, db.SubscriptionShareTokenPrefix) {
		inputs, expiresAt, err := s.store.SharedSubscriptionInputs(ctx, raw)
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid subscription token")
			return
		}
		if err != nil {
			handleDBError(w, err)
			return
		}
		serveSubscription(w, r.URL.Query().Get("target"), inputs, expiresAt)
		return
	}
	token, err := s.store.Setting(ctx, db.SubToken)
	if err != nil {
		handleDBError(w, err)
		return
	}
	if subtle.ConstantTimeCompare([]byte(raw), []byte(token.Value)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid subscription token")
		return
	}
	inputs, err := s.store.SubscriptionInputs(ctx)
	if err != nil {
		handleDBError(w, err)
		return
	}
	serveSubscription(w, r.URL.Query().Get("target"), inputs, 0)
}

func serveSubscription(w http.ResponseWriter, target string, inputs db.SubscriptionInputs, expiresAt int64) {
	if target != "clash" && target != "v2ray" {
		writeError(w, http.StatusBadRequest, "target must be clash or v2ray")
		return
	}
	var err error
	var body []byte
	var meta compiler.SubscriptionMetadata
	contentType := "text/yaml; charset=utf-8"
	if target == "clash" {
		body, err = compiler.CompileClashSubscription(inputs)
	} else {
		body, meta, err = compiler.CompileURISubscription(inputs)
		contentType = "text/plain; charset=utf-8"
	}
	if err != nil {
		slog.Error("compile subscription", "error", err)
		writeError(w, http.StatusInternalServerError, "subscription compilation failed")
		return
	}
	if target == "clash" {
		w.Header().Set("Subscription-Userinfo", "upload=0; download=0; total=0; expire="+strconv.FormatInt(expiresAt, 10))
		w.Header().Set("Profile-Update-Interval", "24")
	} else {
		w.Header().Set("X-NodeLoom-Skipped-Count", strconv.Itoa(meta.SkippedCount))
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(body)
}

func (s *server) subscriptionPreview(w http.ResponseWriter, r *http.Request) {
	inputs, err := s.store.SubscriptionInputs(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, compiler.PreviewSubscription(inputs))
}

func (s *server) exportRoute(w http.ResponseWriter, r *http.Request) {
	inputs, err := s.store.SubscriptionInputs(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	exported, err := compiler.CompileRouteExport(inputs, r.PathValue("id"))
	if errors.Is(err, db.ErrNotFound) {
		handleDBError(w, err)
		return
	}
	if errors.Is(err, compiler.ErrRouteExportUnavailable) {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err != nil {
		slog.Error("export route", "route_id", r.PathValue("id"), "error", err)
		writeError(w, http.StatusInternalServerError, "route export failed")
		return
	}
	writeJSON(w, http.StatusOK, exported)
}
