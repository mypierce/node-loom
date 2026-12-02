package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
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
		serveSubscription(w, r, inputs, expiresAt)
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
	serveSubscription(w, r, inputs, 0)
}

func serveSubscription(w http.ResponseWriter, r *http.Request, inputs db.SubscriptionInputs, expiresAt int64) {
	query := r.URL.Query()
	target := query.Get("target")
	if target != "clash" && target != "v2ray" {
		writeError(w, http.StatusBadRequest, "target must be clash or v2ray")
		return
	}
	ruleMode := compiler.ClashRuleMode(query.Get("rules"))
	if ruleMode != compiler.ClashBasicRules && (target != "clash" || ruleMode != compiler.ClashCNSplitRules) {
		writeError(w, http.StatusBadRequest, "rules must be cn-split and is only supported for clash")
		return
	}
	var err error
	var body []byte
	var meta compiler.SubscriptionMetadata
	contentType := "text/yaml; charset=utf-8"
	if target == "clash" {
		body, err = compiler.CompileClashSubscription(inputs, ruleMode)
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
		// Clash Party uses the filename as the profile name. Give distinct links
		// distinct names without exposing their bearer tokens or share labels.
		label := "Node-Loom"
		token := r.PathValue("sub_token")
		if strings.HasPrefix(token, db.SubscriptionShareTokenPrefix) {
			label = "Node-Loom-Share"
		}
		fingerprint := sha256.Sum256([]byte(token))
		filename := fmt.Sprintf("%s-%x.yaml", label, fingerprint[:6])
		w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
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
