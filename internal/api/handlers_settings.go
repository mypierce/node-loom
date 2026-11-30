package api

import (
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"pulse-relay/internal/db"
)

type panelSettings struct {
	PanelExternalURL string `json:"panel_external_url"`
	SubToken         string `json:"sub_token"`
	EnrollToken      string `json:"enroll_token"`
}

func (s *server) getSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	origin, err := s.store.Setting(ctx, db.PanelExternalURL)
	if err != nil {
		handleDBError(w, err)
		return
	}
	token, err := s.store.Setting(ctx, db.SubToken)
	if err != nil {
		handleDBError(w, err)
		return
	}
	enrollToken, err := s.store.EnrollmentToken(ctx)
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, panelSettings{PanelExternalURL: origin.Value, SubToken: token.Value, EnrollToken: enrollToken})
}

func (s *server) updateSettings(w http.ResponseWriter, r *http.Request) {
	var input struct {
		PanelExternalURL *string `json:"panel_external_url"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if input.PanelExternalURL == nil {
		writeError(w, http.StatusBadRequest, "panel_external_url is required")
		return
	}
	raw := strings.TrimSpace(*input.PanelExternalURL)
	origin, ok := panelOrigin(raw)
	if raw != "" && !ok {
		writeError(w, http.StatusBadRequest, "panel_external_url must be an HTTP or HTTPS origin")
		return
	}
	if err := s.store.SetSetting(r.Context(), db.PanelExternalURL, origin); err != nil {
		handleDBError(w, err)
		return
	}
	s.getSettings(w, r)
}

func (s *server) rotateSubToken(w http.ResponseWriter, r *http.Request) {
	if err := s.store.SetSetting(r.Context(), db.SubToken, db.NewToken()); err != nil {
		handleDBError(w, err)
		return
	}
	s.getSettings(w, r)
}

func (s *server) rotateEnrollToken(w http.ResponseWriter, r *http.Request) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	if err := s.store.RotateEnrollmentToken(r.Context()); err != nil {
		handleDBError(w, err)
		return
	}
	s.getSettings(w, r)
}

var originHostname = regexp.MustCompile(`^[a-zA-Z0-9.-]+$`)

func panelOrigin(raw string) (string, bool) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.User != nil ||
		strings.ContainsAny(raw, "?#") || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", false
	}
	host := u.Hostname()
	if ip := net.ParseIP(host); ip == nil && !originHostname.MatchString(host) {
		return "", false
	}
	authority := host
	if port := u.Port(); port != "" {
		number, err := strconv.Atoi(port)
		if err != nil || number < 1 || number > 65535 {
			return "", false
		}
		authority = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		authority = "[" + host + "]"
	}
	if authority != u.Host {
		return "", false
	}
	return u.Scheme + "://" + authority, true
}
