package api

import (
	"errors"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"pulse-relay/internal/db"
)

var (
	errPasskeyOrigin = errors.New("passkey requires the panel HTTPS origin or localhost")
	errPasskeyIP     = errors.New("use localhost instead of 127.0.0.1 for passkeys")
)

func requestScheme(r *http.Request) string {
	// Tunnel proxies terminate TLS and supply a single X-Forwarded-Proto value.
	if values := r.Header.Values("X-Forwarded-Proto"); r.TLS != nil ||
		(len(values) == 1 && values[0] == "https") {
		return "https"
	}
	return "http"
}

func canonicalPasskeyOrigin(raw string) (origin, host string) {
	origin, ok := panelOrigin(raw)
	if !ok {
		return "", ""
	}
	u, _ := url.Parse(origin)
	host = strings.ToLower(u.Hostname())
	if u.Scheme == "http" && host != "localhost" && host != "127.0.0.1" {
		return "", ""
	}
	port := u.Port()
	authority := strings.ToLower(u.Host)
	if (port == "443" && u.Scheme == "https") || (port == "80" && u.Scheme == "http") {
		authority = strings.TrimSuffix(authority, ":"+port)
	}
	return u.Scheme + "://" + authority, host
}

func resolvePasskeyOrigin(r *http.Request, externalURL string) (string, string, error) {
	// Host is the request authority. Never derive it from X-Forwarded-Host or Origin.
	if strings.ContainsAny(r.Host, "/?#@") {
		return "", "", errPasskeyOrigin
	}
	origin, host := canonicalPasskeyOrigin(requestScheme(r) + "://" + r.Host)
	if origin == "" {
		return "", "", errPasskeyOrigin
	}
	if values := r.Header.Values("Origin"); len(values) != 0 {
		supplied, _ := canonicalPasskeyOrigin(values[0])
		if len(values) != 1 || strings.HasSuffix(values[0], "/") || supplied != origin {
			return "", "", errPasskeyOrigin
		}
	}
	if host == "127.0.0.1" {
		return "", "", errPasskeyIP
	}
	if protocol.ValidateRPID(host) != nil {
		return "", "", errPasskeyOrigin
	}
	if configured, _ := canonicalPasskeyOrigin(externalURL); configured != "" && host != "localhost" && origin != configured {
		return "", "", errPasskeyOrigin
	}
	return origin, host, nil
}

func (s *server) passkeyRP(w http.ResponseWriter, r *http.Request) (*webauthn.WebAuthn, string, bool) {
	setting, err := s.store.Setting(r.Context(), db.PanelExternalURL)
	if err != nil {
		handleDBError(w, err)
		return nil, "", false
	}
	origin, rpID, err := resolvePasskeyOrigin(r, setting.Value)
	if err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return nil, "", false
	}
	timeout := webauthn.TimeoutConfig{Timeout: passkeyChallengeTTL, Enforce: true}
	rp, err := webauthn.New(&webauthn.Config{
		RPID: rpID, RPDisplayName: "PulseRelay", RPOrigins: []string{origin},
		AttestationPreference: protocol.PreferNoAttestation,
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationPreferred,
		},
		Timeouts: webauthn.TimeoutsConfig{Login: timeout, Registration: timeout},
	})
	if err != nil {
		passkeyServerError(w, err)
		return nil, "", false
	}
	return rp, origin, true
}
