package api

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/webauthn"

	"pulse-relay/internal/db"
)

const (
	passkeyLoginPath    = "/api/login/passkey/"
	passkeyRegisterPath = "/api/passkeys/register/"
	passkeyTestHost     = "panel.example"
	passkeyTestOrigin   = "https://" + passkeyTestHost
)

type passkeyTestPanel struct {
	t       *testing.T
	handler http.Handler
	store   *db.Store
}

func newPasskeyTestPanel(t *testing.T) passkeyTestPanel {
	t.Helper()
	t.Setenv("PULSERELAY_ADMIN_PASS", testPassword)
	store, err := db.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	handler, err := NewRouter(t.Context(), store, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	return passkeyTestPanel{t, handler, store}
}

func (p passkeyTestPanel) request(method, path, body string, cookie *http.Cookie, status int) *http.Response {
	p.t.Helper()
	return p.requestFrom(method, path, body, cookie, status, passkeyTestHost, passkeyTestOrigin, "https")
}

func (p passkeyTestPanel) requestFrom(method, path, body string, cookie *http.Cookie, status int, host, origin, scheme string) *http.Response {
	p.t.Helper()
	r := httptest.NewRequestWithContext(p.t.Context(), method, path, strings.NewReader(body))
	r.Host = host
	r.Header.Set("Origin", origin)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.Header.Set("X-Forwarded-Proto", scheme)
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		r.AddCookie(cookie)
	}
	w := httptest.NewRecorder()
	p.handler.ServeHTTP(w, r)
	if w.Code != status {
		p.t.Fatalf("%s %s = %d, want %d: %s", method, path, w.Code, status, w.Body.String())
	}
	return w.Result()
}

func (p passkeyTestPanel) passwordLogin() *http.Cookie {
	p.t.Helper()
	response := p.request("POST", "/api/login", `{"password":"`+testPassword+`"}`, nil, 204)
	defer response.Body.Close()
	return assertPasskeyCookie(p.t, response)
}

func assertPasskeyCookie(t *testing.T, response *http.Response) *http.Cookie {
	t.Helper()
	cookies := response.Cookies()
	if len(cookies) != 1 || cookies[0].Name != sessionCookie || cookies[0].Value == "" ||
		cookies[0].Path != "/" || cookies[0].MaxAge != int(sessionDuration.Seconds()) ||
		!cookies[0].HttpOnly || !cookies[0].Secure || cookies[0].SameSite != http.SameSiteStrictMode {
		t.Fatalf("unexpected session cookie attributes: %s", response.Header.Get("Set-Cookie"))
	}
	return cookies[0]
}

type passkeyTestBegin[T any] struct {
	ID      string `json:"challenge_id"`
	Options T      `json:"options"`
}

type virtualPasskey struct {
	key        *ecdsa.PrivateKey
	id         []byte
	userHandle []byte
}

func newVirtualPasskey(t *testing.T) *virtualPasskey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 32)
	rand.Read(id)
	return &virtualPasskey{key: key, id: id}
}

func passkeyJSON(t *testing.T, value any) []byte {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func passkeyCBOR(t *testing.T, value any) []byte {
	t.Helper()
	data, err := webauthncbor.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func passkeyAuthData(rpID string, flags protocol.AuthenticatorFlags, count uint32) []byte {
	hash := sha256.Sum256([]byte(rpID))
	data := append(hash[:], byte(flags))
	return binary.BigEndian.AppendUint32(data, count)
}

func (v *virtualPasskey) finishBody(t *testing.T, id string, fields map[string]any) string {
	t.Helper()
	encodedID := protocol.URLEncodedBase64(v.id).String()
	return string(passkeyJSON(t, map[string]any{
		"challenge_id": id,
		"credential": map[string]any{
			"id": encodedID, "rawId": encodedID, "type": "public-key",
			"clientExtensionResults": map[string]any{}, "response": fields,
		},
	}))
}

func (v *virtualPasskey) registration(t *testing.T, begin passkeyTestBegin[protocol.CredentialCreation], flags protocol.AuthenticatorFlags) string {
	t.Helper()
	options := begin.Options.Response
	handle, ok := options.User.ID.(string)
	if !ok {
		t.Fatalf("WebAuthn user handle = %T", options.User.ID)
	}
	var err error
	v.userHandle, err = base64.RawURLEncoding.DecodeString(handle)
	if err != nil || len(v.userHandle) == 0 {
		t.Fatalf("invalid user handle: %v", err)
	}
	authData := passkeyAuthData(options.RelyingParty.ID, flags|protocol.FlagAttestedCredentialData, 0)
	authData = append(authData, make([]byte, 16)...) // AAGUID for anonymized attestation.
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(v.id)))
	authData = append(authData, v.id...)
	x, y := make([]byte, 32), make([]byte, 32)
	authData = append(authData, passkeyCBOR(t, map[int]any{
		1: 2, 3: -7, -1: 1, -2: v.key.X.FillBytes(x), -3: v.key.Y.FillBytes(y),
	})...)
	return v.finishBody(t, begin.ID, map[string]any{
		"clientDataJSON": protocol.URLEncodedBase64(passkeyJSON(t, protocol.CollectedClientData{
			Type: protocol.CreateCeremony, Challenge: options.Challenge.String(), Origin: passkeyTestOrigin,
		})),
		"attestationObject": protocol.URLEncodedBase64(passkeyCBOR(t, map[string]any{
			"fmt": "none", "authData": authData, "attStmt": map[string]any{},
		})),
		"transports": []string{"internal", "hybrid"},
	})
}

func (v *virtualPasskey) assertion(t *testing.T, begin passkeyTestBegin[protocol.CredentialAssertion],
	origin string, flags protocol.AuthenticatorFlags, count uint32,
) string {
	t.Helper()
	options := begin.Options.Response
	authData := passkeyAuthData(options.RelyingPartyID, flags, count)
	clientData := passkeyJSON(t, protocol.CollectedClientData{
		Type: protocol.AssertCeremony, Challenge: options.Challenge.String(), Origin: origin,
	})
	clientHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(authData, clientHash[:]...))
	signature, err := ecdsa.SignASN1(rand.Reader, v.key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return v.finishBody(t, begin.ID, map[string]any{
		"clientDataJSON": protocol.URLEncodedBase64(clientData), "authenticatorData": protocol.URLEncodedBase64(authData),
		"signature": protocol.URLEncodedBase64(signature), "userHandle": protocol.URLEncodedBase64(v.userHandle),
	})
}

func (p passkeyTestPanel) beginRegistration(cookie *http.Cookie) passkeyTestBegin[protocol.CredentialCreation] {
	p.t.Helper()
	return decodeBody[passkeyTestBegin[protocol.CredentialCreation]](p.t,
		p.request("POST", passkeyRegisterPath+"begin", `{"name":"  我的 MacBook  "}`, cookie, 200))
}

func (p passkeyTestPanel) beginLogin() passkeyTestBegin[protocol.CredentialAssertion] {
	p.t.Helper()
	return decodeBody[passkeyTestBegin[protocol.CredentialAssertion]](p.t,
		p.request("POST", passkeyLoginPath+"begin", "", nil, 200))
}

func TestPasskeyLifecycle(t *testing.T) {
	p := newPasskeyTestPanel(t)
	for _, path := range []string{passkeyRegisterPath + "begin", passkeyRegisterPath + "finish"} {
		p.request("POST", path, `{}`, nil, 401).Body.Close()
	}
	p.request("GET", "/api/passkeys", "", nil, 401).Body.Close()
	p.request("DELETE", "/api/passkeys/unknown", "", nil, 401).Body.Close()

	status := func(cookie *http.Cookie, want authStatusResponse) {
		t.Helper()
		response := p.request("GET", "/api/auth/status", "", cookie, 200)
		if response.Header.Get("Cache-Control") != "no-store" {
			t.Fatal("auth status is cacheable")
		}
		if got := decodeBody[authStatusResponse](t, response); got != want {
			t.Fatalf("auth status = %+v, want %+v", got, want)
		}
	}
	status(nil, authStatusResponse{})
	admin := p.passwordLogin()
	status(admin, authStatusResponse{Authenticated: true})
	begin := p.beginRegistration(admin)
	selection := begin.Options.Response.AuthenticatorSelection
	if begin.Options.Response.RelyingParty.ID != passkeyTestHost || begin.Options.Response.Timeout != 300000 ||
		selection.ResidentKey != protocol.ResidentKeyRequirementRequired ||
		selection.UserVerification != protocol.VerificationPreferred || selection.AuthenticatorAttachment != "" {
		t.Fatalf("unexpected registration options: %+v", begin.Options.Response)
	}
	device := newVirtualPasskey(t)
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified | protocol.FlagBackupEligible
	registration := device.registration(t, begin, flags)
	p.request("POST", passkeyRegisterPath+"finish", registration, nil, 401).Body.Close()
	created := decodeBody[db.Passkey](t, p.request("POST", passkeyRegisterPath+"finish", registration, admin, 201))
	if created.ID == "" || created.Name != "我的 MacBook" || created.CreatedAt <= 0 || created.LastUsedAt != 0 {
		t.Fatalf("unexpected registered passkey: %+v", created)
	}
	p.request("POST", passkeyRegisterPath+"finish", registration, admin, 400).Body.Close()
	duplicateBegin := p.beginRegistration(admin)
	excluded := duplicateBegin.Options.Response.CredentialExcludeList
	if len(excluded) != 1 || string(excluded[0].CredentialID) != string(device.id) {
		t.Fatalf("registration did not exclude existing credential: %v", excluded)
	}
	p.request("POST", passkeyRegisterPath+"finish", device.registration(t, duplicateBegin, flags), admin, 409).Body.Close()

	otherAdmin := p.passwordLogin()
	wrongSession := device.registration(t, p.beginRegistration(admin), flags)
	p.request("POST", passkeyRegisterPath+"finish", wrongSession, otherAdmin, 400).Body.Close()
	p.request("POST", passkeyRegisterPath+"finish", wrongSession, admin, 400).Body.Close()

	p.request("POST", "/api/logout", "", admin, 204).Body.Close()
	status(admin, authStatusResponse{PasskeyCount: 1})
	beginLogin := p.beginLogin()
	if options := beginLogin.Options.Response; options.RelyingPartyID != passkeyTestHost ||
		len(options.AllowedCredentials) != 0 || options.UserVerification != protocol.VerificationPreferred || options.Timeout != 300000 {
		t.Fatalf("unexpected discoverable login options: %+v", options)
	}
	assertion := device.assertion(t, beginLogin, passkeyTestOrigin, flags|protocol.FlagBackupState, 7)
	response := p.request("POST", passkeyLoginPath+"finish", assertion, nil, 204)
	session := assertPasskeyCookie(t, response)
	response.Body.Close()
	p.request("POST", passkeyLoginPath+"finish", assertion, nil, 400).Body.Close()
	status(session, authStatusResponse{Authenticated: true, PasskeyCount: 1})
	p.request("GET", "/api/nodes", "", session, 200).Body.Close()

	storedCredential := func(wantCount uint32, backupState bool) db.Passkey {
		t.Helper()
		row, err := p.store.GetPasskeyByCredentialID(t.Context(), device.id)
		if err != nil {
			t.Fatal(err)
		}
		var credential webauthn.Credential
		if err := json.Unmarshal([]byte(row.CredentialJSON), &credential); err != nil {
			t.Fatal(err)
		}
		if row.LastUsedAt < row.CreatedAt || row.LastUsedAt == 0 || credential.Authenticator.SignCount != wantCount ||
			credential.Authenticator.CloneWarning || !credential.Flags.BackupEligible || credential.Flags.BackupState != backupState {
			t.Fatalf("last_used_at = %d, authenticator = %+v, flags = %+v", row.LastUsedAt, credential.Authenticator, credential.Flags)
		}
		return row
	}
	row := storedCredential(7, true)
	list := decodeBody[[]map[string]any](t, p.request("GET", "/api/passkeys", "", session, 200))
	if len(list) != 1 || len(list[0]) != 4 || list[0]["id"] != created.ID || list[0]["last_used_at"] != float64(row.LastUsedAt) {
		t.Fatalf("unexpected public passkey metadata: %+v", list)
	}

	// A synced device can use a lower counter and change its backup state.
	synced := device.assertion(t, p.beginLogin(), passkeyTestOrigin, flags, 0)
	response = p.request("POST", passkeyLoginPath+"finish", synced, session, 204)
	newSession := assertPasskeyCookie(t, response)
	response.Body.Close()
	status(session, authStatusResponse{PasskeyCount: 1})
	status(newSession, authStatusResponse{Authenticated: true, PasskeyCount: 1})
	storedCredential(7, false)

	// Changing eligibility or declaring backup state without eligibility is invalid.
	for _, badFlags := range []protocol.AuthenticatorFlags{
		flags &^ protocol.FlagBackupEligible,
		flags&^protocol.FlagBackupEligible | protocol.FlagBackupState,
	} {
		body := device.assertion(t, p.beginLogin(), passkeyTestOrigin, badFlags, 8)
		p.request("POST", passkeyLoginPath+"finish", body, nil, 401).Body.Close()
	}
	storedCredential(7, false)
	p.request("DELETE", "/api/passkeys/"+created.ID, "", newSession, 204).Body.Close()
	p.request("DELETE", "/api/passkeys/"+created.ID, "", newSession, 404).Body.Close()
	if _, err := p.store.GetPasskeyByCredentialID(t.Context(), device.id); !errors.Is(err, db.ErrNotFound) {
		t.Fatalf("credential after deletion: %v", err)
	}
	status(nil, authStatusResponse{})
	body := device.assertion(t, p.beginLogin(), passkeyTestOrigin, flags, 8)
	p.request("POST", passkeyLoginPath+"finish", body, nil, 401).Body.Close()
}

func TestPasskeyRejectsReplayAndWrongOrigin(t *testing.T) {
	p := newPasskeyTestPanel(t)
	device := newVirtualPasskey(t)
	admin := p.passwordLogin()
	flags := protocol.FlagUserPresent | protocol.FlagUserVerified
	p.request("POST", passkeyRegisterPath+"finish", device.registration(t, p.beginRegistration(admin), flags), admin, 201).Body.Close()

	begin := p.beginLogin()
	valid := device.assertion(t, begin, passkeyTestOrigin, flags, 1)
	malformed := string(passkeyJSON(t, map[string]any{"challenge_id": begin.ID, "credential": nil}))
	p.request("POST", passkeyLoginPath+"finish", malformed, nil, 400).Body.Close()
	p.request("POST", passkeyLoginPath+"finish", valid, nil, 400).Body.Close()

	begin = p.beginLogin()
	valid = device.assertion(t, begin, passkeyTestOrigin, flags, 1)
	p.requestFrom("POST", passkeyLoginPath+"finish", valid, nil, 403, "localhost:9420", "http://localhost:9420", "http").Body.Close()
	p.request("POST", passkeyLoginPath+"finish", valid, nil, 400).Body.Close()

	for _, variant := range []string{"https://other.example", "http://" + passkeyTestHost, passkeyTestOrigin + ":8443"} {
		forged := device.assertion(t, p.beginLogin(), variant, flags, 1)
		p.request("POST", passkeyLoginPath+"finish", forged, nil, 401).Body.Close()
	}
	p.request("POST", passkeyLoginPath+"finish", device.assertion(t, p.beginLogin(), passkeyTestOrigin, flags, 1), nil, 204).Body.Close()
	p.request("POST", passkeyLoginPath+"finish", device.assertion(t, p.beginLogin(), passkeyTestOrigin, flags, 1), nil, 401).Body.Close()
}

func TestPasskeyOriginResolution(t *testing.T) {
	origin := passkeyTestOrigin
	for _, tc := range []struct {
		name, host, origin, configured string
		forwarded                      []string
		tls                            bool
		wantOrigin, wantRP             string
		wantErr                        error
	}{
		{name: "configured tunnel", host: passkeyTestHost, origin: origin, configured: origin, forwarded: []string{"https"}, wantOrigin: origin, wantRP: passkeyTestHost},
		{name: "dynamic tunnel and port", host: passkeyTestHost + ":8443", origin: origin + ":8443", forwarded: []string{"https"}, wantOrigin: origin + ":8443", wantRP: passkeyTestHost},
		{name: "direct TLS", host: passkeyTestHost, origin: origin, tls: true, wantOrigin: origin, wantRP: passkeyTestHost},
		{name: "default HTTPS port", host: passkeyTestHost + ":443", origin: origin, tls: true, wantOrigin: origin, wantRP: passkeyTestHost},
		{name: "localhost fallback", host: "localhost:9420", origin: "http://localhost:9420", configured: origin, wantOrigin: "http://localhost:9420", wantRP: "localhost"},
		{name: "loopback IP guidance", host: "127.0.0.1:9420", origin: "http://127.0.0.1:9420", wantErr: errPasskeyIP},
		{name: "plain HTTP LAN", host: "192.168.0.2:9420", origin: "http://192.168.0.2:9420", wantErr: errPasskeyOrigin},
		{name: "unconfigured alias", host: "alias.example", origin: "https://alias.example", configured: origin, forwarded: []string{"https"}, wantErr: errPasskeyOrigin},
		{name: "host mismatch", host: "other.example", origin: origin, configured: origin, forwarded: []string{"https"}, wantErr: errPasskeyOrigin},
		{name: "scheme mismatch", host: passkeyTestHost, origin: origin, wantErr: errPasskeyOrigin},
		{name: "port mismatch", host: passkeyTestHost + ":8443", origin: origin, forwarded: []string{"https"}, wantErr: errPasskeyOrigin},
		{name: "duplicate forwarded proto", host: passkeyTestHost, origin: origin, forwarded: []string{"https", "http"}, wantErr: errPasskeyOrigin},
		{name: "forwarded proto chain", host: passkeyTestHost, origin: origin, forwarded: []string{"https,http"}, wantErr: errPasskeyOrigin},
		{name: "malformed origin", host: passkeyTestHost, origin: origin + "/path", tls: true, wantErr: errPasskeyOrigin},
	} {
		t.Run(tc.name, func(t *testing.T) {
			request := httptest.NewRequest("POST", "/", nil)
			request.Host = tc.host
			request.Header.Set("Origin", tc.origin)
			request.Header.Set("X-Forwarded-Host", passkeyTestHost)
			request.Header["X-Forwarded-Proto"] = tc.forwarded
			if tc.tls {
				request.TLS = &tls.ConnectionState{}
			}
			gotOrigin, gotRP, err := resolvePasskeyOrigin(request, tc.configured)
			if gotOrigin != tc.wantOrigin || gotRP != tc.wantRP || !errors.Is(err, tc.wantErr) {
				t.Fatalf("resolve origin = (%q, %q, %v), want (%q, %q, %v)", gotOrigin, gotRP, err, tc.wantOrigin, tc.wantRP, tc.wantErr)
			}
		})
	}
	p := newPasskeyTestPanel(t)
	if err := p.store.SetSetting(t.Context(), db.PanelExternalURL, origin); err != nil {
		t.Fatal(err)
	}
	if got := p.beginLogin().Options.Response.RelyingPartyID; got != passkeyTestHost {
		t.Fatalf("configured tunnel RP ID = %q", got)
	}
	local := decodeBody[passkeyTestBegin[protocol.CredentialAssertion]](t, p.requestFrom("POST",
		passkeyLoginPath+"begin", "", nil, 200, "localhost:9420", "http://localhost:9420", "http"))
	if local.Options.Response.RelyingPartyID != "localhost" {
		t.Fatalf("localhost RP ID = %q", local.Options.Response.RelyingPartyID)
	}
	p.requestFrom("POST", passkeyLoginPath+"begin", "", nil, 403, passkeyTestHost, "https://spoof.example", "https").Body.Close()
}

func TestPasskeyChallengeStore(t *testing.T) {
	var challenges passkeyChallenges
	now := time.Now()
	entry := passkeyChallenge{data: &webauthn.SessionData{Expires: now.Add(passkeyChallengeTTL)}}
	id := challenges.put(entry, now)
	if _, ok := challenges.take(id, now.Add(passkeyChallengeTTL)); ok || len(challenges.pending) != 0 {
		t.Fatal("expired challenge could be used or was retained")
	}

	id = challenges.put(entry, now)
	var used atomic.Int32
	var workers sync.WaitGroup
	for range 16 {
		workers.Go(func() {
			if _, ok := challenges.take(id, now); ok {
				used.Add(1)
			}
		})
	}
	workers.Wait()
	if used.Load() != 1 {
		t.Fatalf("concurrent uses of one challenge = %d", used.Load())
	}

	first := challenges.put(entry, now)
	fresh := passkeyChallenge{data: &webauthn.SessionData{Expires: entry.data.Expires.Add(time.Second)}}
	for range maxPasskeyChallenges {
		challenges.put(fresh, now)
	}
	if len(challenges.pending) != maxPasskeyChallenges {
		t.Fatalf("pending size = %d", len(challenges.pending))
	}
	if _, ok := challenges.take(first, now); ok {
		t.Fatal("oldest challenge was not evicted")
	}
	later := now.Add(passkeyChallengeTTL + time.Second)
	challenges.put(passkeyChallenge{data: &webauthn.SessionData{Expires: later.Add(passkeyChallengeTTL)}}, later)
	if len(challenges.pending) != 1 {
		t.Fatalf("expired challenges were not pruned: %d pending", len(challenges.pending))
	}
}
