package api

import (
	"bytes"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"pulse-relay/internal/db"
)

type passkeyUser struct {
	id          []byte
	credentials []webauthn.Credential
}

func (u passkeyUser) WebAuthnID() []byte                         { return u.id }
func (u passkeyUser) WebAuthnName() string                       { return "admin" }
func (u passkeyUser) WebAuthnDisplayName() string                { return "PulseRelay Admin" }
func (u passkeyUser) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type passkeyBeginResponse struct {
	ChallengeID string `json:"challenge_id"`
	Options     any    `json:"options"`
}

type passkeyFinishRequest struct {
	ChallengeID string          `json:"challenge_id"`
	Credential  json.RawMessage `json:"credential"`
}

type authStatusResponse struct {
	Authenticated bool `json:"authenticated"`
	PasskeyCount  int  `json:"passkey_count"`
}

func (s *server) authStatus(w http.ResponseWriter, r *http.Request) {
	count, err := s.store.CountPasskeys(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, authStatusResponse{s.sessionToken(r) != "", count})
}

func (s *server) listPasskeys(w http.ResponseWriter, r *http.Request) {
	passkeys, err := s.store.ListPasskeys(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, passkeys)
}

func (s *server) deletePasskey(w http.ResponseWriter, r *http.Request) {
	s.passkeysMu.Lock()
	defer s.passkeysMu.Unlock()
	if err := s.store.DeletePasskey(r.Context(), r.PathValue("id")); err != nil {
		handleDBError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) beginPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	rp, origin, ok := s.passkeyRP(w, r)
	if !ok {
		return
	}
	options, data, err := rp.BeginDiscoverableLogin(webauthn.WithLoginOrigin(origin))
	if err != nil {
		passkeyServerError(w, err)
		return
	}
	id := s.loginChallenges.put(passkeyChallenge{data: data}, time.Now())
	writeJSON(w, http.StatusOK, passkeyBeginResponse{id, options})
}

func (s *server) beginPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Name string `json:"name"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	name := strings.TrimSpace(input.Name)
	if name == "" || utf8.RuneCountInString(name) > 120 {
		writeError(w, http.StatusBadRequest, "passkey name must be between 1 and 120 characters")
		return
	}
	token := s.sessionToken(r)
	if token == "" {
		writeError(w, http.StatusUnauthorized, "login required")
		return
	}
	rp, origin, ok := s.passkeyRP(w, r)
	if !ok {
		return
	}
	passkeys, err := s.store.ListPasskeys(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	exclusions := make([]protocol.CredentialDescriptor, 0, len(passkeys))
	for _, passkey := range passkeys {
		exclusions = append(exclusions, protocol.CredentialDescriptor{
			Type: protocol.PublicKeyCredentialType, CredentialID: passkey.CredentialID,
		})
	}
	options, data, err := rp.BeginRegistration(passkeyUser{id: s.passkeyUserID},
		webauthn.WithRegistrationOrigin(origin), webauthn.WithExclusions(exclusions))
	if err != nil {
		passkeyServerError(w, err)
		return
	}
	id := s.registrationChallenges.put(passkeyChallenge{data: data, sessionToken: token, name: name}, time.Now())
	writeJSON(w, http.StatusOK, passkeyBeginResponse{id, options})
}

func (s *server) passkeyFinish(w http.ResponseWriter, r *http.Request, challenges *passkeyChallenges) (
	*webauthn.WebAuthn, passkeyChallenge, json.RawMessage, bool,
) {
	var input passkeyFinishRequest
	if !readJSONLimit(w, r, &input, 128<<10) {
		return nil, passkeyChallenge{}, nil, false
	}
	entry, ok := challenges.take(input.ChallengeID, time.Now())
	if !ok || (entry.sessionToken != "" && entry.sessionToken != s.sessionToken(r)) {
		writeError(w, http.StatusBadRequest, "invalid or expired passkey challenge")
		return nil, passkeyChallenge{}, nil, false
	}
	rp, origin, ok := s.passkeyRP(w, r)
	if !ok {
		return nil, passkeyChallenge{}, nil, false
	}
	if entry.data.Origin != origin || entry.data.RelyingPartyID != rp.Config.RPID {
		writeError(w, http.StatusForbidden, "passkey origin changed during authentication")
		return nil, passkeyChallenge{}, nil, false
	}
	return rp, entry, input.Credential, true
}

func (s *server) finishPasskeyRegistration(w http.ResponseWriter, r *http.Request) {
	rp, entry, raw, ok := s.passkeyFinish(w, r, &s.registrationChallenges)
	if !ok {
		return
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid passkey registration")
		return
	}
	credential, err := rp.CreateCredential(passkeyUser{id: s.passkeyUserID}, *entry.data, parsed)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid passkey registration")
		return
	}
	data, err := json.Marshal(credential)
	if err != nil {
		passkeyServerError(w, err)
		return
	}
	passkey, err := s.store.CreatePasskey(r.Context(), entry.name, credential.ID, string(data))
	if errors.Is(err, db.ErrPasskeyExists) {
		writeError(w, http.StatusConflict, err.Error())
		return
	}
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, passkey)
}

func (s *server) finishPasskeyLogin(w http.ResponseWriter, r *http.Request) {
	rp, entry, raw, ok := s.passkeyFinish(w, r, &s.loginChallenges)
	if !ok {
		return
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid passkey assertion")
		return
	}
	s.passkeysMu.Lock()
	defer s.passkeysMu.Unlock()

	passkey, err := s.store.GetPasskeyByCredentialID(r.Context(), parsed.RawID)
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusUnauthorized, "invalid passkey assertion")
		return
	}
	if err != nil {
		handleDBError(w, err)
		return
	}
	var stored webauthn.Credential
	if err := json.Unmarshal([]byte(passkey.CredentialJSON), &stored); err != nil {
		passkeyServerError(w, err)
		return
	}
	_, credential, err := rp.ValidatePasskeyLogin(func(_, userHandle []byte) (webauthn.User, error) {
		if !bytes.Equal(userHandle, s.passkeyUserID) {
			return nil, errors.New("unknown passkey user")
		}
		return passkeyUser{id: s.passkeyUserID, credentials: []webauthn.Credential{stored}}, nil
	}, *entry.data, parsed)
	if err != nil || (credential.Authenticator.CloneWarning && !credential.Flags.BackupEligible) {
		writeError(w, http.StatusUnauthorized, "invalid passkey assertion")
		return
	}
	// A synced credential can report a lower counter from another device. The
	// library retains the highest count and still checks the signed BE/BS flags.
	credential.Authenticator.CloneWarning = false
	data, err := json.Marshal(credential)
	if err != nil {
		passkeyServerError(w, err)
		return
	}
	if err := s.store.UpdatePasskeyCredential(r.Context(), passkey.ID, string(data)); err != nil {
		handleDBError(w, err)
		return
	}
	s.startSession(w, r)
}

func passkeyServerError(w http.ResponseWriter, err error) {
	slog.Error("passkey request failed", "error", err)
	writeError(w, http.StatusInternalServerError, "passkey request failed")
}
