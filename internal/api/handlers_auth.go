package api

import (
	"net/http"
	"time"

	"pulse-relay/internal/db"
)

const (
	sessionCookie   = "pulserelay_session"
	sessionDuration = 24 * time.Hour
)

func (s *server) setSessionCookie(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.secureCookie || requestScheme(r) == "https", SameSite: http.SameSiteStrictMode,
	})
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Password string `json:"password"`
	}
	if !readJSON(w, r, &input) {
		return
	}
	if input.Password == "" || !db.VerifyPassword(s.passwordHash, input.Password) {
		writeError(w, http.StatusUnauthorized, "invalid password")
		return
	}
	s.startSession(w, r)
}

func (s *server) startSession(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	token := db.NewToken()
	old, _ := r.Cookie(sessionCookie)
	s.sessionsMu.Lock()
	for key, expires := range s.sessions {
		if !now.Before(expires) {
			delete(s.sessions, key)
		}
	}
	if old != nil {
		delete(s.sessions, old.Value)
	}
	s.sessions[token] = now.Add(sessionDuration)
	s.sessionsMu.Unlock()
	s.setSessionCookie(w, r, token, int(sessionDuration.Seconds()))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie(sessionCookie); err == nil {
		s.sessionsMu.Lock()
		delete(s.sessions, cookie.Value)
		s.sessionsMu.Unlock()
	}
	s.setSessionCookie(w, r, "", -1)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) requireLogin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.sessionToken(r) == "" {
			writeError(w, http.StatusUnauthorized, "login required")
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		next(w, r)
	}
}

func (s *server) sessionToken(r *http.Request) string {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	if expires, ok := s.sessions[cookie.Value]; ok {
		if time.Now().Before(expires) {
			return cookie.Value
		}
		delete(s.sessions, cookie.Value)
	}
	return ""
}
