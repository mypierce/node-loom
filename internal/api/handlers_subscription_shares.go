package api

import (
	"net/http"

	"pulse-relay/internal/db"
)

func (s *server) listSubscriptionShares(w http.ResponseWriter, r *http.Request) {
	shares, err := s.store.ListSubscriptionShares(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, shares)
}

func (s *server) saveSubscriptionShare(w http.ResponseWriter, r *http.Request) {
	fields := db.SubscriptionShareFields{Enabled: true}
	if !readJSONLimit(w, r, &fields, 64<<10) {
		return
	}
	id := r.PathValue("id")
	share, err := s.store.SaveSubscriptionShare(r.Context(), id, fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	status := http.StatusOK
	if id == "" {
		status = http.StatusCreated
	}
	writeJSON(w, status, share)
}

func (s *server) subscriptionShareToken(w http.ResponseWriter, r *http.Request) {
	token, err := s.store.SubscriptionShareToken(r.Context(), r.PathValue("id"), r.Method == http.MethodPost)
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Token string `json:"token"`
	}{Token: token})
}
