package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
)

type inboundRequest struct {
	Name       string          `json:"name"`
	Protocol   string          `json:"protocol"`
	ListenPort int             `json:"listen_port"`
	ConfigJSON json.RawMessage `json:"config_json"`
	Enabled    *bool           `json:"enabled"`
}

func readInbound(w http.ResponseWriter, r *http.Request) (db.InboundFields, bool) {
	var request inboundRequest
	if !readJSON(w, r, &request) {
		return db.InboundFields{}, false
	}
	fields := db.InboundFields{Name: request.Name, Protocol: request.Protocol, ListenPort: request.ListenPort,
		ConfigJSON: request.ConfigJSON, Enabled: request.Enabled == nil || *request.Enabled}
	if err := fields.Validate(); err != nil {
		handleDBError(w, err)
		return db.InboundFields{}, false
	}
	if fields.Enabled {
		if err := compiler.ValidateParameters(fields.Protocol, fields.ConfigJSON); err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return db.InboundFields{}, false
		}
	}
	return fields, true
}

func (s *server) listInbounds(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, err := s.store.Node(r.Context(), id); err != nil {
		handleDBError(w, err)
		return
	}
	inbounds, err := s.store.ListInbounds(r.Context(), id)
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, inbounds)
}

func (s *server) createInbound(w http.ResponseWriter, r *http.Request) {
	fields, ok := readInbound(w, r)
	if !ok {
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	inbound, err := s.store.CreateInbound(r.Context(), r.PathValue("id"), fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(inbound.NodeID)
	writeJSON(w, http.StatusCreated, inbound)
}

func (s *server) updateInbound(w http.ResponseWriter, r *http.Request) {
	fields, ok := readInbound(w, r)
	if !ok {
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	id := r.PathValue("id")
	entries, err := s.store.DependentEntries(r.Context(), "", id)
	if err != nil {
		handleDBError(w, err)
		return
	}
	inbound, err := s.store.UpdateInbound(r.Context(), id, fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(append(entries, inbound.NodeID)...)
	writeJSON(w, http.StatusOK, inbound)
}

func (s *server) deleteInbound(w http.ResponseWriter, r *http.Request) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	id := r.PathValue("id")
	entries, err := s.store.DependentEntries(r.Context(), "", id)
	if err != nil {
		handleDBError(w, err)
		return
	}
	inbound, err := s.store.DeleteInbound(r.Context(), id)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(append(entries, inbound.NodeID)...)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) keygen(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Protocol   string `json:"protocol"`
		ServerName string `json:"server_name"`
	}
	if !readJSON(w, r, &request) {
		return
	}
	config, err := compiler.Generate(request.Protocol, request.ServerName)
	if err != nil {
		if errors.Is(err, db.ErrInboundProtocol) || errors.Is(err, compiler.ErrInvalidParameters) {
			writeError(w, http.StatusBadRequest, err.Error())
		} else {
			slog.Error("generate protocol parameters", "error", err)
			writeError(w, http.StatusInternalServerError, "could not generate protocol parameters")
		}
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Protocol string              `json:"protocol"`
		Config   compiler.Parameters `json:"config_json"`
	}{request.Protocol, config})
}
