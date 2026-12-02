package api

import (
	"errors"
	"net/http"

	"pulse-relay/internal/db"
)

func (s *server) listRoutes(w http.ResponseWriter, r *http.Request) {
	routes, err := s.store.ListRouteTopology(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, routes)
}

func (s *server) listRouteOptions(w http.ResponseWriter, r *http.Request) {
	options, err := s.store.ListRouteEndpoints(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, options)
}

func readRoute(w http.ResponseWriter, r *http.Request) (db.RouteFields, bool) {
	fields := db.RouteFields{Enabled: true}
	ok := readJSON(w, r, &fields)
	return fields, ok
}

func (s *server) createRoute(w http.ResponseWriter, r *http.Request) {
	fields, ok := readRoute(w, r)
	if !ok {
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	route, err := s.store.CreateRoute(r.Context(), fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(route.EntryNodeID)
	w.Header().Set("Location", "/api/routes/"+route.ID)
	writeJSON(w, http.StatusCreated, route)
}

func (s *server) updateRoute(w http.ResponseWriter, r *http.Request) {
	fields, ok := readRoute(w, r)
	if !ok {
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	ctx := r.Context()
	id := r.PathValue("id")
	previous, err := s.store.Route(ctx, id)
	if err != nil {
		handleDBError(w, err)
		return
	}
	route, err := s.store.UpdateRoute(ctx, id, fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(previous.EntryNodeID, route.EntryNodeID)
	writeJSON(w, http.StatusOK, route)
}

func (s *server) deleteRoute(w http.ResponseWriter, r *http.Request) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	route, err := s.store.DeleteRoute(r.Context(), r.PathValue("id"))
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(route.EntryNodeID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) batchRoutes(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Action   string   `json:"action"`
		RouteIDs []string `json:"route_ids"`
	}
	if !readJSONLimit(w, r, &input, 256<<10) {
		return
	}
	if input.Action != "disable" && input.Action != "delete" {
		writeError(w, http.StatusBadRequest, "route batch action must be disable or delete")
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	entries, err := s.store.BatchRoutes(r.Context(), input.RouteIDs, input.Action == "delete")
	if errors.Is(err, db.ErrNotFound) {
		writeError(w, http.StatusNotFound, "one or more selected routes no longer exist")
		return
	}
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(entries...)
	w.WriteHeader(http.StatusNoContent)
}
