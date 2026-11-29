package api

import (
	"net/http"

	"pulse-relay/internal/db"
	"pulse-relay/internal/hub"
)

type nodeWithToken struct {
	db.Node
	Token string `json:"token"`
}

type nodeMetrics struct {
	db.Node
	hub.Snapshot
}

func (s *server) listNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (s *server) getNode(w http.ResponseWriter, r *http.Request) {
	node, err := s.store.Node(r.Context(), r.PathValue("id"))
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nodeWithToken{Node: node, Token: node.Token})
}

func (s *server) createNode(w http.ResponseWriter, r *http.Request) {
	var fields db.NodeFields
	if !readJSON(w, r, &fields) {
		return
	}
	node, err := s.store.CreateNode(r.Context(), fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	w.Header().Set("Location", "/api/nodes/"+node.ID)
	writeJSON(w, http.StatusCreated, nodeWithToken{Node: node, Token: node.Token})
}

func (s *server) updateNode(w http.ResponseWriter, r *http.Request) {
	var fields db.NodeFields
	if !readJSON(w, r, &fields) {
		return
	}
	node, err := s.store.UpdateNode(r.Context(), r.PathValue("id"), fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, node)
}

func (s *server) deleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.registrationMu.Lock()
	err := s.store.DeleteNode(r.Context(), id)
	if err == nil {
		s.hub.Remove(id)
	}
	s.registrationMu.Unlock()
	if err != nil {
		handleDBError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) metrics(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListNodes(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	snapshots := s.hub.Snapshots()
	result := make([]nodeMetrics, 0, len(nodes))
	for _, node := range nodes {
		snapshot, ok := snapshots[node.ID]
		if !ok {
			snapshot.SyncStatus = hub.SyncPending
		}
		result = append(result, nodeMetrics{Node: node, Snapshot: snapshot})
	}
	writeJSON(w, http.StatusOK, result)
}
