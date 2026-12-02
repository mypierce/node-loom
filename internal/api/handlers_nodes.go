package api

import (
	"net/http"
	"strings"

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
	AgentUpdateAvailable bool `json:"agent_update_available,omitempty"`
	AgentUpdateAutomatic bool `json:"agent_update_automatic,omitempty"`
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

func (s *server) suggestNodeName(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	node, err := s.store.Node(ctx, r.PathValue("id"))
	if err != nil {
		handleDBError(w, err)
		return
	}
	name := node.NodeGeoIP.SuggestedName()
	if name == "" {
		name = s.lookupGeoIP(ctx, node.PublicIPv4, node.PublicIPv6).SuggestedName()
	}
	if name == "" {
		writeError(w, http.StatusUnprocessableEntity, "node GeoIP name unavailable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"name": name})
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
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	ctx := r.Context()
	id := r.PathValue("id")
	current, err := s.store.Node(ctx, id)
	if err != nil {
		handleDBError(w, err)
		return
	}
	var entries []string
	if current.OverrideHost != strings.TrimSpace(fields.OverrideHost) {
		entries, err = s.store.DependentEntries(ctx, id, "")
		if err != nil {
			handleDBError(w, err)
			return
		}
		entries = append(entries, id)
	}
	node, err := s.store.UpdateNode(ctx, id, fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(entries...)
	writeJSON(w, http.StatusOK, node)
}

func (s *server) deleteNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	ctx := r.Context()
	entries, err := s.store.DependentEntries(ctx, id, "")
	if err != nil {
		handleDBError(w, err)
		return
	}
	if err := s.store.DeleteNode(ctx, id); err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.Remove(id)
	delete(s.geoRetryAfter, id)
	s.hub.ConfigChanged(entries...)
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
	digests := make(map[string]string, 2)
	for _, node := range nodes {
		snapshot, ok := snapshots[node.ID]
		if !ok {
			snapshot.SyncStatus = hub.SyncPending
		}
		updateAvailable := false
		if snapshot.Online && snapshot.Agent != nil && snapshot.Agent.OS == "linux" && snapshot.AgentSHA256 != "" {
			arch := snapshot.Agent.Arch
			digest, checked := digests[arch]
			if !checked {
				digest, _ = agentBinarySHA256(arch)
				digests[arch] = digest
			}
			updateAvailable = digest != "" && digest != snapshot.AgentSHA256
		}
		result = append(result, nodeMetrics{Node: node, Snapshot: snapshot, AgentUpdateAvailable: updateAvailable,
			AgentUpdateAutomatic: updateAvailable && snapshot.Agent.SecureUpdates})
	}
	writeJSON(w, http.StatusOK, result)
}
