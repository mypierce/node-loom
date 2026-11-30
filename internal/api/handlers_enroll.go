package api

import (
	"context"
	"crypto/subtle"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"

	"pulse-relay/internal/db"
	"pulse-relay/internal/geoip"
)

type enrollRequest struct {
	EnrollToken string `json:"enroll_token"`
	MachineID   string `json:"machine_id"`
	Hostname    string `json:"hostname"`
	OS          string `json:"os"`
	Arch        string `json:"arch"`
	Role        string `json:"role"`
	Name        string `json:"name"`
	IPv4        string `json:"ipv4"`
	IPv6        string `json:"ipv6"`
	LocalIPv4   string `json:"local_ipv4"`
}

type enrollResponse struct {
	NodeID    string `json:"node_id"`
	NodeToken string `json:"node_token"`
	Name      string `json:"name"`
	db.NodeGeoIP
}

func (s *server) checkEnrollmentToken(w http.ResponseWriter, ctx context.Context, given string) bool {
	token, err := s.store.EnrollmentToken(ctx)
	if err != nil {
		handleDBError(w, err)
		return false
	}
	if token == "" || subtle.ConstantTimeCompare([]byte(given), []byte(token)) != 1 {
		writeError(w, http.StatusUnauthorized, "invalid enrollment token")
		return false
	}
	return true
}

func (s *server) enrollAgent(w http.ResponseWriter, r *http.Request) {
	var input enrollRequest
	if !readJSON(w, r, &input) || !s.checkEnrollmentToken(w, r.Context(), input.EnrollToken) {
		return
	}
	ctx := r.Context()
	input.MachineID = strings.TrimSpace(input.MachineID)
	if len(input.MachineID) > 128 {
		writeError(w, http.StatusBadRequest, "machine_id is too long")
		return
	}
	input.Role = strings.TrimSpace(input.Role)
	if !validEnrollRole(input.Role) {
		handleDBError(w, db.ErrNodeRole)
		return
	}
	ipv4, ok4 := enrollIP(input.IPv4, true)
	ipv6, ok6 := enrollIP(input.IPv6, false)
	localIPv4, okLocal4 := enrollIP(input.LocalIPv4, true)
	if !ok4 || !ok6 || !okLocal4 {
		writeError(w, http.StatusBadRequest, "invalid ipv4 or ipv6 address")
		return
	}
	if ipv4 == "" && ipv6 == "" {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		if ip := geoip.PublicIP(host); ip.Is4() {
			ipv4 = ip.String()
		} else if ip.Is6() {
			ipv6 = ip.String()
		}
	}

	node, err := s.store.NodeByMachineID(ctx, input.MachineID)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		handleDBError(w, err)
		return
	}
	var location db.NodeGeoIP
	if node.CountryCode == "" || node.ISP == "" || node.Country == "" {
		lookup4, lookup6 := ipv4, ipv6
		if lookup4 == "" {
			lookup4 = node.PublicIPv4
		}
		if lookup6 == "" {
			lookup6 = node.PublicIPv6
		}
		location = s.lookupGeoIP(ctx, lookup4, lookup6)
	}
	fields := db.NodeFields{Name: strings.TrimSpace(input.Name), Role: input.Role}
	if fields.Name == "" {
		fields.Name = defaultEnrollName(location, input.Hostname)
	}

	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	// A rotation may have happened while the network lookup was running.
	if !s.checkEnrollmentToken(w, ctx, input.EnrollToken) {
		return
	}
	current, err := s.store.NodeByMachineID(ctx, input.MachineID)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		handleDBError(w, err)
		return
	}
	var entries []string
	if current.ID != "" && ((ipv4 != "" && ipv4 != current.PublicIPv4) || (ipv6 != "" && ipv6 != current.PublicIPv6)) {
		entries, err = s.store.DependentEntries(ctx, current.ID, "")
		if err != nil {
			handleDBError(w, err)
			return
		}
	}

	node, err = s.store.EnrollNode(ctx, fields, input.MachineID, strings.TrimSpace(input.Arch), ipv4, ipv6, localIPv4, location)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(entries...)
	status := http.StatusOK
	if current.ID == "" {
		status = http.StatusCreated
	}
	writeJSON(w, status, enrollResponse{NodeID: node.ID, NodeToken: node.Token, Name: node.Name, NodeGeoIP: node.NodeGeoIP})
}

func validEnrollRole(role string) bool {
	return role == "" || role == "both" || role == "line" || role == "landing"
}

func enrollIP(raw string, ipv4 bool) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", true
	}
	ip, err := netip.ParseAddr(raw)
	ip = ip.Unmap()
	if err != nil || ip.Zone() != "" || ip.Is4() != ipv4 {
		return "", false
	}
	return ip.String(), true
}

func (s *server) lookupGeoIP(ctx context.Context, ipv4, ipv6 string) db.NodeGeoIP {
	result := s.geoIP.Lookup(ctx, ipv4, ipv6)
	return db.NodeGeoIP{CountryCode: result.CountryCode, Country: result.Country, ISP: result.ISP}
}

func defaultEnrollName(location db.NodeGeoIP, hostname string) string {
	if location.CountryCode != "" && location.ISP != "" {
		return geoip.CountryFlag(location.CountryCode) + " " + location.CountryCode + " · " + location.ISP
	}
	if hostname = strings.TrimSpace(hostname); hostname != "" {
		return hostname
	}
	return "Node-Loom Agent"
}
