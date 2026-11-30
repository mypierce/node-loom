package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"pulse-relay/internal/compiler"
	"pulse-relay/internal/db"
	"pulse-relay/internal/probe"
)

const (
	maxExternalBody = 4 << 20
	externalTimeout = 15 * time.Second
)

var errSyncInProgress = errors.New("external source is already syncing")

func (s *server) listExternalSources(w http.ResponseWriter, r *http.Request) {
	sources, err := s.store.ListExternalSources(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, sources)
}

func (s *server) createExternalSource(w http.ResponseWriter, r *http.Request) {
	var fields db.ExternalSourceFields
	if !readJSON(w, r, &fields) {
		return
	}
	source, err := s.store.CreateExternalSource(r.Context(), fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	w.Header().Set("Location", "/api/external-sources/"+source.ID)
	writeJSON(w, http.StatusCreated, source)
}

func (s *server) updateExternalSource(w http.ResponseWriter, r *http.Request) {
	var fields db.ExternalSourceFields
	if !readJSON(w, r, &fields) {
		return
	}
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	id := r.PathValue("id")
	source, err := s.store.UpdateExternalSource(r.Context(), id, fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, source)
}

func (s *server) deleteExternalSource(w http.ResponseWriter, r *http.Request) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	entries, err := s.store.DeleteExternalSource(r.Context(), r.PathValue("id"))
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(entries...)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) listExternalNodes(w http.ResponseWriter, r *http.Request) {
	nodes, err := s.store.ListExternalNodes(r.Context())
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, nodes)
}

func (s *server) importExternalNodes(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Links string `json:"links"`
		Role  string `json:"role"`
	}
	if !readJSONLimit(w, r, &request, maxExternalBody) {
		return
	}
	fields, err := compiler.ParseExternalLinks(request.Links)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if request.Role != "" {
		for i := range fields {
			fields[i].Role = request.Role
		}
	}
	nodes, err := s.store.ImportExternalNodes(r.Context(), fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, nodes)
}

func (s *server) updateExternalNode(w http.ResponseWriter, r *http.Request) {
	ctx, id := r.Context(), r.PathValue("id")
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	previous, err := s.store.ExternalNode(ctx, id)
	if err != nil {
		handleDBError(w, err)
		return
	}
	fields := previous.ExternalNodeFields
	if !readJSON(w, r, &fields) {
		return
	}
	fields.Server = strings.TrimSpace(fields.Server)
	options, err := compiler.ExternalOptions(fields)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fields.ConfigJSON, err = json.Marshal(options)
	if err != nil {
		handleDBError(w, err)
		return
	}
	node, entries, err := s.store.UpdateExternalNode(ctx, id, fields)
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(entries...)
	writeJSON(w, http.StatusOK, node)
}

func (s *server) deleteExternalNode(w http.ResponseWriter, r *http.Request) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	entries, err := s.store.DeleteExternalNode(r.Context(), r.PathValue("id"))
	if err != nil {
		handleDBError(w, err)
		return
	}
	s.hub.ConfigChanged(entries...)
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) syncExternalSource(w http.ResponseWriter, r *http.Request) {
	// Leave room to record the last error and send a response after an HTTP timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(externalTimeout + 5*time.Second))
	source, err := s.refreshExternalSource(r.Context(), r.PathValue("id"), false)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, source)
	case errors.Is(err, errSyncInProgress):
		writeError(w, http.StatusConflict, err.Error())
	default:
		var fetchErr subscriptionFetchError
		if errors.As(err, &fetchErr) {
			writeError(w, http.StatusBadGateway, err.Error())
		} else {
			handleDBError(w, err)
		}
	}
}

func (s *server) refreshExternalSource(ctx context.Context, id string, automatic bool) (db.ExternalSource, error) {
	source, claimed, err := s.claimSourceSync(ctx, id, automatic)
	if err != nil || !claimed {
		return source, err
	}
	defer func() {
		s.topologyMu.Lock()
		delete(s.syncingSources, id)
		s.topologyMu.Unlock()
	}()
	nodes, fetchErr := fetchExternalSubscription(ctx, s.externalHTTP, source)
	if ctx.Err() != nil {
		return source, ctx.Err()
	}

	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	current, err := s.store.ExternalSource(ctx, id)
	if err != nil {
		return source, err
	}
	if current.URL != source.URL || current.Format != source.Format {
		return source, db.ErrExternalStale
	}
	if fetchErr != nil {
		if err := s.store.UpdateExternalSourceError(ctx, source, fetchErr.Error()); err != nil {
			return source, err
		}
		return source, fetchErr
	}
	entries, err := s.store.ReplaceExternalNodes(ctx, source, nodes)
	if err != nil {
		return source, err
	}
	s.hub.ConfigChanged(entries...)
	return s.store.ExternalSource(ctx, id)
}

func (s *server) claimSourceSync(ctx context.Context, id string, automatic bool) (db.ExternalSource, bool, error) {
	s.topologyMu.Lock()
	defer s.topologyMu.Unlock()
	source, err := s.store.ExternalSource(ctx, id)
	if err != nil {
		return source, false, err
	}
	if automatic && !sourceSyncDue(source, time.Now()) {
		return source, false, nil
	}
	if s.syncingSources[id] {
		return source, false, errSyncInProgress
	}
	s.syncingSources[id] = true
	return source, true, nil
}

func sourceSyncDue(source db.ExternalSource, now time.Time) bool {
	return source.AutoSyncHours > 0 &&
		now.Sub(time.Unix(source.LastAttemptAt, 0)) >= time.Duration(source.AutoSyncHours)*time.Hour
}

func (s *server) runExternalSync(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.syncDueExternalSources(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *server) syncDueExternalSources(ctx context.Context) {
	sources, err := s.store.ListExternalSources(ctx)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("list external sources for sync", "error", err)
		}
		return
	}
	for _, source := range sources {
		if ctx.Err() != nil {
			return
		}
		if !sourceSyncDue(source, time.Now()) {
			continue
		}
		_, err := s.refreshExternalSource(ctx, source.ID, true)
		if err != nil && ctx.Err() == nil && !errors.Is(err, errSyncInProgress) && !errors.Is(err, db.ErrNotFound) {
			slog.Warn("refresh external source", "id", source.ID, "error", err)
		}
	}
}

type subscriptionFetchError struct{ message string }

func (e subscriptionFetchError) Error() string { return e.message }

func fetchExternalSubscription(ctx context.Context, client *http.Client, source db.ExternalSource) ([]db.ExternalNodeFields, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source.URL, nil)
	if err != nil || !validExternalURL(req.URL) {
		return nil, subscriptionFetchError{"invalid HTTP(S) subscription URL"}
	}
	req.Header.Set("User-Agent", "Node-Loom/1.0")
	if source.Format != "v2ray" {
		req.Header.Set("User-Agent", "Clash.Meta (Node-Loom)")
	}
	resp, err := client.Do(req)
	if err != nil {
		// A url.Error includes the original URL, which may contain a token.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, subscriptionFetchError{"subscription request failed: " + err.Error()}
	}
	defer resp.Body.Close()
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, subscriptionFetchError{fmt.Sprintf("subscription request returned HTTP %d", resp.StatusCode)}
	}
	content, err := io.ReadAll(io.LimitReader(resp.Body, maxExternalBody+1))
	if err != nil {
		return nil, subscriptionFetchError{"could not read subscription response: " + err.Error()}
	}
	if len(content) > maxExternalBody {
		return nil, subscriptionFetchError{"subscription exceeds 4 MiB"}
	}
	nodes, err := compiler.ParseExternalSubscription(content, source.Format)
	if err != nil {
		return nil, subscriptionFetchError{err.Error()}
	}
	return nodes, nil
}

func validExternalURL(u *url.URL) bool {
	return (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.Fragment == ""
}

func externalHTTPClient() *http.Client {
	return &http.Client{
		Timeout: externalTimeout,
		Transport: &http.Transport{
			Proxy:           http.ProxyFromEnvironment,
			DialContext:     dialPublicExternal,
			IdleConnTimeout: 30 * time.Second,
			MaxIdleConns:    8,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 || !validExternalURL(req.URL) {
				return errors.New("subscription redirect rejected")
			}
			// Keep the credential-bearing URL out of redirect Referer headers.
			req.Header.Del("Referer")
			return nil
		},
	}
}

var specialExternalNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	// Leave 198.18.0.0/15 allowed so Clash/Mihomo/Surge TUN Fake-IP DNS works.
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
}

var globalExternalIPv6 = netip.MustParsePrefix("2000::/3")

func publicExternalIP(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalExternalIPv6.Contains(ip)) {
		return false
	}
	for _, network := range specialExternalNetworks {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}

func dialPublicExternal(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var lastErr error
	dialer := net.Dialer{Timeout: 5 * time.Second}
	for _, ip := range addresses {
		if !publicExternalIP(ip) {
			continue
		}
		// Dial the checked IP directly to avoid a second DNS lookup.
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, errors.New("subscription host does not resolve to a public address")
}

func (s *server) probeExternalNode(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	node, err := s.store.ExternalNode(ctx, r.PathValue("id"))
	if err != nil {
		handleDBError(w, err)
		return
	}
	latency, probeErr := probeExternal(ctx, node)
	message := ""
	if probeErr != nil {
		message = probeErr.Error()
	}
	result, err := s.store.UpdateExternalNodeProbe(ctx, node, latency, message)
	if errors.Is(err, db.ErrNotFound) {
		// A slow probe can finish after the address or TLS options changed.
		if _, lookupErr := s.store.ExternalNode(ctx, node.ID); lookupErr == nil {
			err = db.ErrExternalStale
		}
	}
	if err != nil {
		handleDBError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func probeExternal(ctx context.Context, node db.ExternalNode) (float64, error) {
	p, err := compiler.ExternalOptions(node.ExternalNodeFields)
	if err != nil {
		return -1, err
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	started := time.Now()
	network := "tcp"
	if node.Protocol == db.Hysteria2 {
		network = "udp"
	}
	address := net.JoinHostPort(node.Server, strconv.Itoa(node.Port))
	conn, err := new(net.Dialer).DialContext(ctx, network, address)
	if err != nil {
		return -1, err
	}
	defer conn.Close()
	serverName := p.ServerName
	if serverName == "" {
		serverName = node.Server
	}
	switch {
	case node.Protocol == db.Hysteria2:
		if err := probe.QUIC(ctx, conn, p.Obfs, p.ObfsPassword, serverName); err != nil {
			return -1, fmt.Errorf("QUIC: %w", err)
		}
	case p.TLS:
		// A standard ClientHello tests the Reality listener's TLS fallback.
		// It uses the configured SNI but does not authenticate a Reality session.
		alpn := p.ALPN
		if len(alpn) == 0 {
			switch p.Network {
			case "grpc":
				alpn = []string{"h2"}
			case "ws":
				alpn = []string{"http/1.1"}
			}
		}
		client := tls.Client(conn, &tls.Config{ServerName: serverName, InsecureSkipVerify: p.Insecure, NextProtos: alpn})
		if err := client.HandshakeContext(ctx); err != nil {
			return -1, fmt.Errorf("TLS: %w", err)
		}
	}
	return float64(time.Since(started).Microseconds()) / 1000, nil
}
