package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"pulse-relay/internal/db"
	"pulse-relay/internal/proto"
	"pulse-relay/scripts"
)

func (s *server) installAgent(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	query := r.URL.Query()
	var data struct{ PanelURL, NodeToken, EnrollJSON string }
	if query.Has("enroll") {
		if query.Has("token") {
			writeError(w, http.StatusBadRequest, "specify one installer token")
			return
		}
		token := query.Get("enroll")
		if !s.checkEnrollmentToken(w, ctx, token) {
			return
		}
		role, name := strings.TrimSpace(query.Get("role")), strings.TrimSpace(query.Get("name"))
		if !validEnrollRole(role) {
			handleDBError(w, db.ErrNodeRole)
			return
		}
		if len(name) > 512 {
			writeError(w, http.StatusBadRequest, "name is too long")
			return
		}
		// Encode administrator-supplied text as JSON before embedding it in Bash.
		payload, err := json.Marshal(map[string]string{"enroll_token": token, "role": role, "name": name})
		if err != nil {
			writeError(w, http.StatusInternalServerError, "installer rendering failed")
			return
		}
		data.EnrollJSON = strings.TrimSuffix(string(payload), "}")
	} else {
		node, err := s.store.NodeByToken(ctx, query.Get("token"))
		if errors.Is(err, db.ErrNotFound) {
			writeError(w, http.StatusUnauthorized, "invalid node token")
			return
		}
		if err != nil {
			handleDBError(w, err)
			return
		}
		data.NodeToken = node.Token
	}
	setting, err := s.store.Setting(ctx, db.PanelExternalURL)
	if err != nil {
		handleDBError(w, err)
		return
	}
	raw := setting.Value
	if raw == "" && r.TLS != nil {
		raw = "https://" + r.Host
	}
	origin, ok := panelOrigin(raw)
	if !ok || !strings.HasPrefix(origin, "https://") {
		writeError(w, http.StatusBadRequest, "configure an HTTPS panel external URL to install agents")
		return
	}

	var body bytes.Buffer
	data.PanelURL = origin
	if err := scripts.InstallAgent.Execute(&body, data); err != nil {
		slog.Error("render agent installer", "error", err)
		writeError(w, http.StatusInternalServerError, "installer rendering failed")
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(body.Bytes())
}

type agentBinaryDigest struct {
	filename string
	size     int64
	modNano  int64
	sha256   string
}

var agentDigestCache struct {
	mu    sync.RWMutex
	items map[string]agentBinaryDigest
}

func openAgentBinary(arch string) (*os.File, string, fs.FileInfo, error) {
	if arch != "amd64" && arch != "arm64" {
		return nil, "", nil, fs.ErrNotExist
	}
	dist, err := os.OpenRoot("dist")
	if err != nil {
		return nil, "", nil, err
	}
	defer dist.Close()
	filename := "nodeloom-agent-linux-" + arch
	info, err := dist.Stat(filename)
	if err != nil || !info.Mode().IsRegular() {
		legacy := "pulserelay-agent-linux-" + arch
		if legacyInfo, legacyErr := dist.Stat(legacy); legacyErr == nil && legacyInfo.Mode().IsRegular() {
			filename, info = legacy, legacyInfo
		} else {
			return nil, "", nil, fs.ErrNotExist
		}
	}
	file, err := dist.Open(filename)
	if err != nil {
		return nil, "", nil, err
	}
	return file, filename, info, nil
}

func agentBinarySHA256(arch string) (string, bool) {
	file, filename, info, err := openAgentBinary(arch)
	if err != nil {
		return "", false
	}
	defer file.Close()

	modNano := info.ModTime().UnixNano()
	agentDigestCache.mu.RLock()
	if cached, ok := agentDigestCache.items[arch]; ok &&
		cached.filename == filename && cached.size == info.Size() && cached.modNano == modNano {
		agentDigestCache.mu.RUnlock()
		return cached.sha256, true
	}
	agentDigestCache.mu.RUnlock()

	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return "", false
	}
	digest := hex.EncodeToString(hasher.Sum(nil))

	agentDigestCache.mu.Lock()
	if agentDigestCache.items == nil {
		agentDigestCache.items = make(map[string]agentBinaryDigest)
	}
	agentDigestCache.items[arch] = agentBinaryDigest{
		filename: filename,
		size:     info.Size(),
		modNano:  modNano,
		sha256:   digest,
	}
	agentDigestCache.mu.Unlock()
	return digest, true
}

func (s *server) downloadAgent(w http.ResponseWriter, r *http.Request) {
	file, filename, info, err := openAgentBinary(r.PathValue("arch"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer file.Close()
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(proto.AgentDownloadTimeout)); err != nil &&
		!errors.Is(err, http.ErrNotSupported) {
		slog.Warn("set agent download deadline", "error", err)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filename+`"`)
	http.ServeContent(w, r, filename, info.ModTime(), file)
}
