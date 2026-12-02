package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"pulse-relay/internal/proto"
)

func TestValidateCurrentLinuxExecutable(t *testing.T) {
	if runtime.GOOS != "linux" || (runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64") {
		t.Skip("requires a supported Linux Agent architecture")
	}
	file, err := os.Open("/proc/self/exe")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	if err := validateLinuxAgent(file); err != nil {
		t.Fatal(err)
	}
}

func TestAgentDownloadURL(t *testing.T) {
	got, err := agentDownloadURL("wss://panel.example.com:8443/ws/agent", "/dl/agent/amd64")
	if err != nil {
		t.Fatalf("agentDownloadURL: %v", err)
	}
	if got != "https://panel.example.com:8443/dl/agent/amd64" {
		t.Fatalf("got %q", got)
	}

	if _, err := agentDownloadURL("ws://127.0.0.1:9420/ws/agent", "/dl/agent/arm64"); err == nil {
		t.Fatal("expected rejection of a cleartext control connection")
	}

	if _, err := agentDownloadURL("wss://panel.example.com/ws/agent", "relative/path"); err == nil {
		t.Fatal("expected error for non-rooted path")
	}
}

func TestDownloadAndReplaceAgent(t *testing.T) {
	newPayload := []byte("#!/bin/sh\necho new-agent\n")
	sum := sha256.Sum256(newPayload)
	newSHA := hex.EncodeToString(sum[:])

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/dl/agent/arm64" {
			http.Redirect(w, r, "http://"+r.Host+"/dl/agent/amd64", http.StatusFound)
			return
		}
		if r.URL.Path != "/dl/agent/amd64" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(newPayload)
	}))
	defer srv.Close()
	endpoint := "wss" + strings.TrimPrefix(srv.URL, "https") + "/ws/agent"
	transport := srv.Client().Transport

	dir := t.TempDir()
	target := filepath.Join(dir, "nodeloom-agent")
	if err := os.WriteFile(target, []byte("old-binary"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Mismatched SHA256 must fail and preserve the existing binary.
	if _, err := downloadAndReplaceAgent(context.Background(), endpoint, proto.UpdateAgent{
		Path: "/dl/agent/arm64", SHA256: newSHA,
	}, target, transport, nil); err == nil || !strings.Contains(err.Error(), "HTTP 302") {
		t.Fatalf("update should reject a redirect without following it: %v", err)
	}
	_, err := downloadAndReplaceAgent(context.Background(), endpoint, proto.UpdateAgent{
		Path:    "/dl/agent/amd64",
		SHA256:  "0000000000000000000000000000000000000000000000000000000000000000",
		Version: "test-bad",
	}, target, transport, nil)
	if err == nil {
		t.Fatal("expected sha256 mismatch error")
	}
	if _, err := downloadAndReplaceAgent(t.Context(), endpoint, proto.UpdateAgent{
		Path: "/dl/agent/amd64", SHA256: newSHA,
	}, target, transport, validateLinuxAgent); err == nil || !strings.Contains(err.Error(), "ELF executable") {
		t.Fatalf("accepted a non-executable download with a matching digest: %v", err)
	}
	gotOld, err := os.ReadFile(target)
	if err != nil || string(gotOld) != "old-binary" {
		t.Fatalf("expected old binary preserved, got %q (%v)", gotOld, err)
	}

	// Matching SHA256 replaces atomically and sets 0755 permissions.
	gotPath, err := downloadAndReplaceAgent(context.Background(), endpoint, proto.UpdateAgent{
		Path:    "/dl/agent/amd64",
		SHA256:  newSHA,
		Version: "test-ok",
	}, target, transport, nil)
	if err != nil {
		t.Fatalf("downloadAndReplaceAgent: %v", err)
	}
	if gotPath != target {
		t.Fatalf("got path %q, want %q", gotPath, target)
	}
	gotNew, err := os.ReadFile(target)
	if err != nil || string(gotNew) != string(newPayload) {
		t.Fatalf("got content %q (%v)", gotNew, err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("expected executable permissions, got %v", info.Mode().Perm())
	}
}
