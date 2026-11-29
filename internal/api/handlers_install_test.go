package api

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"pulse-relay/internal/db"
)

func TestInstallAgentAuthenticationAndRendering(t *testing.T) {
	panel, store, _ := startTestServer(t)
	ctx := t.Context()
	node, err := store.CreateNode(ctx, db.NodeFields{Name: "Agent"})
	if err != nil {
		t.Fatal(err)
	}
	subToken, err := store.Setting(ctx, db.SubToken)
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/install.sh", "/install.sh?token=wrong", "/install.sh?token=" + subToken.Value} {
		doRequest(t, panel, "GET", path, "", nil, 401).Body.Close()
	}
	path := "/install.sh?token=" + node.Token
	response := doRequest(t, panel, "GET", path, "", nil, 200)
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("installer headers = %v", response.Header)
	}
	if body := readResponse(t, response); !bytes.Contains(body, []byte("local panel='"+panel.URL+"'")) {
		t.Fatal("installer did not select the request origin")
	}

	session := loginCookie(t, panel)
	const external = "https://[2001:db8::5]:8443"
	doRequest(t, panel, "PUT", "/api/settings", `{"panel_external_url":"`+external+`/"}`, session, 200).Body.Close()
	body := readResponse(t, doRequest(t, panel, "GET", path, "", nil, 200))
	for _, part := range []string{
		"#!/usr/bin/env bash", "local panel='" + external + "'", "local token='" + node.Token + "'",
		"x86_64|amd64) arch=amd64", "aarch64|arm64) arch=arm64", "$panel/dl/agent/$arch",
		"command -v sing-box", "command -v realm", "install -m 0600",
		"EnvironmentFile=/etc/pulserelay/agent.env", "PULSERELAY_NODE_TOKEN=%s",
		"ExecStart=/usr/local/bin/pulserelay-agent --state-dir /var/lib/pulserelay",
		"/etc/systemd/system/pulserelay-agent.service", "systemctl enable pulserelay-agent.service",
		"systemctl restart pulserelay-agent.service",
	} {
		if !bytes.Contains(body, []byte(part)) {
			t.Errorf("installer is missing %q", part)
		}
	}
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Log("bash unavailable for installer syntax check")
	} else {
		check := exec.CommandContext(ctx, bash, "-n")
		check.Stdin = bytes.NewReader(body)
		if output, err := check.CombinedOutput(); err != nil {
			t.Fatalf("rendered installer has invalid Bash syntax: %v: %s", err, output)
		}
	}
	if err := store.DeleteNode(ctx, node.ID); err != nil {
		t.Fatal(err)
	}
	doRequest(t, panel, "GET", path, "", nil, 401).Body.Close()
}

func TestAgentDownloads(t *testing.T) {
	t.Chdir(t.TempDir())
	panel, _, _ := startTestServer(t)
	doRequest(t, panel, "GET", "/dl/agent/amd64", "", nil, 404).Body.Close()
	if err := os.Mkdir("dist", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		filename := "pulserelay-agent-linux-" + arch
		binary := []byte("agent binary for " + arch)
		if err := os.WriteFile(filepath.Join("dist", filename), binary, 0o700); err != nil {
			t.Fatal(err)
		}
		response := doRequest(t, panel, "GET", "/dl/agent/"+arch, "", nil, 200)
		if response.Header.Get("Content-Type") != "application/octet-stream" ||
			!strings.Contains(response.Header.Get("Content-Disposition"), filename) ||
			!bytes.Equal(readResponse(t, response), binary) {
			t.Fatalf("incorrect download for %s", arch)
		}
	}
	doRequest(t, panel, "GET", "/dl/agent/armv7", "", nil, 404).Body.Close()
	doRequest(t, panel, "GET", "/dl/agent/%2E%2E%2Fmanifest.txt", "", nil, 404).Body.Close()
}
