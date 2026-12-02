package api

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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
	doRequest(t, panel, "GET", path, "", nil, 400).Body.Close()
	doRequestWithHeaders(t, panel, "GET", path, "", nil, 400, http.Header{"X-Forwarded-Proto": {"https"}}).Body.Close()
	tlsPanel := httptest.NewTLSServer(panel.Config.Handler)
	defer tlsPanel.Close()
	response := doRequest(t, tlsPanel, "GET", path, "", nil, 200)
	if response.Header.Get("Cache-Control") != "no-store" || response.Header.Get("Content-Type") != "text/plain; charset=utf-8" {
		t.Fatalf("installer headers = %v", response.Header)
	}
	if body := readResponse(t, response); !bytes.Contains(body, []byte("local panel='"+tlsPanel.URL+"'")) {
		t.Fatal("installer did not select the TLS request origin")
	}

	session := loginCookie(t, panel)
	doRequest(t, panel, "PUT", "/api/settings", `{"panel_external_url":"http://example.test"}`, session, 200).Body.Close()
	doRequest(t, tlsPanel, "GET", path, "", nil, 400).Body.Close()
	const external = "https://[2001:db8::5]:8443"
	doRequest(t, panel, "PUT", "/api/settings", `{"panel_external_url":"`+external+`/"}`, session, 200).Body.Close()
	body := readResponse(t, doRequest(t, panel, "GET", path, "", nil, 200))
	for _, part := range []string{
		"#!/usr/bin/env bash", "local panel='" + external + "'", "local token='" + node.Token + "'",
		"x86_64|amd64) arch=amd64", "aarch64|arm64) arch=arm64", "$panel/dl/agent/$arch",
		"command -v sing-box", "command -v realm", "install -m 0600",
		"EnvironmentFile=/etc/nodeloom/agent.env", "NODELOOM_NODE_TOKEN=%s",
		"write_agent_environment", "NODELOOM_TERMINAL_DEFAULT_USER=%s",
		"ExecStart=/usr/local/bin/nodeloom-agent --state-dir /var/lib/nodeloom",
		"/etc/systemd/system/nodeloom-agent.service", "systemctl enable nodeloom-agent.service",
		"systemctl restart nodeloom-agent.service",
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

func TestInstallerTerminalEnvironment(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable")
	}
	panel, store, _ := startTestServer(t)
	panel = httptest.NewTLSServer(panel.Config.Handler)
	defer panel.Close()
	node, err := store.CreateNode(t.Context(), db.NodeFields{Name: "Terminal"})
	if err != nil {
		t.Fatal(err)
	}
	body := readResponse(t, doRequest(t, panel, "GET", "/install.sh?token="+node.Token, "", nil, 200))
	script, _, _ := strings.Cut(string(body), "\nmain \"$@\"")
	for _, test := range []struct {
		name, existing, account, want string
	}{
		{"new install", "", "printf nodeloom-term", "NODELOOM_TERMINAL_DEFAULT_USER=nodeloom-term\n"},
		{"custom account", "NODELOOM_TERMINAL_USER='ubuntu'\n", "exit 1", "NODELOOM_TERMINAL_USER='ubuntu'\n"},
		{"disabled", "NODELOOM_TERMINAL_USER=\n", "exit 1", "NODELOOM_TERMINAL_USER=\n"},
		{"provisioning failed", "", "return 1", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			dir := t.TempDir()
			previous, staged := filepath.Join(dir, "previous"), filepath.Join(dir, "staged")
			if test.existing != "" {
				if err := os.WriteFile(previous, []byte(test.existing), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.CommandContext(t.Context(), bash, "-c", script+"\nensure_terminal_account() { "+test.account+"; }\n"+
				`write_agent_environment https://example.test token "$1" "$2"`, "bash", previous, staged)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("could not write Agent environment: %v: %s", err, output)
			}
			content, err := os.ReadFile(staged)
			if err != nil {
				t.Fatal(err)
			}
			if want := "NODELOOM_SERVER=https://example.test\nNODELOOM_NODE_TOKEN=token\n" + test.want; string(content) != want {
				t.Fatalf("staged environment = %q, want %q", content, want)
			}
		})
	}
}

func TestEnrollmentInstaller(t *testing.T) {
	resolver := mockKoreaGeoIP(t, func(req *http.Request) {
		if req.URL.Path != "/8.8.8.8" {
			t.Errorf("unexpected GeoIP lookup %s", req.URL)
		}
	})
	panel, store, _ := startTestServerWithGeoIP(t, resolver)
	panel = httptest.NewTLSServer(panel.Config.Handler)
	defer panel.Close()
	token, err := store.EnrollmentToken(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	doRequest(t, panel, "GET", "/install.sh?enroll=wrong", "", nil, 401).Body.Close()
	path := "/install.sh?enroll=" + token
	doRequest(t, panel, "GET", path+"&role=invalid", "", nil, 400).Body.Close()
	doRequest(t, panel, "GET", path+"&token=wrong", "", nil, 400).Body.Close()
	name := "Seoul's \"edge\"\n$(exit 1)"
	response := doRequest(t, panel, "GET", path+"&role=landing&name="+url.QueryEscape(name), "", nil, 200)
	if response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("enrollment installer cache headers = %v", response.Header)
	}
	body := readResponse(t, response)
	for _, part := range []string{
		"local panel='" + panel.URL + "'", `"enroll_token":"` + token + `"`, `"role":"landing"`,
		"/etc/nodeloom/machine-id", "$panel/api/agent/enroll", `token=$(enroll "$panel" "$arch" "$work_dir")`,
		"NODELOOM_NODE_TOKEN=%s", "systemctl restart nodeloom-agent.service",
	} {
		if !bytes.Contains(body, []byte(part)) {
			t.Errorf("enrollment installer is missing %q", part)
		}
	}

	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable for enrollment installer check")
	}
	check := exec.CommandContext(t.Context(), bash, "-n")
	check.Stdin = bytes.NewReader(body)
	if output, err := check.CombinedOutput(); err != nil {
		t.Fatalf("enrollment installer has invalid Bash syntax: %v: %s", err, output)
	}
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("curl unavailable for exercising the enrollment function")
	}

	// Run the rendered enrollment function with isolated files and IP discovery.
	root := t.TempDir()
	const machineID = "0123456789abcdef0123456789abcdef"
	if err := os.WriteFile(filepath.Join(root, "system-machine-id"), []byte(machineID+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	function, _, _ := strings.Cut(string(body), "\nmain() {")
	function = strings.NewReplacer(
		"/etc/nodeloom/machine-id", "$TEST_ENROLL_DIR/machine-id",
		"/etc/machine-id", "$TEST_ENROLL_DIR/system-machine-id",
	).Replace(function)
	function += `
curl() {
    case "$1" in
        -4) printf '8.8.8.8' ;;
        -6) printf '2606:4700::1111' ;;
        *) command curl "$@" ;;
    esac
}
enroll "$TEST_ENROLL_PANEL" arm64 "$TEST_ENROLL_DIR"
`
	caPath := testCurlCA(t, panel)
	for range 2 {
		command := exec.CommandContext(t.Context(), bash)
		command.Env = append(os.Environ(), "TEST_ENROLL_DIR="+root, "TEST_ENROLL_PANEL="+panel.URL, "CURL_CA_BUNDLE="+caPath)
		command.Stdin = strings.NewReader(function)
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("enrollment function failed: %v: %s", err, output)
		}
		node, err := store.NodeByMachineID(t.Context(), machineID)
		if err != nil || string(output) != node.Token || node.Name != name || node.Role != "landing" ||
			node.Arch != "arm64" || node.PublicIPv4 != "8.8.8.8" || node.PublicIPv6 != "2606:4700::1111" {
			t.Fatalf("enrollment function stored incorrect node: %+v, %v", node, err)
		}
	}
	persisted, err := os.ReadFile(filepath.Join(root, "machine-id"))
	if err != nil || string(persisted) != machineID+"\n" {
		t.Fatalf("installer did not persist machine ID: %q, %v", persisted, err)
	}
}

func testCurlCA(t *testing.T, server *httptest.Server) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAgentDownloads(t *testing.T) {
	t.Chdir(t.TempDir())
	panel, _, _ := startTestServer(t)
	doRequest(t, panel, "GET", "/dl/agent/amd64", "", nil, 404).Body.Close()
	if err := os.Mkdir("dist", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, arch := range []string{"amd64", "arm64"} {
		filename := "nodeloom-agent-linux-" + arch
		binary := []byte("agent binary for " + arch)
		if err := os.WriteFile(filepath.Join("dist", filename), binary, 0o700); err != nil {
			t.Fatal(err)
		}
		response := doRequest(t, panel, "GET", "/dl/agent/"+arch, "", nil, 200)
		if response.Header.Get("Content-Type") != "application/octet-stream" ||
			response.Header.Get("Cache-Control") != "no-store" ||
			!strings.Contains(response.Header.Get("Content-Disposition"), filename) ||
			!bytes.Equal(readResponse(t, response), binary) {
			t.Fatalf("incorrect download for %s", arch)
		}
	}
	doRequest(t, panel, "GET", "/dl/agent/armv7", "", nil, 404).Body.Close()
	doRequest(t, panel, "GET", "/dl/agent/%2E%2E%2Fmanifest.txt", "", nil, 404).Body.Close()
}

func TestInstallerServiceManagers(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("bash unavailable for service manager installer check")
	}
	panel, store, _ := startTestServer(t)
	panel = httptest.NewTLSServer(panel.Config.Handler)
	defer panel.Close()
	created, err := store.CreateNode(t.Context(), db.NodeFields{Name: "lxc-node", Role: "both"})
	if err != nil {
		t.Fatal(err)
	}
	body := readResponse(t, doRequest(t, panel, "GET", "/install.sh?token="+created.Token, "", nil, 200))

	if strings.Contains(string(body), "requires Linux with systemd") {
		t.Fatalf("installer should support non-systemd Linux environments")
	}
	check := exec.CommandContext(t.Context(), bash, "-n")
	check.Stdin = bytes.NewReader(body)
	if output, err := check.CombinedOutput(); err != nil {
		t.Fatalf("installer has invalid Bash syntax: %v: %s", err, output)
	}

	_, installServiceBody, ok := strings.Cut(string(body), "\ninstall_service() {")
	if !ok {
		t.Fatalf("missing install_service helper in installer script")
	}
	installServiceBody, _, _ = strings.Cut(installServiceBody, "\nmain \"$@\"")
	installServiceScript := "set -euo pipefail\ninstall_service() {" + installServiceBody

	t.Run("openrc", func(t *testing.T) {
		root := t.TempDir()
		workDir := filepath.Join(root, "work")
		mockBin := filepath.Join(root, "bin")
		rcBin := filepath.Join(root, "usr/libexec/rc/bin")
		logCalls := filepath.Join(root, "calls.log")
		for _, dir := range []string{workDir, mockBin, rcBin, filepath.Join(root, "etc/nodeloom"), filepath.Join(root, "etc/init.d")} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(root, "etc/nodeloom/agent.env"), []byte("NODELOOM_SERVER=https://example.test\nNODELOOM_NODE_TOKEN=tok\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		// Seed legacy pulserelay-agent init script to verify cleanup.
		if err := os.WriteFile(filepath.Join(root, "etc/init.d/pulserelay-agent"), []byte("#!/sbin/openrc-run\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, rcHelper := range []string{"ebegin", "eend"} {
			if err := os.WriteFile(filepath.Join(rcBin, rcHelper), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		// Include a stub systemctl without /run/systemd/system to ensure it falls back to OpenRC.
		for _, tool := range []string{"systemctl", "rc-service", "rc-update"} {
			script := fmt.Sprintf("#!/bin/sh\nprintf '%s %%s\\n' \"$*\" >> %q\n", tool, logCalls)
			if err := os.WriteFile(filepath.Join(mockBin, tool), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
		}

		cmd := exec.CommandContext(t.Context(), bash, "-c", installServiceScript+"\ninstall_service \"$TEST_WORK_DIR\"")
		cmd.Env = []string{
			"PATH=" + mockBin + ":" + rcBin + ":/usr/bin:/bin:/usr/sbin:/sbin",
			"NODELOOM_ROOT=" + root,
			"NODELOOM_BIN_PATH=" + filepath.Join(mockBin, "nodeloom-agent"),
			"TEST_WORK_DIR=" + workDir,
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("openrc install_service failed: %v: %s", err, output)
		}

		initScript, err := os.ReadFile(filepath.Join(root, "etc/init.d/nodeloom-agent"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(initScript), "#!/sbin/openrc-run") ||
			!strings.Contains(string(initScript), "agent.env") {
			t.Fatalf("unexpected OpenRC script: %s", initScript)
		}
		if _, err := os.Stat(filepath.Join(root, "etc/init.d/pulserelay-agent")); !os.IsNotExist(err) {
			t.Fatalf("legacy pulserelay-agent init script should be removed")
		}
		// Verify start_pre preserves OpenRC's rc/bin helpers (ebegin/eend) in PATH.
		checkStartPre := exec.CommandContext(t.Context(), "/bin/sh", "-c", `. "$1"; start_pre; command -v ebegin && command -v eend && printf 'tok=%s\n' "$NODELOOM_NODE_TOKEN"`, "sh", filepath.Join(root, "etc/init.d/nodeloom-agent"))
		checkStartPre.Env = []string{"PATH=" + rcBin + ":/usr/bin:/bin:/usr/sbin:/sbin"}
		if out, err := checkStartPre.CombinedOutput(); err != nil || !strings.Contains(string(out), "tok=tok") {
			t.Fatalf("OpenRC start_pre broke PATH or env loading: %v: %s", err, out)
		}

		calls, err := os.ReadFile(logCalls)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(calls), "systemctl") {
			t.Fatalf("should not call systemctl when /run/systemd/system is absent: %s", calls)
		}
		if !strings.Contains(string(calls), "rc-update add nodeloom-agent default") ||
			!strings.Contains(string(calls), "rc-service nodeloom-agent restart") {
			t.Fatalf("missing expected OpenRC calls: %s", calls)
		}
	})

	t.Run("minimal-lxc-daemon", func(t *testing.T) {
		root := t.TempDir()
		workDir := filepath.Join(root, "work")
		mockBin := filepath.Join(root, "bin")
		cronFile := filepath.Join(root, "crontab.txt")
		for _, dir := range []string{workDir, mockBin, filepath.Join(root, "etc/nodeloom")} {
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(root, "etc/nodeloom/agent.env"), []byte("NODELOOM_SERVER=https://example.test\nNODELOOM_NODE_TOKEN=tok-lxc\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		fakeAgent := filepath.Join(mockBin, "nodeloom-agent")
		if err := os.WriteFile(fakeAgent, []byte("#!/bin/sh\nprintf 'agent-started:%s\\n' \"$NODELOOM_NODE_TOKEN\"\nsleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		mockCrontab := fmt.Sprintf("#!/bin/sh\nif [ \"${1:-}\" = \"-l\" ]; then cat %q 2>/dev/null || true; exit 0; fi\ncat > %q\n", cronFile, cronFile)
		if err := os.WriteFile(filepath.Join(mockBin, "crontab"), []byte(mockCrontab), 0o755); err != nil {
			t.Fatal(err)
		}

		pidFile := filepath.Join(root, "run/nodeloom-agent.pid")
		t.Cleanup(func() {
			raw, err := os.ReadFile(pidFile)
			if err != nil {
				return
			}
			var pid int
			if _, err := fmt.Sscanf(strings.TrimSpace(string(raw)), "%d", &pid); err == nil && pid > 0 {
				_ = syscall.Kill(pid, syscall.SIGTERM)
			}
		})

		cmd := exec.CommandContext(t.Context(), bash, "-c", installServiceScript+"\ninstall_service \"$TEST_WORK_DIR\"")
		cmd.Env = []string{
			"PATH=" + mockBin + ":/usr/bin:/bin:/usr/sbin:/sbin",
			"NODELOOM_ROOT=" + root,
			"NODELOOM_BIN_PATH=" + fakeAgent,
			"TEST_WORK_DIR=" + workDir,
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("minimal LXC install_service failed: %v: %s", err, output)
		}

		cronData, err := os.ReadFile(cronFile)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(cronData), "@reboot "+filepath.Join(root, "usr/local/bin/nodeloom-agent-daemon")) {
			t.Fatalf("expected @reboot crontab entry, got: %s", cronData)
		}

		logFile := filepath.Join(root, "var/log/nodeloom-agent.log")
		deadline := time.Now().Add(3 * time.Second)
		for time.Now().Before(deadline) {
			logBytes, _ := os.ReadFile(logFile)
			if strings.Contains(string(logBytes), "agent-started:tok-lxc") {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		logBytes, _ := os.ReadFile(logFile)
		t.Fatalf("background daemon did not start fake agent; log=%q", string(logBytes))
	})

	t.Run("runtime-binaries", func(t *testing.T) {
		if _, err := exec.LookPath("curl"); err != nil {
			t.Skip("curl unavailable")
		}
		if _, err := exec.LookPath("tar"); err != nil {
			t.Skip("tar unavailable")
		}
		makeTarGz := func(name, content string) []byte {
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			tw := tar.NewWriter(gz)
			_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(content))})
			_, _ = tw.Write([]byte(content))
			_ = tw.Close()
			_ = gz.Close()
			return buf.Bytes()
		}
		sbArchive := makeTarGz("sing-box-1.99.0-linux-amd64/sing-box", "#!/bin/sh\necho sing-box-ok\n")
		realmArchive := makeTarGz("realm", "#!/bin/sh\necho realm-ok\n")
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/SagerNet/sing-box/releases/latest":
				http.Redirect(w, r, "/SagerNet/sing-box/releases/tag/v1.99.0", http.StatusFound)
			case "/SagerNet/sing-box/releases/tag/v1.99.0":
				w.WriteHeader(http.StatusOK)
			case "/SagerNet/sing-box/releases/download/v1.99.0/sing-box-1.99.0-linux-amd64.tar.gz":
				w.Write(sbArchive)
			case "/zhboner/realm/releases/latest":
				http.Redirect(w, r, "/zhboner/realm/releases/tag/v2.99.0", http.StatusFound)
			case "/zhboner/realm/releases/tag/v2.99.0":
				w.WriteHeader(http.StatusOK)
			case "/zhboner/realm/releases/download/v2.99.0/realm-x86_64-unknown-linux-musl.tar.gz":
				w.Write(realmArchive)
			default:
				http.NotFound(w, r)
			}
		}))
		defer server.Close()

		root := t.TempDir()
		workDir := filepath.Join(root, "work")
		binDir := filepath.Join(root, "usr/local/bin")
		if err := os.MkdirAll(workDir, 0o755); err != nil {
			t.Fatal(err)
		}
		cmd := exec.CommandContext(t.Context(), bash, "-c", installServiceScript+"\nensure_singbox amd64 \"$TEST_WORK_DIR\"\nensure_realm amd64 \"$TEST_WORK_DIR\"")
		cmd.Env = []string{
			"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
			"NODELOOM_BIN_DIR=" + binDir,
			"NODELOOM_GITHUB_BASE=" + server.URL,
			"CURL_CA_BUNDLE=" + testCurlCA(t, server),
			"TEST_WORK_DIR=" + workDir,
		}
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("ensure_singbox/ensure_realm failed: %v: %s", err, output)
		}
		for _, bin := range []string{"sing-box", "realm"} {
			data, err := os.ReadFile(filepath.Join(binDir, bin))
			if err != nil || !strings.Contains(string(data), bin+"-ok") {
				t.Fatalf("expected installed %s binary, got %q, err=%v", bin, data, err)
			}
		}
	})
}

func TestAgentBinarySHA256(t *testing.T) {
	dir := t.TempDir()
	distDir := filepath.Join(dir, "dist")
	if err := os.MkdirAll(distDir, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte("linux-amd64-agent-binary")
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])
	if err := os.WriteFile(filepath.Join(distDir, "nodeloom-agent-linux-amd64"), payload, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)

	got, ok := agentBinarySHA256("amd64")
	if !ok || got != wantHex {
		t.Fatalf("agentBinarySHA256(amd64) = (%q, %v), want (%q, true)", got, ok, wantHex)
	}
	if _, ok := agentBinarySHA256("arm64"); ok {
		t.Fatal("expected arm64 binary to be missing")
	}
}
