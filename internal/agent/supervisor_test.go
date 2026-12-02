package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"pulse-relay/internal/proto"
)

func TestSupervisorAtomicApply(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "mock-sing-box")
	const script = `#!/bin/sh
set -eu
[ "$2" = "-c" ]
log="$(dirname "$0")/events"
case "$1" in
  check)
    printf 'check %s\n' "$3" >> "$log"
    if grep -q check-failure "$3"; then
      printf 'invalid inbound from mock check\n' >&2
      exit 4
    fi
    ;;
  run)
    if grep -q run-failure "$3"; then
      printf 'address already in use from mock run\n' >&2
      exit 5
    fi
    printf 'run %s\n' "$$" >> "$log"
    trap 'printf "stop %s\n" "$$" >> "$log"; exit 0' TERM
    while :; do sleep 0.05; done
    ;;
  *) exit 2 ;;
esac
`
	if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	options := SupervisorOptions{StateDir: filepath.Join(dir, "state"), SingboxBin: binary}
	s, err := NewSupervisor(options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	if competing, err := NewSupervisor(options); err == nil {
		competing.Close()
		t.Fatal("two supervisors acquired the same state directory")
	}

	first := testConfig("first")
	if err := s.Apply(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	original := activeProcess(t, s)
	firstInfo := assertSavedConfig(t, s, first)
	if firstInfo.Mode().Perm() != 0o600 {
		t.Fatalf("configuration has mode %o", firstInfo.Mode().Perm())
	}
	if err := s.Apply(t.Context(), first); err != nil || activeProcess(t, s) != original {
		t.Fatalf("reapplying identical config restarted the process: %v", err)
	}
	mismatched := testConfig("different")
	mismatched.Version = first.Version
	if err := s.Apply(t.Context(), mismatched); err == nil || !strings.Contains(err.Error(), "SHA256") {
		t.Fatalf("mismatched digest was accepted: %v", err)
	}
	bad := testConfig("check-failure")
	if err := s.Apply(t.Context(), bad); err == nil || !strings.Contains(err.Error(), "invalid inbound from mock check") {
		t.Fatalf("expected check output in error, got %v", err)
	}
	if after := assertSavedConfig(t, s, first); !os.SameFile(firstInfo, after) || activeProcess(t, s) != original {
		t.Fatal("failed check changed the config inode or restarted the process")
	}

	second := testConfig("second")
	if err := s.Apply(t.Context(), second); err != nil {
		t.Fatal(err)
	}
	secondInfo := assertSavedConfig(t, s, second)
	secondProcess := activeProcess(t, s)
	if os.SameFile(firstInfo, secondInfo) || secondProcess == original {
		t.Fatal("accepted config did not atomically replace the old file and restart the process")
	}
	select {
	case <-original.done:
		if original.err != nil {
			t.Fatalf("first process did not stop gracefully: %v", original.err)
		}
	default:
		t.Fatal("first sing-box process was not reaped")
	}

	if err := s.Apply(t.Context(), testConfig("run-failure")); err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("expected run error and rollback, got %v", err)
	}
	if after := assertSavedConfig(t, s, second); !os.SameFile(secondInfo, after) || activeProcess(t, s) == secondProcess {
		t.Fatal("startup failure did not restore and restart the previous config")
	}
	entries, err := filepath.Glob(filepath.Join(options.StateDir, ".config-*"))
	if err != nil || len(entries) != 0 {
		t.Fatalf("staged files were left behind: %v, %v", entries, err)
	}

	events, err := os.ReadFile(filepath.Join(dir, "events"))
	if err != nil {
		t.Fatal(err)
	}
	if count := bytes.Count(events, []byte("check ")); count != 4 {
		t.Fatalf("check ran %d times, want 4", count)
	}

	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	restored, err := NewSupervisor(options)
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		restored.mu.Lock()
		running := restored.singbox.running()
		restored.mu.Unlock()
		if running {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("saved config was not started on supervisor restart")
		}
		time.Sleep(10 * time.Millisecond)
	}
	recovered := activeProcess(t, restored)
	if err := restored.Apply(t.Context(), second); err != nil || activeProcess(t, restored) != recovered {
		t.Fatalf("saved version was not recognized: %v", err)
	}
}

func TestSupervisorKeepsNoConfigOnInitialCheckFailure(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "rejected")
	if err := os.WriteFile(binary, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	s, err := NewSupervisor(SupervisorOptions{StateDir: dir, SingboxBin: binary})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := s.Apply(t.Context(), testConfig("rejected")); err == nil {
		t.Fatal("expected to reject the first config")
	}
	if _, err := os.Stat(s.singbox.configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config exists after check failure: %v", err)
	}
}

func testConfig(marker string) proto.ApplyConfig {
	data, _ := json.Marshal(map[string]string{"marker": marker})
	config := proto.ApplyConfig{SingboxConfig: data}
	config.Version = proto.ConfigVersion(config)
	return config
}

func activeProcess(t *testing.T, s *Supervisor) *managedProcess {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.singbox.running() {
		t.Fatal("sing-box process is not running")
	}
	return s.singbox.process
}

func assertSavedConfig(t *testing.T, s *Supervisor, config proto.ApplyConfig) os.FileInfo {
	t.Helper()
	data, err := os.ReadFile(s.singbox.configPath)
	if err != nil || !bytes.Equal(data, config.SingboxConfig) {
		t.Fatalf("unexpected saved config: %s, %v", data, err)
	}
	info, err := os.Stat(s.singbox.configPath)
	if err != nil {
		t.Fatal(err)
	}
	return info
}

func TestSupervisorRealmLifecycle(t *testing.T) {
	dir := t.TempDir()
	singbox := filepath.Join(dir, "mock-sing-box")
	realm := filepath.Join(dir, "mock-realm")
	const loop = "while :; do sleep 0.05; done\n"
	const realmScript = `#!/bin/sh
trap 'exit 0' TERM
set -eu
[ "$1" = "-c" ]
[ "${2##*/}" = "realm.toml" ]
[ -s "$2" ]
if grep -q 'broken-update' "$2"; then
    printf 'could not start Realm fixture\n' >&2
    exit 1
fi
printf '%s' "$$" > "$2.ready"
`
	for binary, script := range map[string]string{
		singbox: "#!/bin/sh\n[ \"$1\" != check ] || exit 0\ntrap 'exit 0' TERM\n" + loop,
		realm:   realmScript + loop,
	} {
		if err := os.WriteFile(binary, []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	s, err := NewSupervisor(SupervisorOptions{StateDir: dir, SingboxBin: singbox, RealmBin: realm})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	config := testConfig("line")
	config.RealmConfig = "[[endpoints]]\nlisten = \"[::]:20001\"\nremote = \"127.0.0.1:443\"\n"
	config.Version = proto.ConfigVersion(config)
	if err := s.Apply(t.Context(), config); err != nil {
		t.Fatal(err)
	}
	singboxProcess := activeProcess(t, s)
	currentRealm := func() *managedProcess {
		t.Helper()
		s.mu.Lock()
		running, process := s.realm.running(), s.realm.process
		s.mu.Unlock()
		if !running {
			t.Fatal("Realm is not running")
		}
		pid := strconv.Itoa(process.cmd.Process.Pid)
		deadline := time.Now().Add(3 * time.Second)
		for {
			data, _ := os.ReadFile(filepath.Join(dir, "realm.toml.ready"))
			if string(data) == pid {
				return process
			}
			if time.Now().After(deadline) {
				t.Fatal("Realm did not finish setting up its signal handler")
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	first := currentRealm()
	data, err := os.ReadFile(filepath.Join(dir, "realm.toml"))
	if err != nil || string(data) != config.RealmConfig {
		t.Fatalf("unexpected realm.toml: %s, %v", data, err)
	}

	config.PingTargets = map[string]string{"route": "localhost:443"}
	config.Version = proto.ConfigVersion(config)
	if err := s.Apply(t.Context(), config); err != nil || currentRealm() != first || activeProcess(t, s) != singboxProcess {
		t.Fatalf("probe-only update restarted a process: %v", err)
	}
	if pings := s.pings.Load(); pings.Version != config.Version || pings.PingTargets["route"] != "localhost:443" {
		t.Fatalf("probe targets were not replaced: %+v", pings)
	}

	config.RealmConfig = strings.Replace(config.RealmConfig, ":443", ":8443", 1)
	config.Version = proto.ConfigVersion(config)
	if err := s.Apply(t.Context(), config); err != nil || currentRealm() == first || activeProcess(t, s) != singboxProcess {
		t.Fatalf("Realm-only update did not restart just Realm: %v", err)
	}
	assertGraceful := func(process *managedProcess) {
		t.Helper()
		select {
		case <-process.done:
			if process.err != nil {
				t.Fatal(process.err)
			}
		default:
			t.Fatal("Realm process was not reaped")
		}
	}
	assertGraceful(first)
	second := currentRealm()

	rejected := testConfig("replacement-line")
	rejected.RealmConfig = "broken-update"
	rejected.PingTargets = map[string]string{"route": "localhost:1234"}
	rejected.Version = proto.ConfigVersion(rejected)
	if err := s.Apply(t.Context(), rejected); err == nil || !strings.Contains(err.Error(), "could not start Realm fixture") {
		t.Fatalf("expected Realm startup failure, got %v", err)
	}
	assertGraceful(second)
	second = currentRealm()
	singboxProcess = activeProcess(t, s)
	assertSavedConfig(t, s, config)
	if data, err := os.ReadFile(filepath.Join(dir, "realm.toml")); err != nil || string(data) != config.RealmConfig {
		t.Fatalf("failed Realm update lost the previous config: %q, %v", data, err)
	}
	if pings := s.pings.Load(); pings.Version != rejected.Version || pings.PingTargets["route"] != "localhost:1234" {
		t.Fatalf("failed update lost diagnostic probe targets: %+v", pings)
	}
	execFailure := errors.New("fixture exec failed")
	if err := s.restartAgent(func() error { return execFailure }); !errors.Is(err, execFailure) {
		t.Fatalf("restart did not return the executable failure: %v", err)
	}
	assertGraceful(second)
	second = currentRealm()
	singboxProcess = activeProcess(t, s)

	config = testConfig("line")
	if err := s.Apply(t.Context(), config); err != nil || activeProcess(t, s) != singboxProcess {
		t.Fatalf("clearing Realm interrupted sing-box: %v", err)
	}
	assertGraceful(second)
	if _, err := os.Stat(filepath.Join(dir, "realm.toml")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("stopped Realm left a configuration to be picked up on restart: %v", err)
	}
}

func TestSupervisorIdleSingboxWithoutBinary(t *testing.T) {
	dir := t.TempDir()
	s, err := NewSupervisor(SupervisorOptions{
		StateDir:   dir,
		SingboxBin: filepath.Join(dir, "missing-sing-box"),
		RealmBin:   filepath.Join(dir, "missing-realm"),
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()

	idle := proto.ApplyConfig{
		SingboxConfig: json.RawMessage(`{"inbounds":[],"outbounds":[{"type":"direct","tag":"direct"}],"route":{"final":"direct"}}`),
	}
	idle.Version = proto.ConfigVersion(idle)
	if err := s.Apply(t.Context(), idle); err != nil {
		t.Fatalf("expected idle sing-box config without binary to succeed, got: %v", err)
	}
	if s.singbox.running() {
		t.Fatal("idle sing-box should not be running")
	}

	active := proto.ApplyConfig{
		SingboxConfig: json.RawMessage(`{"inbounds":[{"type":"socks","tag":"in-1","listen":"::","listen_port":1080}]}`),
	}
	active.Version = proto.ConfigVersion(active)
	if err := s.Apply(t.Context(), active); err == nil || !strings.Contains(err.Error(), "missing-sing-box") {
		t.Fatalf("expected active sing-box config to fail when binary is missing, got: %v", err)
	}
}

func TestExtractListenPortsAndEnsurePorts(t *testing.T) {
	sbPorts := extractSingboxPorts([]byte(`{"inbounds":[{"listen_port":23451},{"listen_port":443}]}`))
	if len(sbPorts) != 2 || sbPorts[0] != 23451 || sbPorts[1] != 443 {
		t.Fatalf("unexpected singbox ports: %v", sbPorts)
	}
	realmPorts := extractRealmPorts([]byte("[[endpoints]]\nlisten = \"[::]:30443\"\nremote = \"1.2.3.4:443\"\n"))
	if len(realmPorts) != 1 || realmPorts[0] != 30443 {
		t.Fatalf("unexpected realm ports: %v", realmPorts)
	}
	var opened []int
	s := &Supervisor{
		openedPorts: make(map[int]bool),
		openPort: func(_ context.Context, port int) error {
			opened = append(opened, port)
			return nil
		},
	}
	s.ensurePorts(t.Context(), []int{23451, 30443})
	s.ensurePorts(t.Context(), []int{23451, 30443})
	if len(opened) != 2 || opened[0] != 23451 || opened[1] != 30443 {
		t.Fatalf("expected deduplicated port openings, got %v", opened)
	}
}

func TestRecoveredRealmOpensFirewallPort(t *testing.T) {
	dir := t.TempDir()
	realm := filepath.Join(dir, "late-realm")
	s, err := NewSupervisor(SupervisorOptions{StateDir: dir, RealmBin: realm})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	s.mu.Lock()
	s.openPort = func(_ context.Context, port int) error {
		if port != 30443 {
			t.Errorf("unexpected firewall port: %d", port)
		}
		return nil
	}
	s.mu.Unlock()
	config := proto.ApplyConfig{SingboxConfig: json.RawMessage(`{"inbounds":[]}`),
		RealmConfig: "[[endpoints]]\nlisten = \"[::]:30443\"\nremote = \"127.0.0.1:443\"\n"}
	config.Version = proto.ConfigVersion(config)
	if err := s.Apply(t.Context(), config); err == nil {
		t.Fatal("expected initial startup to fail without the Realm executable")
	}
	if err := os.WriteFile(realm, []byte("#!/bin/sh\ntrap 'exit 0' TERM\nwhile :; do sleep 0.05; done\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	s.recoverServices(t.Context())
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.realm.running() || !s.openedPorts[30443] {
		t.Fatal("recovered Realm listener was not opened in the firewall")
	}
}
