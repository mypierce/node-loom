package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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
		running := restored.running()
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
	if _, err := os.Stat(s.configPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("config exists after check failure: %v", err)
	}
}

func testConfig(marker string) proto.ApplyConfig {
	data, _ := json.Marshal(map[string]string{"marker": marker})
	return proto.ApplyConfig{Version: proto.ConfigVersion(data), SingboxConfig: data}
}

func activeProcess(t *testing.T, s *Supervisor) *singboxProcess {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.running() {
		t.Fatal("sing-box process is not running")
	}
	return s.process
}

func assertSavedConfig(t *testing.T, s *Supervisor, config proto.ApplyConfig) os.FileInfo {
	t.Helper()
	data, err := os.ReadFile(s.configPath)
	if err != nil || !bytes.Equal(data, config.SingboxConfig) {
		t.Fatalf("unexpected saved config: %s, %v", data, err)
	}
	info, err := os.Stat(s.configPath)
	if err != nil {
		t.Fatal(err)
	}
	return info
}
