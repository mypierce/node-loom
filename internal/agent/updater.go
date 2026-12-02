package agent

import (
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"

	"pulse-relay/internal/proto"
)

const maxAgentBinaryBytes = 256 << 20

func currentExecutableSHA256() string {
	var file *os.File
	if runtime.GOOS == "linux" {
		// The service path can have been replaced while this process is alive.
		file, _ = os.Open("/proc/self/exe")
	}
	if file == nil {
		exePath, err := os.Executable()
		if err != nil {
			return ""
		}
		file, err = os.Open(exePath)
		if err != nil {
			return ""
		}
	}
	defer file.Close()
	hasher := sha256.New()
	if _, err := io.Copy(hasher, file); err != nil {
		return ""
	}
	return hex.EncodeToString(hasher.Sum(nil))
}

func agentDownloadURL(wsEndpoint, downloadPath string) (string, error) {
	if downloadPath != "/dl/agent/amd64" && downloadPath != "/dl/agent/arm64" {
		return "", fmt.Errorf("invalid update path %q", downloadPath)
	}
	u, err := url.Parse(wsEndpoint)
	if err != nil {
		return "", fmt.Errorf("parse server endpoint: %w", err)
	}
	if u.Scheme != "wss" || u.Hostname() == "" || u.User != nil {
		return "", errors.New("self-updates require an authenticated WSS connection")
	}
	u.Scheme = "https"
	u.Path = downloadPath
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func downloadAndReplaceAgent(ctx context.Context, wsEndpoint string, update proto.UpdateAgent, targetPath string,
	transport http.RoundTripper, validate func(io.ReaderAt) error) (string, error) {
	expectedSHA := strings.ToLower(strings.TrimSpace(update.SHA256))
	if digest, err := hex.DecodeString(expectedSHA); err != nil || len(digest) != sha256.Size {
		return "", errors.New("update_agent requires a valid sha256")
	}
	downloadURL, err := agentDownloadURL(wsEndpoint, update.Path)
	if err != nil {
		return "", err
	}
	if targetPath == "" {
		exePath, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("resolve executable path: %w", err)
		}
		if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
			exePath = resolved
		}
		targetPath = exePath
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return "", err
	}
	client := &http.Client{
		Timeout:   proto.AgentDownloadTimeout,
		Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download agent binary: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download agent binary: HTTP %d", resp.StatusCode)
	}

	tmp, err := os.CreateTemp(filepath.Dir(targetPath), ".nodeloom-agent-update-*")
	if err != nil {
		return "", fmt.Errorf("create staging binary: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = tmp.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	hasher := sha256.New()
	limited := io.LimitReader(resp.Body, maxAgentBinaryBytes+1)
	written, err := io.Copy(io.MultiWriter(tmp, hasher), limited)
	if err != nil {
		return "", fmt.Errorf("receive agent binary: %w", err)
	}
	if written > maxAgentBinaryBytes {
		return "", errors.New("downloaded agent binary exceeds size limit")
	}
	actualSHA := hex.EncodeToString(hasher.Sum(nil))
	if actualSHA != expectedSHA {
		return "", fmt.Errorf("sha256 mismatch: got %s, want %s", actualSHA, expectedSHA)
	}
	if validate != nil {
		if err := validate(tmp); err != nil {
			return "", err
		}
	}
	if err := tmp.Chmod(0o755); err != nil {
		return "", fmt.Errorf("chmod staging binary: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		return "", fmt.Errorf("sync staging binary: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return "", fmt.Errorf("close staging binary: %w", err)
	}
	if err := os.Rename(tmpPath, targetPath); err != nil {
		return "", fmt.Errorf("replace agent binary: %w", err)
	}
	cleanup = false
	return targetPath, nil
}

func validateLinuxAgent(data io.ReaderAt) error {
	file, err := elf.NewFile(data)
	if err != nil {
		return fmt.Errorf("downloaded Agent is not an ELF executable: %w", err)
	}
	defer file.Close()
	machine := map[string]elf.Machine{"amd64": elf.EM_X86_64, "arm64": elf.EM_AARCH64}[runtime.GOARCH]
	if machine == 0 || file.Machine != machine || file.Class != elf.ELFCLASS64 || file.Data != elf.ELFDATA2LSB ||
		(file.Type != elf.ET_EXEC && file.Type != elf.ET_DYN) || (file.OSABI != elf.ELFOSABI_NONE && file.OSABI != elf.ELFOSABI_LINUX) ||
		file.Entry == 0 {
		return fmt.Errorf("downloaded Agent is not a Linux %s executable", runtime.GOARCH)
	}
	return nil
}

func applyAgentUpdate(ctx context.Context, wsEndpoint string, update proto.UpdateAgent, supervisor *Supervisor) error {
	if runtime.GOOS != "linux" {
		return nil
	}
	if update.Path != "/dl/agent/"+runtime.GOARCH {
		return fmt.Errorf("Agent update path does not match architecture %s", runtime.GOARCH)
	}
	exePath, err := downloadAndReplaceAgent(ctx, wsEndpoint, update, "", nil, validateLinuxAgent)
	if err != nil {
		return err
	}
	slog.Info("restarting agent after self-update", "version", update.Version, "path", exePath)
	return supervisor.restartAgent(func() error { return syscall.Exec(exePath, os.Args, os.Environ()) })
}
