package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"pulse-relay/internal/proto"
)

const (
	defaultStateDir = "/var/lib/nodeloom"
	checkTimeout    = 8 * time.Second
	startupGrace    = 400 * time.Millisecond
	stopTimeout     = 5 * time.Second
	restartInterval = 5 * time.Second
)

type SupervisorOptions struct {
	StateDir   string
	SingboxBin string
	RealmBin   string
}

type Supervisor struct {
	mu          sync.Mutex
	singbox     service
	realm       service
	pings       atomic.Pointer[proto.ApplyConfig]
	openedPorts map[int]bool
	openPort    func(context.Context, int) error
	lock        *os.File
	tempDir     bool
	closed      bool
	cancel      context.CancelFunc
	done        chan struct{}
}

type service struct {
	name       string
	configPath string
	binary     string
	args       []string
	config     []byte
	process    *managedProcess
}

type managedProcess struct {
	cmd    *exec.Cmd
	done   chan struct{}
	err    error // Read after done closes.
	output diagnosticOutput
}

func NewSupervisor(options SupervisorOptions) (*Supervisor, error) {
	if options.SingboxBin == "" {
		options.SingboxBin = "sing-box"
	}
	if options.RealmBin == "" {
		options.RealmBin = "realm"
	}
	dir := options.StateDir
	if dir == "" {
		dir = defaultStateDir
	}

	lock, err := lockStateDir(dir)
	tempDir := false
	if options.StateDir == "" && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) || errors.Is(err, os.ErrNotExist)) {
		dir, err = os.MkdirTemp(".", ".nodeloom-")
		if err != nil {
			return nil, fmt.Errorf("create temporary state directory: %w", err)
		}
		lock, err = lockStateDir(dir)
		if err != nil {
			os.RemoveAll(dir)
		}
		tempDir = true
	}
	if err != nil {
		return nil, fmt.Errorf("open state directory %s: %w", dir, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	singboxPath := filepath.Join(dir, "config.json")
	realmPath := filepath.Join(dir, "realm.toml")
	s := &Supervisor{
		singbox: service{name: "sing-box", configPath: singboxPath, binary: options.SingboxBin,
			args: []string{"run", "-c", singboxPath}},
		realm: service{name: "realm", configPath: realmPath, binary: options.RealmBin,
			args: []string{"-c", realmPath}},
		openedPorts: make(map[int]bool),
		openPort:    openFirewallPort,
		lock:        lock, tempDir: tempDir, cancel: cancel, done: make(chan struct{}),
	}
	for _, runtime := range []*service{&s.singbox, &s.realm} {
		config, err := os.ReadFile(runtime.configPath)
		if err == nil {
			runtime.config = config
		} else if !errors.Is(err, os.ErrNotExist) {
			slog.Warn("read saved config", "service", runtime.name, "error", err)
		}
	}
	go s.watch(ctx)
	return s, nil
}

func lockStateDir(dir string) (*os.File, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(filepath.Join(dir, ".agent.lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("lock state directory: %w", err)
	}
	return lock, nil
}

func (s *Supervisor) Apply(ctx context.Context, config proto.ApplyConfig) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("supervisor is closed")
	}
	if len(config.SingboxConfig) == 0 || config.Version == "" || proto.ConfigVersion(config) != config.Version {
		return errors.New("configuration does not match its SHA256 version")
	}
	// Probe the proposed landing endpoints even on apply failure so the panel
	// can diagnose connectivity alongside a rejected configuration.
	s.pings.Store(&proto.ApplyConfig{Version: config.Version, PingTargets: maps.Clone(config.PingTargets),
		PingProtocols: maps.Clone(config.PingProtocols)})
	previousSingbox, hadRealm := s.singbox.config, len(s.realm.config) > 0
	realmConfig := []byte(config.RealmConfig)
	realmChanged := !bytes.Equal(realmConfig, s.realm.config)
	var stopRealm func() error
	if realmChanged {
		// Release old Realm listeners before starting sing-box. A coalesced
		// update can move a port from one runtime to the other.
		stopRealm = s.realm.stop
	}
	if err := s.singbox.applySingbox(ctx, config.SingboxConfig, stopRealm); err != nil {
		return errors.Join(err, s.realm.ensureRunning())
	}
	if err := s.realm.applyRealm(realmConfig); err != nil {
		if !hadRealm {
			// Keep the first Realm configuration available for the watchdog
			// when the executable has not been installed yet.
			s.ensurePorts(ctx, extractSingboxPorts(config.SingboxConfig))
			return err
		}
		var restoreErr error
		if !bytes.Equal(s.singbox.config, previousSingbox) {
			// Release any transferred listener before restarting the old Realm.
			restoreErr = s.singbox.applySingbox(context.WithoutCancel(ctx), previousSingbox, nil)
		}
		return errors.Join(err, restoreErr, s.realm.ensureRunning())
	}
	s.ensurePorts(ctx, extractSingboxPorts(config.SingboxConfig))
	s.ensurePorts(ctx, extractRealmPorts(realmConfig))
	return nil
}

func (s *Supervisor) ensurePorts(ctx context.Context, ports []int) {
	if s.openPort == nil {
		return
	}
	for _, port := range ports {
		if ctx.Err() != nil {
			return
		}
		if s.openedPorts[port] {
			continue
		}
		if err := s.openPort(ctx, port); err != nil {
			slog.Warn("open firewall port", "port", port, "error", err)
			continue
		}
		s.openedPorts[port] = true
	}
}

func extractSingboxPorts(config []byte) []int {
	var parsed struct {
		Inbounds []struct {
			ListenPort int `json:"listen_port"`
		} `json:"inbounds"`
	}
	if err := json.Unmarshal(config, &parsed); err != nil {
		return nil
	}
	ports := make([]int, 0, len(parsed.Inbounds))
	for _, inbound := range parsed.Inbounds {
		if inbound.ListenPort > 0 && inbound.ListenPort <= 65535 {
			ports = append(ports, inbound.ListenPort)
		}
	}
	return ports
}

func extractRealmPorts(config []byte) []int {
	var ports []int
	for _, line := range strings.Split(string(config), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "listen") {
			continue
		}
		_, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		_, portStr, err := net.SplitHostPort(value)
		if err != nil {
			continue
		}
		if port, err := strconv.Atoi(portStr); err == nil && port > 0 && port <= 65535 {
			ports = append(ports, port)
		}
	}
	return ports
}

func (s *service) applySingbox(ctx context.Context, config []byte, beforeInstall func() error) error {
	if len(config) == 0 || singboxIdle(config) {
		if bytes.Equal(config, s.config) && !s.running() {
			return nil
		}
		if err := s.stop(); err != nil {
			return err
		}
		if err := os.Remove(s.configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return errors.Join(fmt.Errorf("remove idle sing-box config: %w", err), s.ensureRunning())
		}
		s.config = bytes.Clone(config)
		return nil
	}
	if bytes.Equal(config, s.config) && s.running() {
		return nil
	}
	path, err := stageConfig(s.configPath, config)
	if err != nil {
		return fmt.Errorf("stage sing-box config: %w", err)
	}
	defer os.Remove(path)
	if err := s.check(ctx, path); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	backup, err := s.backupConfig(path)
	if err != nil {
		return err
	}
	if beforeInstall != nil {
		if err := beforeInstall(); err != nil {
			if backup != "" {
				os.Remove(backup)
			}
			return err
		}
	}
	if err := os.Rename(path, s.configPath); err != nil {
		if backup != "" {
			os.Remove(backup)
		}
		return fmt.Errorf("install sing-box config: %w", err)
	}

	if err := s.restart(); err != nil {
		if restoreErr := s.restoreConfig(backup); restoreErr != nil {
			return errors.Join(err, restoreErr)
		}
		return errors.Join(err, s.ensureRunning())
	}
	s.config = bytes.Clone(config)
	if backup != "" {
		os.Remove(backup)
	}
	return nil
}

func (s *service) applyRealm(config []byte) error {
	if bytes.Equal(config, s.config) {
		return s.ensureRunning()
	}
	if len(config) == 0 {
		if err := s.stop(); err != nil {
			return err
		}
		if err := os.Remove(s.configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove realm config: %w", err)
		}
		s.config = nil
		return nil
	}
	path, err := stageConfig(s.configPath, config)
	if err != nil {
		return fmt.Errorf("stage realm config: %w", err)
	}
	defer os.Remove(path)
	backup, err := s.backupConfig(path)
	if err != nil {
		return err
	}
	if err := s.stop(); err != nil {
		if backup != "" {
			os.Remove(backup)
		}
		return err
	}
	if err := os.Rename(path, s.configPath); err != nil {
		if backup != "" {
			os.Remove(backup)
		}
		return fmt.Errorf("install realm config: %w", err)
	}
	err = s.start()
	if backup != "" {
		if err != nil {
			return errors.Join(err, s.restoreConfig(backup))
		}
		os.Remove(backup)
	}
	s.config = bytes.Clone(config)
	return err
}

func stageConfig(configPath string, config []byte) (string, error) {
	file, err := os.CreateTemp(filepath.Dir(configPath), ".config-*"+filepath.Ext(configPath))
	if err != nil {
		return "", err
	}
	path := file.Name()
	_, writeErr := file.Write(config)
	var syncErr error
	if writeErr == nil {
		syncErr = file.Sync()
	}
	if err := errors.Join(writeErr, syncErr, file.Close()); err != nil {
		os.Remove(path)
		return "", err
	}
	return path, nil
}

func (s *service) check(ctx context.Context, path string) error {
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	var output diagnosticOutput
	cmd := exec.CommandContext(ctx, s.binary, "check", "-c", path)
	cmd.WaitDelay = time.Second
	cmd.Stdout, cmd.Stderr = &output, &output
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		return output.wrap("sing-box check", err)
	}
	return nil
}

func (s *service) running() bool {
	if s.process == nil {
		return false
	}
	select {
	case <-s.process.done:
		return false
	default:
		return true
	}
}

func (s *service) start() error {
	cmd := exec.Command(s.binary, s.args...)
	process := &managedProcess{cmd: cmd, done: make(chan struct{})}
	cmd.WaitDelay = time.Second
	cmd.Stdout, cmd.Stderr = &process.output, &process.output
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start %s: %w", s.name, err)
	}
	s.process = process
	go func() {
		process.err = cmd.Wait()
		close(process.done)
	}()

	timer := time.NewTimer(startupGrace)
	defer timer.Stop()
	select {
	case <-process.done:
		return process.exitError(s.name)
	case <-timer.C:
		return nil
	}
}

func (s *service) stop() error {
	if !s.running() {
		s.process = nil
		return nil
	}
	process := s.process
	if err := process.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop %s: %w", s.name, err)
	}
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	select {
	case <-process.done:
	case <-timer.C:
		if err := process.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("kill unresponsive %s: %w", s.name, err)
		}
		<-process.done
	}
	s.process = nil
	return nil
}

func (s *service) restart() error {
	if err := s.stop(); err != nil {
		return err
	}
	return s.start()
}

func (s *service) backupConfig(staged string) (string, error) {
	if len(s.config) == 0 || (s.name == "sing-box" && singboxIdle(s.config)) {
		return "", nil
	}
	backup := staged + ".previous"
	if err := os.Link(s.configPath, backup); err != nil {
		return "", fmt.Errorf("back up previous %s config: %w", s.name, err)
	}
	return backup, nil
}

func (s *service) restoreConfig(backup string) error {
	if backup == "" {
		if err := os.Remove(s.configPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove failed %s config: %w", s.name, err)
		}
		return nil
	}
	if err := os.Rename(backup, s.configPath); err != nil {
		s.config = nil
		return fmt.Errorf("restore previous %s config (saved as %s): %w", s.name, backup, err)
	}
	return nil
}

func (s *service) ensureRunning() error {
	if len(s.config) == 0 || s.running() || (s.name == "sing-box" && singboxIdle(s.config)) {
		return nil
	}
	return s.start()
}

func singboxIdle(config []byte) bool {
	var parsed struct {
		Inbounds json.RawMessage `json:"inbounds"`
	}
	if err := json.Unmarshal(config, &parsed); err != nil || len(parsed.Inbounds) == 0 {
		return false
	}
	var inbounds []json.RawMessage
	if err := json.Unmarshal(parsed.Inbounds, &inbounds); err != nil {
		return false
	}
	return len(inbounds) == 0
}

func (s *Supervisor) watch(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(restartInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.recoverServices(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Supervisor) recoverServices(ctx context.Context) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, runtime := range []*service{&s.singbox, &s.realm} {
		if ctx.Err() != nil {
			return
		}
		if runtime.process != nil && !runtime.running() {
			slog.Warn("managed process stopped", "service", runtime.name, "error", runtime.process.exitError(runtime.name))
			runtime.process = nil
		}
		if err := runtime.ensureRunning(); err != nil {
			slog.Warn("could not restart managed process", "service", runtime.name, "error", err)
		}
	}
	// Saved configurations may start before the panel reconnects, and the
	// firewall can temporarily fail during the initial apply.
	firewallCtx, cancel := context.WithTimeout(ctx, restartInterval)
	defer cancel()
	if s.singbox.running() {
		s.ensurePorts(firewallCtx, extractSingboxPorts(s.singbox.config))
	}
	if s.realm.running() {
		s.ensurePorts(firewallCtx, extractRealmPorts(s.realm.config))
	}
}

func (s *Supervisor) Close() error {
	s.cancel()
	<-s.done
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	err := errors.Join(s.singbox.stop(), s.realm.stop(), s.lock.Close())
	if s.tempDir {
		err = errors.Join(err, os.RemoveAll(filepath.Dir(s.singbox.configPath)))
	}
	return err
}

// restartAgent replaces the process after stopping its managed children. Keep
// the supervisor usable if exec returns an error.
func (s *Supervisor) restartAgent(execAgent func() error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("supervisor is closed")
	}
	err := errors.Join(s.singbox.stop(), s.realm.stop())
	if err == nil {
		err = execAgent()
	}
	return errors.Join(err, s.singbox.ensureRunning(), s.realm.ensureRunning())
}

func (p *managedProcess) exitError(name string) error {
	err := p.err
	if err == nil {
		err = errors.New("process exited")
	}
	return p.output.wrap(name+" exited", err)
}

type diagnosticOutput struct{ buffer bytes.Buffer }

func (o *diagnosticOutput) Write(data []byte) (int, error) {
	o.buffer.Write(data[:min(len(data), (4<<10)-o.buffer.Len())])
	return len(data), nil
}

func (o *diagnosticOutput) wrap(action string, err error) error {
	if output := strings.TrimSpace(o.buffer.String()); output != "" {
		return fmt.Errorf("%s: %w: %s", action, err, output)
	}
	return fmt.Errorf("%s: %w", action, err)
}
