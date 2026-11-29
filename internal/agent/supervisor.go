package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"pulse-relay/internal/proto"
)

const (
	defaultStateDir = "/var/lib/pulserelay"
	checkTimeout    = 8 * time.Second
	startupGrace    = 400 * time.Millisecond
	stopTimeout     = 5 * time.Second
	restartInterval = 5 * time.Second
)

type SupervisorOptions struct {
	StateDir   string
	SingboxBin string
}

type Supervisor struct {
	mu         sync.Mutex
	configPath string
	binary     string
	lock       *os.File
	tempDir    bool
	version    string
	process    *singboxProcess
	closed     bool
	cancel     context.CancelFunc
	done       chan struct{}
}

type singboxProcess struct {
	cmd    *exec.Cmd
	done   chan struct{}
	err    error // Read after done closes.
	output diagnosticOutput
}

func NewSupervisor(options SupervisorOptions) (*Supervisor, error) {
	if options.SingboxBin == "" {
		options.SingboxBin = "sing-box"
	}
	dir := options.StateDir
	if dir == "" {
		dir = defaultStateDir
	}

	lock, err := lockStateDir(dir)
	tempDir := false
	if options.StateDir == "" && (errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) || errors.Is(err, os.ErrNotExist)) {
		dir, err = os.MkdirTemp(".", ".pulserelay-")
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
	s := &Supervisor{
		configPath: filepath.Join(dir, "config.json"), binary: options.SingboxBin,
		lock: lock, tempDir: tempDir, cancel: cancel, done: make(chan struct{}),
	}
	if config, err := os.ReadFile(s.configPath); err == nil {
		s.version = proto.ConfigVersion(config)
	} else if !errors.Is(err, os.ErrNotExist) {
		slog.Warn("read saved sing-box config", "error", err)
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
		return errors.New("sing-box supervisor is closed")
	}
	if len(config.SingboxConfig) == 0 || proto.ConfigVersion(config.SingboxConfig) != config.Version {
		return errors.New("sing-box configuration does not match its SHA256 version")
	}
	if config.Version == s.version && s.running() {
		return nil
	}

	path, err := s.stage(config.SingboxConfig)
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

	backup := ""
	if s.version != "" {
		backup = path + ".previous"
		if err := os.Link(s.configPath, backup); err != nil {
			return fmt.Errorf("back up previous sing-box config: %w", err)
		}
	}
	if err := os.Rename(path, s.configPath); err != nil {
		if backup != "" {
			os.Remove(backup)
		}
		return fmt.Errorf("install sing-box config: %w", err)
	}

	if err := s.restart(); err != nil {
		return errors.Join(err, s.rollback(backup))
	}
	s.version = config.Version
	if backup != "" {
		os.Remove(backup)
	}
	return nil
}

func (s *Supervisor) stage(config []byte) (string, error) {
	file, err := os.CreateTemp(filepath.Dir(s.configPath), ".config-*.json")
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

func (s *Supervisor) check(ctx context.Context, path string) error {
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

func (s *Supervisor) running() bool {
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

func (s *Supervisor) start() error {
	cmd := exec.Command(s.binary, "run", "-c", s.configPath)
	process := &singboxProcess{cmd: cmd, done: make(chan struct{})}
	cmd.WaitDelay = time.Second
	cmd.Stderr = &process.output
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start sing-box: %w", err)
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
		return process.exitError()
	case <-timer.C:
		return nil
	}
}

func (s *Supervisor) stop() error {
	if !s.running() {
		s.process = nil
		return nil
	}
	process := s.process
	if err := process.cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("stop sing-box: %w", err)
	}
	timer := time.NewTimer(stopTimeout)
	defer timer.Stop()
	select {
	case <-process.done:
	case <-timer.C:
		if err := process.cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("kill unresponsive sing-box: %w", err)
		}
		<-process.done
	}
	s.process = nil
	return nil
}

func (s *Supervisor) restart() error {
	if err := s.stop(); err != nil {
		return err
	}
	return s.start()
}

func (s *Supervisor) rollback(backup string) error {
	if backup == "" {
		if err := os.Remove(s.configPath); err != nil {
			return fmt.Errorf("remove failed sing-box config: %w", err)
		}
		return nil
	}
	if err := os.Rename(backup, s.configPath); err != nil {
		s.version = ""
		return fmt.Errorf("restore previous sing-box config (saved as %s): %w", backup, err)
	}
	if !s.running() {
		if err := s.start(); err != nil {
			return fmt.Errorf("restart previous sing-box config: %w", err)
		}
	}
	return nil
}

func (s *Supervisor) watch(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(restartInterval)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.mu.Lock()
		if ctx.Err() == nil && s.version != "" && !s.running() {
			if s.process != nil {
				slog.Warn("sing-box stopped", "error", s.process.exitError())
			}
			if err := s.start(); err != nil {
				slog.Warn("could not restart sing-box", "error", err)
			}
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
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
	if err := s.stop(); err != nil {
		return err
	}
	err := s.lock.Close()
	if s.tempDir {
		err = errors.Join(err, os.RemoveAll(filepath.Dir(s.configPath)))
	}
	return err
}

func (p *singboxProcess) exitError() error {
	err := p.err
	if err == nil {
		err = errors.New("process exited")
	}
	return p.output.wrap("sing-box run", err)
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
