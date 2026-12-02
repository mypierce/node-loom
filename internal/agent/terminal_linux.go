package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"

	"pulse-relay/internal/proto"
	"pulse-relay/internal/sshconsole"
)

type localTerminal struct {
	account    *user.User
	credential *syscall.Credential
}

func configureLocalTerminal(username string) (*localTerminal, error) {
	account, err := user.Lookup(username)
	if err != nil {
		return nil, err
	}
	uid, uidErr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gidErr := strconv.ParseUint(account.Gid, 10, 32)
	if uidErr != nil || gidErr != nil || uid == 0 || gid == 0 {
		return nil, errors.New("online terminal requires a non-root account and group")
	}
	if info, err := os.Stat(account.HomeDir); !filepath.IsAbs(account.HomeDir) || err != nil || !info.IsDir() {
		return nil, errors.New("online terminal requires an existing home directory")
	}
	settings := &localTerminal{account: account}
	switch {
	case os.Geteuid() == 0:
		ids, err := account.GroupIds()
		if err != nil {
			return nil, err
		}
		groups := make([]uint32, 0, len(ids))
		for _, id := range ids {
			group, err := strconv.ParseUint(id, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("read terminal account group: %w", err)
			}
			if group != 0 {
				groups = append(groups, uint32(group))
			}
		}
		settings.credential = &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}
	case uint64(os.Geteuid()) != uid || uint64(os.Getegid()) != gid:
		return nil, errors.New("agent cannot switch to the configured terminal account")
	}
	return settings, nil
}

func (t *localTerminal) serve(ctx context.Context, conn *websocket.Conn) {
	send := func(frame proto.SSHFrame) error {
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		return conn.WriteJSON(frame)
	}
	if err := send(proto.SSHFrame{Type: "ready"}); err != nil {
		return
	}
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	var start proto.SSHFrame
	if err := conn.ReadJSON(&start); err != nil || start.Type != "start" || !start.ValidSize() {
		_ = send(proto.SSHFrame{Type: "error", Message: "无效的在线终端请求"})
		return
	}
	cmd := exec.Command("/bin/sh", "-i")
	cmd.Dir = t.account.HomeDir
	cmd.Env = []string{
		"PATH=/usr/local/bin:/usr/bin:/bin", "TERM=xterm-256color", "SHELL=/bin/sh",
		"HOME=" + t.account.HomeDir, "USER=" + t.account.Username, "LOGNAME=" + t.account.Username,
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: t.credential}
	terminal, err := pty.StartWithSize(cmd, terminalSize(start))
	if err != nil {
		_ = send(proto.SSHFrame{Type: "error", Message: "探针无法启动本机终端，请检查账户和 PTY 配置"})
		return
	}
	defer func() {
		_ = cmd.Process.Kill()
		terminal.Close()
		_ = cmd.Wait()
	}()
	_ = conn.SetReadDeadline(time.Time{})
	if err := send(proto.SSHFrame{Type: "connected"}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		defer func() { done <- struct{}{} }()
		_, _ = io.Copy(sshconsole.NewStream(conn), terminal)
	}()
	go func() {
		defer func() { done <- struct{}{} }()
		receiveTerminalInput(conn, terminal)
	}()
	select {
	case <-ctx.Done():
	case <-done:
	}
}

func receiveTerminalInput(conn *websocket.Conn, terminal *os.File) {
	for {
		kind, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		switch kind {
		case websocket.BinaryMessage:
			if _, err := terminal.Write(data); err != nil {
				return
			}
		case websocket.TextMessage:
			var frame proto.SSHFrame
			if json.Unmarshal(data, &frame) != nil || frame.Type != "resize" || !frame.ValidSize() {
				return
			}
			if err := pty.Setsize(terminal, terminalSize(frame)); err != nil {
				return
			}
		}
	}
}

func terminalSize(frame proto.SSHFrame) *pty.Winsize {
	return &pty.Winsize{Rows: uint16(frame.Rows), Cols: uint16(frame.Cols)}
}
