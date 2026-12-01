package sshconsole

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"pulse-relay/internal/proto"
)

// Run authenticates to sshd through an SSH byte stream and serves the browser terminal.
func Run(ctx context.Context, conn *websocket.Conn, tcp net.Conn) (result error) {
	output := &sshOutput{conn: conn}
	defer tcp.Close()
	stop := context.AfterFunc(ctx, func() { tcp.Close() })
	defer stop()
	defer func() {
		if result != nil && ctx.Err() == nil {
			_ = output.event(proto.SSHFrame{Type: "error", Message: result.Error()})
		}
	}()
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	login, err := readSSHFrame(conn)
	if err != nil || login.Type != "login" || !validTerminalSize(login) {
		return errors.New("无效的 SSH 登录请求")
	}
	config, err := sshLoginConfig(login)
	if err != nil {
		return err
	}
	config.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if login.Fingerprint != "" {
			if login.Fingerprint != fingerprint {
				return errors.New("SSH 主机指纹已更改")
			}
			return nil
		}
		if err := output.event(proto.SSHFrame{Type: "fingerprint", Fingerprint: fingerprint}); err != nil {
			return err
		}
		if err := conn.SetReadDeadline(time.Now().Add(75 * time.Second)); err != nil {
			return err
		}
		confirm, err := readSSHFrame(conn)
		if err != nil || confirm.Type != "confirm" || confirm.Fingerprint != fingerprint {
			return errors.New("未确认 SSH 主机指纹")
		}
		return nil
	}

	_ = tcp.SetDeadline(time.Now().Add(90 * time.Second))
	sshConn, channels, requests, err := ssh.NewClientConn(tcp, "localhost", config)
	if err != nil {
		return err
	}
	client := ssh.NewClient(sshConn, channels, requests)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return err
	}
	defer session.Close()
	input, err := session.StdinPipe()
	if err != nil {
		return err
	}
	defer input.Close()
	session.Stdout, session.Stderr = output, output
	if err := session.RequestPty("xterm-256color", login.Rows, login.Cols, ssh.TerminalModes{
		ssh.ECHO: 1, ssh.TTY_OP_ISPEED: 38400, ssh.TTY_OP_OSPEED: 38400,
	}); err != nil {
		return err
	}
	if err := session.Shell(); err != nil {
		return err
	}
	_ = tcp.SetDeadline(time.Time{})
	_ = conn.SetReadDeadline(time.Time{})
	if err := output.event(proto.SSHFrame{Type: "connected"}); err != nil {
		return err
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = session.Wait()
		_ = output.event(proto.SSHFrame{Type: "closed"})
		conn.Close()
	}()
	receiveSSHInput(conn, input, session)
	tcp.Close()
	<-done
	return nil
}

func sshLoginConfig(login proto.SSHFrame) (*ssh.ClientConfig, error) {
	user := strings.TrimSpace(login.User)
	if user == "" || len(user) > 128 || strings.ContainsAny(user, "\x00\r\n") {
		return nil, errors.New("请输入 SSH 用户名")
	}
	var auth ssh.AuthMethod
	switch {
	case login.Password != "" && login.PrivateKey == "":
		auth = ssh.Password(login.Password)
	case login.Password == "" && login.PrivateKey != "":
		var signer ssh.Signer
		var err error
		if login.Passphrase == "" {
			signer, err = ssh.ParsePrivateKey([]byte(login.PrivateKey))
		} else {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(login.PrivateKey), []byte(login.Passphrase))
		}
		if err != nil {
			return nil, errors.New("无法读取 SSH 私钥，请检查密钥格式和口令")
		}
		auth = ssh.PublicKeys(signer)
	default:
		return nil, errors.New("请选择密码或私钥登录")
	}
	return &ssh.ClientConfig{User: user, Auth: []ssh.AuthMethod{auth}}, nil
}

func receiveSSHInput(conn *websocket.Conn, input io.Writer, session *ssh.Session) {
	for {
		kind, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if kind == websocket.BinaryMessage {
			if _, err := input.Write(data); err != nil {
				return
			}
			continue
		}
		var frame proto.SSHFrame
		if kind != websocket.TextMessage || json.Unmarshal(data, &frame) != nil ||
			frame.Type != "resize" || !validTerminalSize(frame) {
			return
		}
		if err := session.WindowChange(frame.Rows, frame.Cols); err != nil {
			return
		}
	}
}

func readSSHFrame(conn *websocket.Conn) (proto.SSHFrame, error) {
	var frame proto.SSHFrame
	kind, data, err := conn.ReadMessage()
	if err != nil {
		return frame, err
	}
	if kind != websocket.TextMessage {
		return frame, errors.New("expected SSH control frame")
	}
	return frame, json.Unmarshal(data, &frame)
}

func validTerminalSize(frame proto.SSHFrame) bool {
	return frame.Rows > 0 && frame.Rows <= 256 && frame.Cols > 0 && frame.Cols <= 512
}

type sshOutput struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (o *sshOutput) event(frame proto.SSHFrame) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return err
	}
	return o.conn.WriteJSON(frame)
}

func (o *sshOutput) Write(data []byte) (int, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if err := o.conn.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return 0, err
	}
	if err := o.conn.WriteMessage(websocket.BinaryMessage, data); err != nil {
		return 0, err
	}
	return len(data), nil
}
