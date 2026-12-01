package sshconsole

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"golang.org/x/crypto/ssh"

	"pulse-relay/internal/proto"
)

func TestSSHAuthenticatesLocalSessionAndVerifiesFingerprint(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	_, userKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSigner, err := ssh.NewSignerFromKey(userKey)
	if err != nil {
		t.Fatal(err)
	}
	encryptedKey, err := ssh.MarshalPrivateKeyWithPassphrase(userKey, "test-key", []byte("test-passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name string
		pin  string
		key  bool
	}{
		{name: "confirm first-use fingerprint"},
		{name: "authenticate with encrypted private key", pin: ssh.FingerprintSHA256(signer.PublicKey()), key: true},
		{name: "reject changed fingerprint", pin: "SHA256:previously-trusted-key"},
	} {
		t.Run(test.name, func(t *testing.T) {
			local, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer local.Close()
			var authenticated atomic.Bool
			config := &ssh.ServerConfig{
				PasswordCallback: func(meta ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
					if meta.User() != "fixture" || string(password) != "test-only" {
						return nil, errors.New("invalid credentials")
					}
					authenticated.Store(true)
					return nil, nil
				},
				PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
					if meta.User() != "fixture" || !bytes.Equal(key.Marshal(), userSigner.PublicKey().Marshal()) {
						return nil, errors.New("invalid key")
					}
					authenticated.Store(true)
					return nil, nil
				},
			}
			config.AddHostKey(signer)
			go acceptTestSSHShell(local, config)

			upgrader := websocket.Upgrader{}
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				ws, err := upgrader.Upgrade(w, r, nil)
				if err != nil {
					return
				}
				defer ws.Close()
				tcp, err := (&net.Dialer{}).DialContext(r.Context(), "tcp", local.Addr().String())
				if err != nil {
					return
				}
				_ = Run(r.Context(), ws, tcp)
			}))
			defer server.Close()
			ws, _, err := websocket.DefaultDialer.DialContext(t.Context(), "ws"+strings.TrimPrefix(server.URL, "http"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer ws.Close()
			deadline := time.Now().Add(5 * time.Second)
			_ = ws.SetReadDeadline(deadline)
			_ = ws.SetWriteDeadline(deadline)
			login := proto.SSHFrame{Type: "login", User: "fixture", Fingerprint: test.pin, Rows: 24, Cols: 80}
			if test.key {
				login.PrivateKey = string(pem.EncodeToMemory(encryptedKey))
				login.Passphrase = "test-passphrase"
			} else {
				login.Password = "test-only"
			}
			if err := ws.WriteJSON(login); err != nil {
				t.Fatal(err)
			}
			first, err := readSSHFrame(ws)
			if err != nil {
				t.Fatal(err)
			}
			if test.pin != "" && !test.key {
				if first.Type != "error" || !strings.Contains(first.Message, "指纹已更改") || authenticated.Load() {
					t.Fatalf("wrong fingerprint reached SSH authentication: %+v", first)
				}
				return
			}
			if test.pin == "" {
				if first.Type != "fingerprint" || first.Fingerprint != ssh.FingerprintSHA256(signer.PublicKey()) || authenticated.Load() {
					t.Fatalf("expected host verification before SSH authentication: %+v", first)
				}
				if err := ws.WriteJSON(proto.SSHFrame{Type: "confirm", Fingerprint: first.Fingerprint}); err != nil {
					t.Fatal(err)
				}
				first, err = readSSHFrame(ws)
			}
			if err != nil || first.Type != "connected" || !authenticated.Load() {
				t.Fatalf("expected authenticated SSH terminal: %+v, %v", first, err)
			}
			if err := ws.WriteMessage(websocket.BinaryMessage, []byte("term")); err != nil {
				t.Fatal(err)
			}
			kind, data, err := ws.ReadMessage()
			if err != nil || kind != websocket.BinaryMessage || string(data) != "term" {
				t.Fatalf("terminal output %q: %v", data, err)
			}
		})
	}
}

func acceptTestSSHShell(listener net.Listener, config *ssh.ServerConfig) {
	tcp, err := listener.Accept()
	if err != nil {
		return
	}
	defer tcp.Close()
	_ = tcp.SetDeadline(time.Now().Add(8 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(tcp, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for channel := range channels {
		term, localRequests, err := channel.Accept()
		if err != nil {
			return
		}
		defer term.Close()
		go func() {
			for req := range localRequests {
				_ = req.Reply(req.Type == "pty-req" || req.Type == "shell", nil)
			}
		}()
		_, _ = io.CopyN(term, term, 4)
		return
	}
}
