package sshconsole

import (
	"errors"
	"io"
	"net"
	"time"

	"github.com/gorilla/websocket"
)

// Stream carries the SSH wire protocol in binary WebSocket frames. It permits
// one concurrent reader and one concurrent writer, as does the WebSocket.
type Stream struct {
	net.Conn
	ws     *websocket.Conn
	reader io.Reader
}

func NewStream(ws *websocket.Conn) *Stream {
	return &Stream{Conn: ws.NetConn(), ws: ws}
}

func (s *Stream) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for {
		if s.reader == nil {
			kind, reader, err := s.ws.NextReader()
			if err != nil {
				return 0, err
			}
			if kind != websocket.BinaryMessage {
				return 0, errors.New("expected binary SSH transport frame")
			}
			s.reader = reader
		}
		n, err := s.reader.Read(p)
		if err != io.EOF {
			return n, err
		}
		s.reader = nil
		if n > 0 {
			return n, nil
		}
	}
}

func (s *Stream) Write(p []byte) (int, error) {
	written := 0
	for len(p) > 0 {
		chunk := min(len(p), 32<<10)
		if err := s.ws.SetWriteDeadline(time.Now().Add(10 * time.Second)); err != nil {
			return written, err
		}
		if err := s.ws.WriteMessage(websocket.BinaryMessage, p[:chunk]); err != nil {
			return written, err
		}
		written += chunk
		p = p[chunk:]
	}
	return written, nil
}
