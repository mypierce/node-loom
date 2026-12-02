//go:build !linux

package agent

import (
	"context"
	"errors"

	"github.com/gorilla/websocket"
)

type localTerminal struct{}

func configureLocalTerminal(string) (*localTerminal, error) {
	return nil, errors.New("online terminal is only available on Linux agents")
}

func (*localTerminal) serve(context.Context, *websocket.Conn) {}
