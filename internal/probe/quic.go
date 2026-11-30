package probe

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"net"
)

// QUIC verifies a response tied to randomized connection IDs. For obfuscated
// endpoints it sends a protected Initial because servers may suppress version
// negotiation. Neither probe needs the proxy account credentials.
func QUIC(ctx context.Context, conn net.Conn, obfs, obfsPassword, serverName string) error {
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	var destination, source [8]byte
	rand.Read(destination[:])
	rand.Read(source[:])
	var packets [][]byte
	var responseKeys initialKeys
	switch obfs {
	case "":
		packet := make([]byte, 1200)
		copy(packet, []byte{0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 8})
		copy(packet[6:14], destination[:])
		packet[14] = 8
		copy(packet[15:23], source[:])
		packets = [][]byte{packet}
	case "salamander", "gecko":
		initial, err := makeQUICInitial(ctx, destination[:], source[:], serverName)
		if err != nil {
			return err
		}
		responseKeys, err = initialProtection(destination[:], "server in")
		if err != nil {
			return err
		}
		if obfs == "gecko" {
			packets = geckoPackets(initial, obfsPassword)
		} else {
			packets = [][]byte{wrapSalamander(initial, obfsPassword)}
		}
	default:
		return errors.New("unsupported QUIC obfuscation")
	}
	for _, packet := range packets {
		if _, err := conn.Write(packet); err != nil {
			return err
		}
	}
	fragments := make(geckoReassembly)
	var buffer [2048]byte
	for {
		n, err := conn.Read(buffer[:])
		if err != nil {
			return err
		}
		reply := buffer[:n]
		if obfs != "" {
			if len(reply) <= 8 {
				continue
			}
			salamander(reply, obfsPassword)
			reply = reply[8:]
			if obfs == "gecko" {
				reply = fragments.add(reply)
			}
			if validQUICInitialResponse(reply, destination[:], source[:], responseKeys) {
				return nil
			}
			continue
		}
		if len(reply) >= 27 && (len(reply)-23)%4 == 0 && reply[0]&0x80 != 0 &&
			bytes.Equal(reply[1:5], []byte{0, 0, 0, 0}) &&
			reply[5] == 8 && bytes.Equal(reply[6:14], source[:]) &&
			reply[14] == 8 && bytes.Equal(reply[15:23], destination[:]) {
			return nil
		}
	}
}

func wrapSalamander(payload []byte, password string) []byte {
	packet := make([]byte, 8, 8+len(payload))
	rand.Read(packet)
	packet = append(packet, payload...)
	salamander(packet, password)
	return packet
}
