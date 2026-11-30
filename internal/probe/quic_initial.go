package probe

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
)

// QUIC v1 packet protection uses fixed initial and Retry labels from RFC 9001.
var (
	initialSalt = []byte{0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}
	retryKey    = []byte{0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e}
	retryNonce  = []byte{0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb}
)

type initialKeys struct {
	aead   cipher.AEAD
	header cipher.Block
	iv     [12]byte
}

func initialProtection(destination []byte, side string) (initialKeys, error) {
	// All HKDF sizes and AES parameters here are fixed by QUIC v1.
	secret, err := hkdf.Extract(sha256.New, destination, initialSalt)
	if err != nil {
		return initialKeys{}, err
	}
	secret = expandInitial(secret, side, sha256.Size)
	block, _ := aes.NewCipher(expandInitial(secret, "quic key", 16))
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return initialKeys{}, err
	}
	header, _ := aes.NewCipher(expandInitial(secret, "quic hp", 16))
	return initialKeys{aead: aead, header: header, iv: [12]byte(expandInitial(secret, "quic iv", 12))}, nil
}

func expandInitial(secret []byte, label string, length int) []byte {
	label = "tls13 " + label
	info := append([]byte{0, byte(length), byte(len(label))}, label...)
	info = append(info, 0) // Empty context.
	expanded, _ := hkdf.Expand(sha256.New, secret, string(info), length)
	return expanded
}

func quicClientHello(ctx context.Context, source []byte, serverName string) ([]byte, error) {
	// This probe reads the first server flight only. Keep the ClientHello
	// small enough to fit in one Initial and request HTTP/3 for Hysteria2.
	client := tls.QUICClient(&tls.QUICConfig{TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h3"}, ServerName: serverName,
		InsecureSkipVerify: true, CurvePreferences: []tls.CurveID{tls.X25519},
	}})
	defer client.Close()
	client.SetTransportParameters(append([]byte{0x0f, byte(len(source))}, source...)) // initial_source_connection_id
	if err := client.Start(ctx); err != nil {
		return nil, err
	}
	var hello []byte
	for {
		event := client.NextEvent()
		switch event.Kind {
		case tls.QUICWriteData:
			if event.Level == tls.QUICEncryptionLevelInitial {
				hello = append(hello, event.Data...)
			}
		case tls.QUICNoEvent:
			if len(hello) == 0 {
				return nil, errors.New("TLS did not produce a QUIC ClientHello")
			}
			return hello, nil
		}
	}
}

func makeQUICInitial(ctx context.Context, destination, source []byte, serverName string) ([]byte, error) {
	hello, err := quicClientHello(ctx, source, serverName)
	if err != nil {
		return nil, err
	}
	keys, err := initialProtection(destination, "client in")
	if err != nil {
		return nil, err
	}
	header := []byte{0xc0, 0, 0, 0, 1, byte(len(destination))}
	header = append(header, destination...)
	header = append(header, byte(len(source)))
	header = append(header, source...)
	header = append(header, 0) // No token.
	length := 1200 - len(header) - 2
	header = binary.BigEndian.AppendUint16(header, uint16(length)|0x4000)
	numberOffset := len(header)
	header = append(header, 0) // The first packet number.
	payload := make([]byte, length-1-keys.aead.Overhead())
	if len(hello) >= 1<<14 || len(hello)+4 > len(payload) {
		return nil, errors.New("QUIC ClientHello is too large for the probe")
	}
	payload[0], payload[1] = 6, 0 // CRYPTO frame, offset zero.
	binary.BigEndian.PutUint16(payload[2:4], uint16(len(hello))|0x4000)
	copy(payload[4:], hello)
	packet := keys.aead.Seal(header, keys.iv[:], payload, header)
	var mask [aes.BlockSize]byte
	keys.header.Encrypt(mask[:], packet[numberOffset+4:])
	packet[0] ^= mask[0] & 0x0f
	packet[numberOffset] ^= mask[1]
	return packet, nil
}

func validQUICInitialResponse(packet, destination, source []byte, keys initialKeys) bool {
	if len(packet) < 7 || packet[0]&0xc0 != 0xc0 || binary.BigEndian.Uint32(packet[1:5]) != 1 {
		return false
	}
	destinationLen := int(packet[5])
	if destinationLen != len(source) || len(packet) < 7+destinationLen || !bytes.Equal(packet[6:6+destinationLen], source) {
		return false
	}
	sourceOffset := 6 + destinationLen
	sourceLen := int(packet[sourceOffset])
	offset := sourceOffset + 1 + sourceLen
	if sourceLen > 20 || len(packet) <= offset {
		return false
	}
	switch packet[0] & 0x30 {
	case 0x30: // Retry packets carry an integrity tag instead of an Initial payload.
		return validQUICRetry(packet, destination, offset)
	case 0x00:
	default:
		return false
	}

	tokenLen, consumed := readQUICVarint(packet[offset:])
	if tokenLen != 0 || consumed == 0 {
		return false // Server Initial packets do not contain tokens.
	}
	offset += consumed
	length, consumed := readQUICVarint(packet[offset:])
	if consumed == 0 {
		return false
	}
	offset += consumed
	if length < 4+aes.BlockSize || length > uint64(len(packet)-offset) {
		return false
	}
	var mask [aes.BlockSize]byte
	keys.header.Encrypt(mask[:], packet[offset+4:])
	packet[0] ^= mask[0] & 0x0f
	numberLen := int(packet[0]&3) + 1
	var number uint64
	for i := range numberLen {
		packet[offset+i] ^= mask[i+1]
		number = number<<8 | uint64(packet[offset+i])
	}
	nonce := keys.iv
	binary.BigEndian.PutUint64(nonce[4:], binary.BigEndian.Uint64(nonce[4:])^number)
	_, err := keys.aead.Open(nil, nonce[:], packet[offset+numberLen:offset+int(length)], packet[:offset+numberLen])
	return err == nil
}

func readQUICVarint(data []byte) (uint64, int) {
	if len(data) == 0 {
		return 0, 0
	}
	length := 1 << (data[0] >> 6)
	if len(data) < length {
		return 0, 0
	}
	value := uint64(data[0] & 0x3f)
	for _, octet := range data[1:length] {
		value = value<<8 | uint64(octet)
	}
	return value, length
}

func validQUICRetry(packet, destination []byte, offset int) bool {
	block, _ := aes.NewCipher(retryKey)
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return false
	}
	tagOffset := len(packet) - aead.Overhead()
	if tagOffset <= offset {
		return false
	}
	pseudo := append([]byte{byte(len(destination))}, destination...)
	pseudo = append(pseudo, packet[:tagOffset]...)
	_, err = aead.Open(nil, retryNonce, packet[tagOffset:], pseudo)
	return err == nil
}
