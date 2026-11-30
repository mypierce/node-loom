package probe

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
)

// Only long-header Initial datagrams are sent by this probe. Gecko divides
// each into independently wrapped fragments. Receive reassembly is confined
// to this one connection and a short deadline.
func geckoPackets(initial []byte, password string) [][]byte {
	const count = 3
	var id [1]byte
	rand.Read(id[:])
	packets := make([][]byte, 0, count)
	for i := range count {
		chunk := initial[len(initial)*i/count : len(initial)*(i+1)/count]
		padding := max(0, 512-8-5-len(chunk))
		frame := []byte{0x80, id[0], byte(i<<4 | count)}
		frame = binary.BigEndian.AppendUint16(frame, uint16(padding))
		frame = append(frame, make([]byte, padding)...)
		rand.Read(frame[5:])
		frame = append(frame, chunk...)
		packets = append(packets, wrapSalamander(frame, password))
	}
	return packets
}

type geckoReassembly map[byte][][]byte

func (pending geckoReassembly) add(frame []byte) []byte {
	if len(frame) < 5 || frame[0] != 0x80 {
		return nil
	}
	id, index, count := frame[1], int(frame[2]>>4), int(frame[2]&0x0f)
	offset := 5 + int(binary.BigEndian.Uint16(frame[3:5]))
	if count < 2 || count > 8 || index >= count || offset >= len(frame) {
		return nil
	}
	chunks := pending[id]
	if chunks == nil {
		if len(pending) >= 16 {
			clear(pending)
		}
		chunks = make([][]byte, count)
		pending[id] = chunks
	}
	if len(chunks) != count || chunks[index] != nil {
		return nil
	}
	chunks[index] = bytes.Clone(frame[offset:])
	for _, chunk := range chunks {
		if chunk == nil {
			return nil
		}
	}
	delete(pending, id)
	return bytes.Join(chunks, nil)
}
