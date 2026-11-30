package probe

import (
	"encoding/binary"
	"math/bits"
)

func salamander(packet []byte, password string) {
	key := blake2b256(append([]byte(password), packet[:8]...))
	for i := 8; i < len(packet); i++ {
		packet[i] ^= key[(i-8)%len(key)]
	}
}

// BLAKE2b-256 as specified in RFC 7693. Salamander needs only the unkeyed
// 32-byte digest; packet keys are derived from the password and packet salt.
var blakeIV = [8]uint64{
	0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
	0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
}

var blakeSchedule = [10][16]uint8{
	{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
	{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
	{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
	{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
	{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
	{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
	{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
	{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
	{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
	{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
}

func blake2b256(data []byte) [32]byte {
	state := blakeIV
	state[0] ^= 0x01010020 // fanout 1, depth 1, key length 0, digest length 32
	var total uint64
	for len(data) > 128 {
		total += 128
		blakeCompress(&state, data[:128], total, false)
		data = data[128:]
	}
	var last [128]byte
	copy(last[:], data)
	blakeCompress(&state, last[:], total+uint64(len(data)), true)
	var digest [32]byte
	for i := 0; i < len(digest)/8; i++ {
		binary.LittleEndian.PutUint64(digest[i*8:], state[i])
	}
	return digest
}

func blakeCompress(state *[8]uint64, block []byte, total uint64, last bool) {
	var words, v [16]uint64
	for i := range words {
		words[i] = binary.LittleEndian.Uint64(block[i*8:])
	}
	copy(v[:8], state[:])
	copy(v[8:], blakeIV[:])
	v[12] ^= total
	if last {
		v[14] = ^v[14]
	}
	mix := func(a, b, c, d int, x, y uint64) {
		v[a] += v[b] + x
		v[d] = bits.RotateLeft64(v[d]^v[a], -32)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -24)
		v[a] += v[b] + y
		v[d] = bits.RotateLeft64(v[d]^v[a], -16)
		v[c] += v[d]
		v[b] = bits.RotateLeft64(v[b]^v[c], -63)
	}
	for round := range 12 {
		s := blakeSchedule[round%10]
		mix(0, 4, 8, 12, words[s[0]], words[s[1]])
		mix(1, 5, 9, 13, words[s[2]], words[s[3]])
		mix(2, 6, 10, 14, words[s[4]], words[s[5]])
		mix(3, 7, 11, 15, words[s[6]], words[s[7]])
		mix(0, 5, 10, 15, words[s[8]], words[s[9]])
		mix(1, 6, 11, 12, words[s[10]], words[s[11]])
		mix(2, 7, 8, 13, words[s[12]], words[s[13]])
		mix(3, 4, 9, 14, words[s[14]], words[s[15]])
	}
	for i := range state {
		state[i] ^= v[i] ^ v[i+8]
	}
}
