package probe

import (
	"encoding/hex"
	"testing"
)

func TestSalamanderKeyDerivation(t *testing.T) {
	multipleBlocks := make([]byte, 256)
	for i := range multipleBlocks {
		multipleBlocks[i] = byte(i)
	}
	for _, fixture := range []struct {
		input []byte
		want  string
	}{
		{nil, "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"},
		{[]byte("abc"), "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"},
		{multipleBlocks, "39a7eb9fedc19aabc83425c6755dd90e6f9d0c804964a1f4aaeea3b9fb599835"},
	} {
		digest := blake2b256(fixture.input)
		if got := hex.EncodeToString(digest[:]); got != fixture.want {
			t.Fatalf("BLAKE2b-256(%d bytes) = %s", len(fixture.input), got)
		}
	}
}
