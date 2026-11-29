package db

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strings"
)

const (
	passwordRounds = 600_000
	passwordFormat = "pbkdf2-sha256"
)

func NewToken() string {
	return rand.Text() + rand.Text()
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	rand.Read(salt)
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordRounds, sha256.Size)
	if err != nil {
		return "", err
	}
	encoding := base64.RawStdEncoding
	return strings.Join([]string{passwordFormat, encoding.EncodeToString(salt), encoding.EncodeToString(key)}, "$"), nil
}

func VerifyPassword(hash, password string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != 3 || parts[0] != passwordFormat {
		return false
	}
	salt, saltErr := base64.RawStdEncoding.DecodeString(parts[1])
	expected, keyErr := base64.RawStdEncoding.DecodeString(parts[2])
	if saltErr != nil || keyErr != nil || len(salt) != 16 || len(expected) != sha256.Size {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, passwordRounds, sha256.Size)
	return err == nil && subtle.ConstantTimeCompare(key, expected) == 1
}
