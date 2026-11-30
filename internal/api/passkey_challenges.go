package api

import (
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"pulse-relay/internal/db"
)

const (
	passkeyChallengeTTL  = 5 * time.Minute
	maxPasskeyChallenges = 1024
)

type passkeyChallenge struct {
	data         *webauthn.SessionData
	sessionToken string
	name         string
}

type passkeyChallenges struct {
	mu      sync.Mutex
	pending map[string]passkeyChallenge
}

func (c *passkeyChallenges) put(entry passkeyChallenge, now time.Time) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending == nil {
		c.pending = make(map[string]passkeyChallenge)
	}
	var oldestID string
	var oldestExpiry time.Time
	for id, pending := range c.pending {
		expiry := pending.data.Expires
		if !now.Before(expiry) {
			delete(c.pending, id)
		} else if oldestID == "" || expiry.Before(oldestExpiry) {
			oldestID, oldestExpiry = id, expiry
		}
	}
	if len(c.pending) >= maxPasskeyChallenges {
		delete(c.pending, oldestID)
	}
	id := db.NewToken()
	c.pending[id] = entry
	return id
}

func (c *passkeyChallenges) take(id string, now time.Time) (passkeyChallenge, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.pending[id]
	delete(c.pending, id)
	return entry, ok && now.Before(entry.data.Expires)
}
