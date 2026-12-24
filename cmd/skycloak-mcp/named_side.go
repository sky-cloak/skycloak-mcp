package main

import (
	"crypto/sha256"
	"sync"
	"time"

	signin "github.com/sky-cloak/skycloak-mcp/internal/grant"
)

const (
	namedSideTTL = 10 * time.Minute
	namedSideMax = 10_000
)

// namedSides remembers which side a named workspace belongs to, for a person,
// their sign-in and the workspace. Without it every request would ask the other
// side for a workspace it is known to refuse, and one failed answer to that
// question would take the side's tools away mid-session. The zero value is
// ready to use.
type namedSides struct {
	mu    sync.Mutex
	sides map[[sha256.Size]byte]namedSide
}

type namedSide struct {
	side  string
	until time.Time
}

func namedSideKey(token, subject, workspaceID string) [sha256.Size]byte {
	return sha256.Sum256([]byte(subject + "\x00" + workspaceID + "\x00" + signin.Key(token)))
}

// get also extends the entry it serves, so it does not lapse in a session in use.
func (n *namedSides) get(key [sha256.Size]byte) string {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	s, ok := n.sides[key]
	if !ok || !now.Before(s.until) {
		return ""
	}
	s.until = now.Add(namedSideTTL)
	n.sides[key] = s
	return s.side
}

func (n *namedSides) put(key [sha256.Size]byte, side string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	for k, s := range n.sides {
		if len(n.sides) < namedSideMax && now.Before(s.until) {
			continue
		}
		delete(n.sides, k)
	}
	if n.sides == nil {
		n.sides = map[[sha256.Size]byte]namedSide{}
	}
	n.sides[key] = namedSide{side: side, until: now.Add(namedSideTTL)}
}

func (n *namedSides) forget(key [sha256.Size]byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.sides, key)
}
