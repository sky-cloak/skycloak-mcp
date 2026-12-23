// Package grant names the sign-in grant an access token belongs to, so a key
// cached for one grant is never served to a token of another. A grant ends
// when the person reconnects; the key minted for it ends with it.
package grant

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"

	"github.com/google/uuid"
)

// maxGrantID bounds a claim value used as a key or logged.
const maxGrantID = 128

// Key identifies token's grant by its grant_id claim, and the workspaces picked
// at sign-in by its workspaces claim, since two connections of one person may
// differ in those only. It is empty when the token carries neither: such tokens
// keep sharing one entry per person, so a refreshed token does not mint a new
// key. The token is read without checking its signature, so callers pass only a
// token they verified.
func Key(token string) string {
	c := claimsOf(token)
	var key string
	if id := c.grantID(); id != "" {
		key = "g:" + id
	}
	if picks := c.picks(); picks != "" {
		key += "\x00w:" + picks
	}
	return key
}

// Sides of a sign-in a workspace can be picked for.
const (
	SideManagedKeycloak = "managed_keycloak"
	SidePlatform        = "platform"
)

// Pick is the workspace token's sign-in picked for side, empty when none was.
func Pick(token, side string) string {
	var picks map[string]string
	if json.Unmarshal(claimsOf(token).Workspaces, &picks) != nil {
		return ""
	}
	return picks[side]
}

// Answers reports whether a key for workspaceID serves a connection that picked
// pick. With no pick any workspace does.
func Answers(pick, workspaceID string) bool {
	if pick == "" {
		return true
	}
	want, errWant := uuid.Parse(pick)
	got, errGot := uuid.Parse(workspaceID)
	return errWant == nil && errGot == nil && want == got
}

// Label is a short, non-secret name of token's grant for log lines.
func Label(token string) string {
	if id := claimsOf(token).grantID(); id != "" {
		return id
	}
	return "t:" + digest(token)[:12]
}

type tokenClaims struct {
	GrantID    any             `json:"grant_id"`
	Workspaces json.RawMessage `json:"workspaces"`
}

func claimsOf(token string) tokenClaims {
	var claims tokenClaims
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return claims
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(raw, &claims) != nil {
		return tokenClaims{}
	}
	return claims
}

func (c tokenClaims) grantID() string {
	id, _ := c.GrantID.(string)
	if len(id) > maxGrantID {
		return ""
	}
	return id
}

// picks digests the workspaces claim, whatever order its sides come in.
func (c tokenClaims) picks() string {
	if len(c.Workspaces) == 0 {
		return ""
	}
	var parsed any
	if json.Unmarshal(c.Workspaces, &parsed) != nil {
		return ""
	}
	sorted, err := json.Marshal(parsed)
	if err != nil {
		return ""
	}
	return digest(string(sorted))
}

func digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
