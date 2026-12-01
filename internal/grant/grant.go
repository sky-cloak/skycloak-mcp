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
)

// maxGrantID bounds a claim value used as a key or logged.
const maxGrantID = 128

// Key identifies token's grant by its grant_id claim, or is empty when the
// token carries none: such tokens keep sharing one entry per person, so a
// refreshed token does not mint a new key. The token is read without checking
// its signature, so callers pass only a token they verified.
func Key(token string) string {
	if id := grantID(token); id != "" {
		return "g:" + id
	}
	return ""
}

// Label is a short, non-secret name of token's grant for log lines.
func Label(token string) string {
	if id := grantID(token); id != "" {
		return id
	}
	return "t:" + digest(token)[:12]
}

func grantID(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		GrantID string `json:"grant_id"`
	}
	if json.Unmarshal(raw, &claims) != nil || len(claims.GrantID) > maxGrantID {
		return ""
	}
	return claims.GrantID
}

func digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}
