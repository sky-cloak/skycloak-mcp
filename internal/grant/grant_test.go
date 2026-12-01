package grant

import (
	"encoding/base64"
	"strings"
	"testing"
)

// token builds an unsigned JWT-shaped string with payload as its claims.
func token(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func TestKeyFollowsTheGrantClaim(t *testing.T) {
	a := token(`{"sub":"p","grant_id":"g-1","iat":1}`)
	refreshed := token(`{"sub":"p","grant_id":"g-1","iat":2}`)
	other := token(`{"sub":"p","grant_id":"g-2","iat":1}`)
	if Key(a) != Key(refreshed) {
		t.Fatal("two tokens of one grant got different keys")
	}
	if Key(a) == Key(other) {
		t.Fatal("two grants share a key")
	}
	if Label(a) != "g-1" {
		t.Fatalf("label = %q", Label(a))
	}
}

func TestKeyIsEmptyWithoutAGrantClaim(t *testing.T) {
	for _, tok := range []string{token(`{"sub":"p","iat":1}`), "opaque-secret"} {
		if Key(tok) != "" {
			t.Fatalf("Key(%q) = %q, want empty", tok, Key(tok))
		}
		if l := Label(tok); strings.Contains(l, tok) || strings.Contains(l, "secret") {
			t.Fatalf("label %q carries the token", l)
		}
	}
}
