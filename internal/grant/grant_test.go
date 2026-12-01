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

func TestKeyFallsBackToADigestOfTheToken(t *testing.T) {
	a, b := token(`{"sub":"p","iat":1}`), token(`{"sub":"p","iat":2}`)
	if Key(a) == Key(b) {
		t.Fatal("two tokens with no grant claim share a key")
	}
	same := "opaque"
	if Key(same) == Key("opaque2") || Key(same) != Key("op"+"aque") {
		t.Fatal("an opaque token is not keyed by its digest")
	}
	for _, tok := range []string{a, "opaque-secret"} {
		for _, s := range []string{Key(tok), Label(tok)} {
			if strings.Contains(s, tok) || strings.Contains(s, "secret") {
				t.Fatalf("%q carries the token", s)
			}
		}
	}
}
