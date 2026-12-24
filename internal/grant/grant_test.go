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

func TestKeyTellsPickedWorkspacesApart(t *testing.T) {
	first := token(`{"sub":"p","workspaces":{"platform":"a","managed_keycloak":"b"}}`)
	reordered := token(`{"sub":"p","iat":2,"workspaces":{"managed_keycloak":"b","platform":"a"}}`)
	second := token(`{"sub":"p","workspaces":{"platform":"c","managed_keycloak":"b"}}`)
	if Key(first) == "" || Key(first) != Key(reordered) {
		t.Fatalf("one pick got %q and %q", Key(first), Key(reordered))
	}
	if Key(first) == Key(second) {
		t.Fatal("two picks share a key")
	}
	if Key(token(`{"grant_id":"g","workspaces":{"platform":"a"}}`)) == Key(token(`{"grant_id":"g","workspaces":{"platform":"c"}}`)) {
		t.Fatal("two picks of one grant share a key")
	}
	if Key(token(`{"sub":"p","grant_id":"g-1"}`)) != "g:g-1" {
		t.Fatal("a token with no picks must keep its key")
	}
}
