package oauth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// newRFC8414Issuer serves only the RFC 8414 metadata document and a JWKS, the
// way an authorization server that is not an OpenID provider does. prefix is
// the issuer's path.
func newRFC8414Issuer(t *testing.T, prefix string) (*fakeIssuer, string) {
	t.Helper()
	f := &fakeIssuer{keys: map[string]*rsa.PrivateKey{}}
	f.addKey(t, "console-1")
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("/.well-known/oauth-authorization-server"+prefix, func(w http.ResponseWriter, _ *http.Request) {
		f.discCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": base, "jwks_uri": base + "/jwks.json"})
	})
	mux.HandleFunc(prefix+"/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		var keys []map[string]string
		for kid, k := range f.keys {
			keys = append(keys, map[string]string{
				"kty": "RSA", "kid": kid, "alg": "RS256", "use": "sig",
				"n": base64.RawURLEncoding.EncodeToString(k.N.Bytes()),
				"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(k.E)).Bytes()),
			})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	base = f.srv.URL + prefix
	return f, base
}

func TestDiscoveryURLsTryOIDCThenRFC8414(t *testing.T) {
	got := discoveryURLs("https://auth.example.test")
	want := []string{
		"https://auth.example.test/.well-known/openid-configuration",
		"https://auth.example.test/.well-known/oauth-authorization-server",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	got = discoveryURLs("https://auth.example.test/console")
	want = []string{
		"https://auth.example.test/console/.well-known/openid-configuration",
		"https://auth.example.test/.well-known/oauth-authorization-server/console",
		"https://auth.example.test/console/.well-known/oauth-authorization-server",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestVerifyAudienceWithAnRFC8414OnlyIssuer(t *testing.T) {
	for _, prefix := range []string{"", "/console"} {
		f, issuer := newRFC8414Issuer(t, prefix)
		v := NewVerifier(issuer, f.srv.Client())
		const aud = "https://mcp.example.test/platform"
		mint := func(mutate func(jwt.MapClaims)) string {
			c := jwt.MapClaims{
				"iss": issuer, "sub": "acct-1", "aud": aud,
				"exp": time.Now().Add(10 * time.Minute).Unix(),
			}
			mutate(c)
			return f.signedClaims(t, "console-1", c)
		}

		claims, err := v.VerifyAudience(context.Background(), mint(func(jwt.MapClaims) {}), []string{aud})
		if err != nil || claims.Subject != "acct-1" {
			t.Fatalf("prefix %q: valid token refused: %v", prefix, err)
		}

		cases := map[string]struct {
			mutate func(jwt.MapClaims)
			reason VerifyReason
		}{
			"expired":        {func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, ReasonExpired},
			"wrong audience": {func(c jwt.MapClaims) { c["aud"] = "https://other.example.test" }, ReasonWrongAudience},
			"wrong issuer":   {func(c jwt.MapClaims) { c["iss"] = "https://elsewhere.example.test" }, ReasonWrongIssuer},
		}
		for name, tc := range cases {
			_, err := v.VerifyAudience(context.Background(), mint(tc.mutate), []string{aud})
			var ve *VerifyError
			if !errors.As(err, &ve) || ve.Reason != tc.reason {
				t.Errorf("prefix %q, %s: got %v, want reason %s", prefix, name, err, tc.reason)
			}
		}
	}
}
