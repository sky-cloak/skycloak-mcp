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
	"strings"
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

func TestCheckMetadata(t *testing.T) {
	const iss = "https://auth.example.test/console"
	cases := map[string]struct {
		issuer, jwks string
		ok           bool
	}{
		"exact":              {iss, "https://auth.example.test/jwks.json", true},
		"trailing slash":     {iss + "/", "https://auth.example.test/jwks.json", true},
		"different issuer":   {"https://elsewhere.example.test", "https://auth.example.test/jwks.json", false},
		"missing issuer":     {"", "https://auth.example.test/jwks.json", false},
		"plain http":         {iss, "http://auth.example.test/jwks.json", false},
		"loopback http":      {iss, "http://127.0.0.1:8080/jwks.json", true},
		"localhost http":     {iss, "http://localhost/jwks.json", true},
		"no jwks_uri":        {iss, "", false},
		"non http scheme":    {iss, "file:///etc/jwks.json", false},
		"lookalike loopback": {iss, "http://127.0.0.1.example.com/jwks.json", false},
	}
	for name, tc := range cases {
		err := checkMetadata(iss, tc.issuer, tc.jwks)
		if (err == nil) != tc.ok {
			t.Errorf("%s: got %v, want ok=%v", name, err, tc.ok)
		}
	}
}

func TestVerifierRefusesMetadataNamingAnotherIssuer(t *testing.T) {
	f, issuer := newRFC8414Issuer(t, "")
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://elsewhere.example.test", "jwks_uri": issuer + "/jwks.json"})
	})
	v := NewVerifier(issuer, f.srv.Client())
	tok := f.signedClaims(t, "console-1", jwt.MapClaims{
		"iss": issuer, "sub": "a", "aud": "https://mcp.example.test/platform",
		"exp": time.Now().Add(time.Minute).Unix(),
	})
	if _, err := v.VerifyAudience(context.Background(), tok, []string{"https://mcp.example.test/platform"}); err == nil {
		t.Fatal("token accepted although the metadata names another issuer")
	}
}

// An issuer that is not an OpenID provider grants its own scopes, so a token
// without openid is accepted for the audience check but not for a broker token.
func TestVerifyAudienceDoesNotRequireOpenID(t *testing.T) {
	f, issuer := newRFC8414Issuer(t, "")
	v := NewVerifier(issuer, f.srv.Client())
	const aud = "https://mcp.example.test/platform"
	token := f.signedClaims(t, "console-1", jwt.MapClaims{
		"iss": issuer, "sub": "acct-1", "aud": aud, "scope": "projects:read projects:write",
		"exp": time.Now().Add(10 * time.Minute).Unix(),
	})
	if _, err := v.VerifyAudience(context.Background(), token, []string{aud}); err != nil {
		t.Fatalf("console-style scope refused: %v", err)
	}
	_, err := v.VerifyBroker(context.Background(), token, []string{aud})
	var ve *VerifyError
	if !errors.As(err, &ve) || ve.Reason != ReasonNoOpenIDScope {
		t.Fatalf("broker token without openid: got %v, want reason %s", err, ReasonNoOpenIDScope)
	}
}

// The OpenID document behind an existing sign-in is held to the same checks as
// the RFC 8414 one: its issuer must match and its key set must be https.
func TestDiscoveryRefusesOpenIDMetadataOfAnotherIssuer(t *testing.T) {
	mux := http.NewServeMux()
	var base string
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": "https://elsewhere.example.test", "jwks_uri": base + "/jwks.json"})
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	base = srv.URL
	v := NewVerifier(base, srv.Client())
	_, err := v.discoverJWKSURI(context.Background())
	if err == nil {
		t.Fatal("metadata of another issuer was accepted")
	}
	// Every location tried is named, not only the first.
	for _, want := range []string{"/.well-known/openid-configuration", "/.well-known/oauth-authorization-server", "a different issuer"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not mention %q", err, want)
		}
	}
}
