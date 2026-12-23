package oauth

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func (f *fakeIssuer) signedClaims(t *testing.T, kid string, claims jwt.MapClaims) string {
	t.Helper()
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = kid
	f.mu.Lock()
	key := f.keys[kid]
	f.mu.Unlock()
	signed, err := tok.SignedString(key)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signed
}

func TestVerifyAudienceChecksSignatureIssuerAudienceAndExpiry(t *testing.T) {
	iss := newFakeIssuer(t)
	other := newFakeIssuer(t)
	v := NewVerifier(iss.srv.URL, iss.srv.Client())
	const aud = "https://mcp.example.test/second"
	claims := func(mutate func(jwt.MapClaims)) jwt.MapClaims {
		c := jwt.MapClaims{
			"iss": iss.srv.URL, "sub": "person-1", "aud": aud,
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
		}
		if mutate != nil {
			mutate(c)
		}
		return c
	}

	got, err := v.VerifyAudience(t.Context(), iss.signedClaims(t, "kid-1", claims(nil)), []string{aud})
	if err != nil || got.Subject != "person-1" {
		t.Fatalf("genuine token: claims=%+v err=%v", got, err)
	}

	for _, tt := range []struct {
		name   string
		token  string
		reason VerifyReason
	}{
		{"wrong audience", iss.signedClaims(t, "kid-1", claims(func(c jwt.MapClaims) { c["aud"] = "https://mcp.example.test/mcp" })), ReasonWrongAudience},
		{"no audience", iss.signedClaims(t, "kid-1", claims(func(c jwt.MapClaims) { delete(c, "aud") })), ReasonWrongAudience},
		{"wrong issuer", iss.signedClaims(t, "kid-1", claims(func(c jwt.MapClaims) { c["iss"] = "https://login.example.test/realms/other" })), ReasonWrongIssuer},
		{"expired", iss.signedClaims(t, "kid-1", claims(func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() })), ReasonExpired},
		{"another issuer's key", other.signedClaims(t, "kid-1", claims(nil)), ReasonBadSignature},
		{"id token", iss.signedClaims(t, "kid-1", claims(func(c jwt.MapClaims) { c["typ"] = "ID" })), ReasonWrongTokenType},
		{"no subject", iss.signedClaims(t, "kid-1", claims(func(c jwt.MapClaims) { delete(c, "sub") })), ReasonNoSubject},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := v.VerifyAudience(t.Context(), tt.token, []string{aud})
			var ve *VerifyError
			if !errors.Is(err, ErrInvalidToken) || !errors.As(err, &ve) || ve.Reason != tt.reason {
				t.Fatalf("err = %v, want reason %s", err, tt.reason)
			}
		})
	}
}
