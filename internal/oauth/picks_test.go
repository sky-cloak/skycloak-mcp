package oauth

import (
	"encoding/base64"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestVerifyBrokerReadsThePickedWorkspaces(t *testing.T) {
	const (
		first  = "11111111-0000-4000-8000-00000000000a"
		second = "22222222-0000-4000-8000-00000000000b"
		aud    = "https://mcp.example.test"
	)
	iss := newFakeIssuer(t)
	v := NewVerifier(iss.srv.URL, iss.srv.Client())
	verify := func(claim any) (*Claims, error) {
		claims := jwt.MapClaims{
			"iss": iss.srv.URL, "sub": "u", "aud": aud, "sides": []string{SidePlatform},
			"exp": time.Now().Add(time.Hour).Unix(),
		}
		if claim != absent {
			claims["workspaces"] = claim
		}
		return v.VerifyBroker(t.Context(), signWithRealmKey(t, iss, "kid-1", claims), []string{aud})
	}

	got, err := verify(absent)
	if err != nil || got.Workspaces != nil {
		t.Fatalf("no claim: %+v, %v", got, err)
	}
	got, err = verify(map[string]any{"platform": "11111111-0000-4000-8000-00000000000A", "managed_keycloak": second})
	if err != nil || !maps.Equal(got.Workspaces, map[string]string{SidePlatform: first, SideManagedKeycloak: second}) {
		t.Fatalf("picks: %+v, %v", got, err)
	}
	// Present and empty still limits the connection: nothing was picked.
	got, err = verify(map[string]any{})
	if err != nil || got.Workspaces == nil || len(got.Workspaces) != 0 {
		t.Fatalf("empty: %+v, %v", got, err)
	}

	for name, claim := range map[string]any{
		"null":           nil,
		"a string":       first,
		"a list":         []string{first},
		"not a UUID":     map[string]any{"platform": "acme"},
		"empty value":    map[string]any{"platform": ""},
		"not a string":   map[string]any{"platform": 7},
		"one bad of two": map[string]any{"platform": first, "managed_keycloak": "x"},
		"unknown side":   map[string]any{"other": "x"},
	} {
		_, err := verify(claim)
		var verr *VerifyError
		if !errors.As(err, &verr) || verr.Reason != ReasonBadWorkspaces {
			t.Errorf("%s: err = %v, want %s", name, err, ReasonBadWorkspaces)
		}
	}
}

var absent = &struct{}{}

// A sign-in that never picks must not carry the claim: dropping it would serve a
// connection wider than the token says.
func TestSignInsThatNeverPickRefuseTheClaim(t *testing.T) {
	const aud = "https://mcp.example.test"
	iss := newFakeIssuer(t)
	iss.addKey(t, "mcp-1")
	v := NewVerifier(iss.srv.URL, iss.srv.Client())

	claims := jwt.MapClaims{
		"iss": iss.srv.URL, "sub": "u", "aud": aud,
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
	}
	console := func() string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
		tok.Header["kid"] = "mcp-1"
		iss.mu.Lock()
		key := iss.keys["mcp-1"]
		iss.mu.Unlock()
		signed, err := tok.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	verify := map[string]func() error{
		"console": func() error { _, err := v.VerifyConsole(t.Context(), console(), []string{aud}); return err },
		"realm": func() error {
			_, err := v.Verify(t.Context(), signWithRealmKey(t, iss, "kid-1", claims))
			return err
		},
	}
	for name, check := range verify {
		if err := check(); err != nil {
			t.Fatalf("%s without the claim: %v", name, err)
		}
	}
	for _, claim := range []any{nil, map[string]any{}, map[string]any{"platform": "11111111-0000-4000-8000-00000000000a"}} {
		claims["workspaces"] = claim
		for name, check := range verify {
			err := check()
			var verr *VerifyError
			if !errors.As(err, &verr) || verr.Reason != ReasonBadWorkspaces || !errors.Is(err, ErrInvalidToken) {
				t.Errorf("%s with %v: err = %v, want %s", name, claim, err, ReasonBadWorkspaces)
			}
		}
	}
}

func TestAKeyForAnotherWorkspaceThanThePickIsNeverServed(t *testing.T) {
	const pick = "22222222-0000-4000-8000-000000000002"
	token := "h." + base64.RawURLEncoding.EncodeToString([]byte(`{"workspaces":{"managed_keycloak":"`+pick+`"}}`)) + ".sig"
	for name, answered := range map[string]string{"another": "11111111-1111-1111-1111-111111111111", "none": ""} {
		dash := newFakeDashboard(t)
		dash.keyFor = func(int) map[string]any {
			return map[string]any{"api_key": "sk_sc_minted", "workspace_id": answered, "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "scopes": []string{"clusters:read"}}
		}
		ex := NewExchanger(dash.srv.URL, dash.srv.Client())
		for range 2 {
			s, err := ex.Session(t.Context(), token, "u", pick)
			if s != nil || !errors.Is(err, ErrExchangeFailed) || errors.Is(err, ErrNotPermitted) {
				t.Fatalf("%s: session = %+v, err = %v", name, s, err)
			}
		}
		if calls, _, _ := dash.snapshot(); calls != 2 {
			t.Errorf("%s: exchanges = %d, want the refused answer not kept", name, calls)
		}
	}
}
