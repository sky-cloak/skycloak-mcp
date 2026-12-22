package oauth

import (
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
