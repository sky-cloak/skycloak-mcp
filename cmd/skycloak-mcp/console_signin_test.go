package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

const consoleResource = "https://mcp.example.test"

// newConsoleStack serves /mcp with the console issuer setting on. The fake
// realm stands in for the console issuer and its key set; a second fake realm
// stands in for the earlier sign-in.
func newConsoleStack(t *testing.T) (*oauthStack, *fakeRealm) {
	t.Helper()
	earlier := newFakeRealm(t)
	st := &oauthStack{
		realm:    newFakeRealm(t),
		dash:     newFakeSessionKeyAPI(t, writeSessionScopes),
		upstream: newFakeUpstream(t),
		logs:     &safeBuffer{},
	}
	st.ts = httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint:      st.upstream.srv.URL,
		apiVersion:    "v1",
		userAgent:     "test",
		allowWrites:   true,
		issuer:        earlier.srv.URL,
		brokerURL:     earlier.srv.URL,
		consoleIssuer: st.realm.srv.URL,
		dashboardURL:  st.dash.srv.URL,
		publicURL:     consoleResource,
		logger:        log.New(st.logs, "", 0),
	}))
	t.Cleanup(st.ts.Close)
	return st, earlier
}

func consoleToken(t *testing.T, issuer *fakeRealm, mutate func(jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss":      issuer.srv.URL,
		"sub":      "account-1",
		"aud":      consoleResource,
		"grant_id": "grant-1",
		"scope":    "mcp",
		"mk_org":   "org-1",
		"exp":      time.Now().Add(time.Hour).Unix(),
		"iat":      time.Now().Add(-time.Minute).Unix(),
	}
	if mutate != nil {
		mutate(claims)
	}
	return issuer.tokenWithClaims(t, claims)
}

func TestConsoleMetadataNamesTheConsoleIssuerOnly(t *testing.T) {
	st, earlier := newConsoleStack(t)
	for _, path := range []string{resourceMetadataPath, resourceMetadataPath + "/mcp"} {
		status, body, _ := get(t, st.ts.URL+path)
		if status != http.StatusOK {
			t.Fatalf("GET %s = %d: %s", path, status, body)
		}
		var md struct {
			AuthorizationServers []string `json:"authorization_servers"`
			ScopesSupported      []string `json:"scopes_supported"`
		}
		if err := json.Unmarshal(body, &md); err != nil {
			t.Fatal(err)
		}
		if len(md.AuthorizationServers) != 1 || md.AuthorizationServers[0] != st.realm.srv.URL {
			t.Errorf("%s authorization_servers = %v, want only %q (not %q)", path, md.AuthorizationServers, st.realm.srv.URL, earlier.srv.URL)
		}
		if len(md.ScopesSupported) != 0 {
			t.Errorf("%s scopes_supported = %v, want none", path, md.ScopesSupported)
		}
	}
}

func TestConsoleChallengeNamesNoScopes(t *testing.T) {
	st, _ := newConsoleStack(t)
	resp, err := http.Post(st.ts.URL+"/mcp", "application/json", strings.NewReader(initBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	want := `Bearer realm="skycloak-mcp", resource_metadata="` + consoleResource + resourceMetadataPath + `/mcp"`
	if got := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized || got != want {
		t.Fatalf("/mcp = %d %q, want 401 %q", resp.StatusCode, got, want)
	}
}

func TestConsoleTokensAreVerifiedLikeThePlatformPath(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(jwt.MapClaims)
		status int
	}{
		{"with a Managed Keycloak organization", nil, http.StatusOK},
		{"without one", func(c jwt.MapClaims) { delete(c, "mk_org") }, http.StatusOK},
		{"with a workspace", func(c jwt.MapClaims) { c["workspace_id"] = "ws-1" }, http.StatusOK},
		{"address with the MCP path", func(c jwt.MapClaims) { c["aud"] = consoleResource + "/mcp" }, http.StatusOK},
		{"other audience", func(c jwt.MapClaims) { c["aud"] = "https://elsewhere.example.test" }, http.StatusUnauthorized},
		{"the platform path audience", func(c jwt.MapClaims) { c["aud"] = consoleResource + secondPath }, http.StatusUnauthorized},
		{"expired", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, http.StatusUnauthorized},
		{"no subject", func(c jwt.MapClaims) { delete(c, "sub") }, http.StatusUnauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, _ := newConsoleStack(t)
			resp := mcpPost(t, st.ts.URL, consoleToken(t, st.realm, tt.mutate), "", initBody)
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tt.status {
				t.Fatalf("initialize = %d, want %d", resp.StatusCode, tt.status)
			}
			if tt.status == http.StatusUnauthorized && !strings.Contains(resp.Header.Get("WWW-Authenticate"), resourceMetadataPath) {
				t.Errorf("401 carries no challenge: %q", resp.Header.Get("WWW-Authenticate"))
			}
		})
	}
}

func TestConsoleRefusesTokensFromTheEarlierSignIn(t *testing.T) {
	st, earlier := newConsoleStack(t)

	// A token the earlier sign-in would have accepted, and one that only
	// differs from a console token by who signed it.
	for name, token := range map[string]string{
		"earlier issuer":      consoleToken(t, earlier, nil),
		"earlier broker form": earlier.tokenWithClaims(t, jwt.MapClaims{"iss": earlier.srv.URL, "sub": "person-1", "aud": consoleResource, "sides": []string{"managed_keycloak"}, "exp": time.Now().Add(time.Hour).Unix()}),
	} {
		resp := mcpPost(t, st.ts.URL, token, "", initBody)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: initialize = %d, want 401", name, resp.StatusCode)
		}
	}
	if calls, _, _ := st.dash.snapshot(); calls != 0 {
		t.Errorf("session key exchange was called %d times for refused tokens", calls)
	}
}

func TestConsoleIssuerSettingValidation(t *testing.T) {
	base := httpConfig{consoleIssuer: "https://console.example.test", publicURL: consoleResource}
	if err := base.validate(); err != nil {
		t.Fatalf("valid setting refused: %v", err)
	}
	noURL := base
	noURL.publicURL = ""
	if err := noURL.validate(); err == nil {
		t.Error("console issuer without a public address was accepted")
	}
	plain := base
	plain.consoleIssuer = "http://console.example.test"
	if err := plain.validate(); err == nil {
		t.Error("console issuer over plain http on a public host was accepted")
	}
}
