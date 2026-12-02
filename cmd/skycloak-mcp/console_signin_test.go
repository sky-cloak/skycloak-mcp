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
// stands in for the earlier sign-in. The fake session-key API accepts only
// the earlier sign-in's tokens, as the dashboard does today.
func newConsoleStack(t *testing.T) (*oauthStack, *fakeRealm) {
	t.Helper()
	return newConsoleStackWith(t, false)
}

// newConsoleStackWithExchange is newConsoleStack against an exchange that
// accepts console tokens, which the dashboard does not do yet.
func newConsoleStackWithExchange(t *testing.T) (*oauthStack, *fakeRealm) {
	t.Helper()
	return newConsoleStackWith(t, true)
}

func newConsoleStackWith(t *testing.T, exchangeReady bool) (*oauthStack, *fakeRealm) {
	t.Helper()
	earlier := newFakeRealm(t)
	st := &oauthStack{
		realm:    newFakeRealmWithKID(t, "mcp-test-kid"),
		dash:     newFakeSessionKeyAPI(t, writeSessionScopes),
		upstream: newFakeUpstream(t),
		logs:     &safeBuffer{},
	}
	st.dash.issuer = earlier.srv.URL
	if exchangeReady {
		st.dash.issuer = st.realm.srv.URL
	}
	st.ts = httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint:             st.upstream.srv.URL,
		apiVersion:           "v1",
		userAgent:            "test",
		allowWrites:          true,
		issuer:               earlier.srv.URL,
		brokerURL:            earlier.srv.URL,
		consoleIssuer:        st.realm.srv.URL,
		consoleExchangeReady: exchangeReady,
		dashboardURL:         st.dash.srv.URL,
		publicURL:            consoleResource,
		logger:               log.New(st.logs, "", 0),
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
		{"without one", func(c jwt.MapClaims) { delete(c, "mk_org") }, http.StatusForbidden},
		{"with an empty one", func(c jwt.MapClaims) { c["mk_org"] = "" }, http.StatusForbidden},
		{"no issued-at time", func(c jwt.MapClaims) { delete(c, "iat") }, http.StatusUnauthorized},
		{"issued in the future", func(c jwt.MapClaims) { c["iat"] = time.Now().Add(time.Hour).Unix() }, http.StatusUnauthorized},
		{"with a workspace", func(c jwt.MapClaims) { c["workspace_id"] = "ws-1" }, http.StatusOK},
		{"address with the MCP path", func(c jwt.MapClaims) { c["aud"] = consoleResource + "/mcp" }, http.StatusOK},
		{"other audience", func(c jwt.MapClaims) { c["aud"] = "https://elsewhere.example.test" }, http.StatusUnauthorized},
		{"the platform path audience", func(c jwt.MapClaims) { c["aud"] = consoleResource + secondPath }, http.StatusUnauthorized},
		{"expired", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, http.StatusUnauthorized},
		{"no subject", func(c jwt.MapClaims) { delete(c, "sub") }, http.StatusUnauthorized},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st, _ := newConsoleStackWithExchange(t)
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

func TestConsoleTokenWithoutOrganizationNeverReachesTheExchange(t *testing.T) {
	st, _ := newConsoleStack(t)
	token := consoleToken(t, st.realm, func(c jwt.MapClaims) {
		delete(c, "mk_org")
		c["workspace_id"] = "ws-1"
	})
	resp := mcpPost(t, st.ts.URL, token, "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("initialize = %d, want 403", resp.StatusCode)
	}
	if calls, _, _ := st.dash.snapshot(); calls != 0 {
		t.Errorf("session key exchange was called %d times for a token with no organization", calls)
	}
}

func TestConsoleExchangeIsBoundToTheClaimedOrganization(t *testing.T) {
	st, _ := newConsoleStackWithExchange(t)
	for _, org := range []string{"org-1", "org-2"} {
		token := consoleToken(t, st.realm, func(c jwt.MapClaims) { c["mk_org"] = org })
		resp := mcpPost(t, st.ts.URL, token, "", initBody)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("initialize for %s = %d, want 200", org, resp.StatusCode)
		}
	}
	// Same person, two organizations: two exchanges, each naming its own.
	if got := st.dash.organizations(); len(got) != 2 || got[0] != "org-1" || got[1] != "org-2" {
		t.Errorf("exchange organizations = %v, want [org-1 org-2]", got)
	}
}

func TestConsoleToolsAreRegisteredForATokenWithAnOrganization(t *testing.T) {
	st, _ := newConsoleStackWithExchange(t)
	resp := mcpPost(t, st.ts.URL, consoleToken(t, st.realm, nil), "", initBody)
	sid := resp.Header.Get("Mcp-Session-Id")
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize = %d, want 200", resp.StatusCode)
	}
	list := mcpPost(t, st.ts.URL, consoleToken(t, st.realm, nil), sid, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	body, _ := io.ReadAll(list.Body)
	_ = list.Body.Close()
	if !strings.Contains(string(body), "list_clusters") {
		t.Errorf("tools/list carries no Managed Keycloak tool: %s", body)
	}
}

func TestConsoleTokenSignatureAndKeyChecks(t *testing.T) {
	st, _ := newConsoleStackWithExchange(t)
	base := func() jwt.MapClaims {
		return jwt.MapClaims{
			"iss": st.realm.srv.URL, "sub": "account-1", "aud": consoleResource, "grant_id": "grant-1",
			"scope": "mcp", "mk_org": "org-1",
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
		}
	}
	sign := func(method jwt.SigningMethod, kid string) string {
		tok := jwt.NewWithClaims(method, base())
		if kid != "" {
			tok.Header["kid"] = kid
		}
		signed, err := tok.SignedString(st.realm.key)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	otherKeyToken := func() string {
		tok := jwt.NewWithClaims(jwt.SigningMethodRS256, base())
		tok.Header["kid"] = otherKID
		signed, err := tok.SignedString(st.realm.otherKey)
		if err != nil {
			t.Fatal(err)
		}
		return signed
	}
	for name, token := range map[string]string{
		"RS384":                           sign(jwt.SigningMethodRS384, "mcp-test-kid"),
		"unknown key id":                  sign(jwt.SigningMethodRS256, "other-kid"),
		"RSA key without the mcp- prefix": otherKeyToken(),
		"no key id":                       sign(jwt.SigningMethodRS256, ""),
		"unsigned":                        mustUnsigned(t, base()),
		"signed by other key":             consoleToken(t, newFakeRealm(t), func(c jwt.MapClaims) { c["iss"] = st.realm.srv.URL }),
	} {
		resp := mcpPost(t, st.ts.URL, token, "", initBody)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: initialize = %d, want 401", name, resp.StatusCode)
		}
	}
	if resp := mcpPost(t, st.ts.URL, sign(jwt.SigningMethodRS256, "mcp-test-kid"), "", initBody); resp.StatusCode != http.StatusOK {
		t.Errorf("RS256 with a published key id = %d, want 200", resp.StatusCode)
	} else {
		_ = resp.Body.Close()
	}
}

func mustUnsigned(t *testing.T, claims jwt.MapClaims) string {
	t.Helper()
	signed, err := jwt.NewWithClaims(jwt.SigningMethodNone, claims).SignedString(jwt.UnsafeAllowNoneSignatureType)
	if err != nil {
		t.Fatal(err)
	}
	return signed
}

// The dashboard check is the one the real exchange makes: a bearer from
// another issuer is refused with 401, which is what would send a client round
// the sign-in again.
func TestSessionKeyFakeChecksTheIssuer(t *testing.T) {
	st, earlier := newConsoleStackWithExchange(t)
	req, _ := http.NewRequest(http.MethodPost, st.dash.srv.URL+"/api/mcp/session-key", strings.NewReader(`{"mk_org":"org-1"}`))
	req.Header.Set("Authorization", "Bearer "+consoleToken(t, earlier, nil))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session key for another issuer's token = %d, want 401", resp.StatusCode)
	}
}

// A token from today's sign-in works with the setting off and is refused with
// the setting on, where the client is sent through the console sign-in again.
func TestEarlierSignInTokenWithTheSettingOffAndOn(t *testing.T) {
	off := newOAuthStack(t, writeSessionScopes)
	resp := mcpPost(t, off.ts.URL, off.realm.token(t, "user-1"), "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("setting off: initialize = %d, want 200", resp.StatusCode)
	}

	on, earlier := newConsoleStack(t)
	resp = mcpPost(t, on.ts.URL, earlier.token(t, "user-1"), "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(resp.Header.Get("WWW-Authenticate"), resourceMetadataPath) {
		t.Fatalf("setting on: initialize = %d %q, want 401 with the challenge", resp.StatusCode, resp.Header.Get("WWW-Authenticate"))
	}
}

// Until the dashboard's exchange accepts console tokens, a verified console
// token is refused with 503 and never forwarded: forwarding it would get a 401
// from the exchange, and the challenge that follows would loop the sign-in.
func TestConsoleTokenIsRefusedUntilTheExchangeAcceptsIt(t *testing.T) {
	st, _ := newConsoleStack(t)
	resp := mcpPost(t, st.ts.URL, consoleToken(t, st.realm, nil), "", initBody)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("initialize = %d, want 503: %s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("WWW-Authenticate"); got != "" {
		t.Errorf("503 carries a challenge %q, which would start the sign-in again", got)
	}
	if !strings.Contains(string(body), "console sign-in") {
		t.Errorf("body = %q, want it to say console sign-in is not available yet", body)
	}
	if calls, _, _ := st.dash.snapshot(); calls != 0 {
		t.Errorf("session key exchange was called %d times for a console token", calls)
	}
}

// The fake exchange stands in for today's dashboard: a console token sent to
// it is refused, which is the loop the refusal above prevents.
func TestSessionKeyFakeRefusesConsoleTokensToday(t *testing.T) {
	st, _ := newConsoleStack(t)
	req, _ := http.NewRequest(http.MethodPost, st.dash.srv.URL+"/api/mcp/session-key", strings.NewReader(`{"mk_org":"org-1"}`))
	req.Header.Set("Authorization", "Bearer "+consoleToken(t, st.realm, nil))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("session key for a console token = %d, want 401", resp.StatusCode)
	}
}

func TestConsoleRefusalOfAnotherRSAKeyIsLoggedWithoutTheToken(t *testing.T) {
	st, _ := newConsoleStackWithExchange(t)
	claims := jwt.MapClaims{
		"iss": st.realm.srv.URL, "sub": "account-1", "aud": consoleResource, "scope": "mcp", "mk_org": "org-1",
		"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tok.Header["kid"] = otherKID
	signed, err := tok.SignedString(st.realm.otherKey)
	if err != nil {
		t.Fatal(err)
	}
	resp := mcpPost(t, st.ts.URL, signed, "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("initialize = %d, want 401", resp.StatusCode)
	}
	logs := st.logs.String()
	if !strings.Contains(logs, "reason=unknown_key_id") {
		t.Errorf("log does not name the unknown key id reason: %s", logs)
	}
	if strings.Contains(logs, signed) {
		t.Error("log holds the token")
	}
}
