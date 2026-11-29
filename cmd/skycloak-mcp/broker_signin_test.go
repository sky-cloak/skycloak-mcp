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

const brokerResource = "https://mcp.example.test"

// brokerStack is the oauthStack with the realm standing in for the broker: the
// metadata and the token checks follow brokerURL, and the public address is
// fixed so the audience is not derived from the test listener.
func newBrokerStack(t *testing.T, scopes []string) *oauthStack {
	t.Helper()
	st := &oauthStack{
		realm:    newFakeRealm(t),
		dash:     newFakeSessionKeyAPI(t, scopes),
		upstream: newFakeUpstream(t),
		logs:     &safeBuffer{},
	}
	st.ts = httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint:     st.upstream.srv.URL,
		apiVersion:   "v1",
		userAgent:    "test",
		allowWrites:  true,
		brokerURL:    st.realm.srv.URL,
		dashboardURL: st.dash.srv.URL,
		publicURL:    brokerResource,
		logger:       log.New(st.logs, "", 0),
	}))
	t.Cleanup(st.ts.Close)
	return st
}

func (st *oauthStack) brokerToken(t *testing.T, mutate func(jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss":   st.realm.srv.URL,
		"sub":   "person-1",
		"aud":   brokerResource,
		"sides": []string{"managed_keycloak"},
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Add(-time.Minute).Unix(),
	}
	if mutate != nil {
		mutate(claims)
	}
	return st.realm.tokenWithClaims(t, claims)
}

func get(t *testing.T, url string) (int, []byte, http.Header) {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, body, resp.Header
}

// One address, one metadata document, one authorization server: the broker.
func TestBrokerMetadataNamesTheBrokerAsTheOnlyAuthorizationServer(t *testing.T) {
	st := newBrokerStack(t, writeSessionScopes)

	status, body, _ := get(t, st.ts.URL+resourceMetadataPath)
	if status != http.StatusOK {
		t.Fatalf("metadata = %d: %s", status, body)
	}
	var md struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := json.Unmarshal(body, &md); err != nil {
		t.Fatal(err)
	}
	if md.Resource != brokerResource {
		t.Errorf("resource = %q, want the existing address %q", md.Resource, brokerResource)
	}
	if len(md.AuthorizationServers) != 1 || md.AuthorizationServers[0] != st.realm.srv.URL {
		t.Errorf("authorization_servers = %v, want only the broker %q", md.AuthorizationServers, st.realm.srv.URL)
	}
}

// No second path, second metadata or second listing exists beside the one.
func TestBrokerServesNoSecondAddress(t *testing.T) {
	st := newBrokerStack(t, writeSessionScopes)
	for _, p := range []string{
		"/platform", "/platform/mcp", resourceMetadataPath + "/platform", resourceMetadataPath + "/platform/mcp",
		"/.well-known/mcp/server-card.json", "/directory", "/platform/directory",
	} {
		if status, _, _ := get(t, st.ts.URL+p); status != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", p, status)
		}
	}
}

func TestBrokerChallengePointsAtTheSingleMetadata(t *testing.T) {
	st := newBrokerStack(t, writeSessionScopes)
	status, _, header := get(t, st.ts.URL+"/")
	if status != http.StatusUnauthorized {
		t.Fatalf("no credential = %d, want 401", status)
	}
	want := `resource_metadata="` + brokerResource + resourceMetadataPath + `"`
	if got := header.Get("WWW-Authenticate"); !strings.Contains(got, want) {
		t.Errorf("challenge = %q, want it to contain %s", got, want)
	}
}

// Whichever side the broker names, Managed Keycloak calls are only made for a
// sign-in that covers Managed Keycloak.
func TestBrokerTokenSidesDecideWhatIsServed(t *testing.T) {
	for _, tt := range []struct {
		name   string
		sides  []string
		status int
	}{
		{"managed keycloak", []string{"managed_keycloak"}, http.StatusOK},
		{"both", []string{"managed_keycloak", "platform"}, http.StatusOK},
		{"platform only", []string{"platform"}, http.StatusForbidden},
		{"neither", []string{}, http.StatusForbidden},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newBrokerStack(t, writeSessionScopes)
			token := st.brokerToken(t, func(c jwt.MapClaims) { c["sides"] = tt.sides })

			resp := mcpPost(t, st.ts.URL, token, "", initBody)
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != tt.status {
				t.Fatalf("initialize = %d, want %d", resp.StatusCode, tt.status)
			}
			calls, _, _ := st.dash.snapshot()
			if tt.status != http.StatusOK && calls != 0 {
				t.Errorf("the dashboard was called %d times for a sign-in that covers no Managed Keycloak account", calls)
			}
			if tt.status == http.StatusOK {
				resp = mcpPost(t, st.ts.URL, token, "", listClustersBody)
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if len(st.upstream.seenKeys()) == 0 {
					t.Error("the call never reached the Managed Keycloak API")
				}
			}
		})
	}
}

func TestBrokerRefusesTokensItDidNotIssueForThisAddress(t *testing.T) {
	for _, tt := range []struct {
		name   string
		mutate func(jwt.MapClaims)
	}{
		{"wrong issuer", func(c jwt.MapClaims) { c["iss"] = "https://other.example.test" }},
		{"wrong audience", func(c jwt.MapClaims) { c["aud"] = "https://elsewhere.example.test" }},
		{"no audience", func(c jwt.MapClaims) { delete(c, "aud") }},
		{"expired", func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() }},
		{"no expiry", func(c jwt.MapClaims) { delete(c, "exp") }},
		{"no sides claim", func(c jwt.MapClaims) { delete(c, "sides") }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newBrokerStack(t, writeSessionScopes)
			resp := mcpPost(t, st.ts.URL, st.brokerToken(t, tt.mutate), "", initBody)
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
			if !strings.Contains(resp.Header.Get("WWW-Authenticate"), "resource_metadata=") {
				t.Errorf("a 401 must re-challenge, got %q", resp.Header.Get("WWW-Authenticate"))
			}
			if calls, _, _ := st.dash.snapshot(); calls != 0 {
				t.Errorf("the dashboard was called %d times for a refused token", calls)
			}
		})
	}
}

// The path form of the address is a valid audience too, because a client may
// name either as the resource it is signing in to.
func TestBrokerAcceptsTheMCPPathAsAudience(t *testing.T) {
	st := newBrokerStack(t, writeSessionScopes)
	token := st.brokerToken(t, func(c jwt.MapClaims) { c["aud"] = brokerResource + "/mcp" })
	resp := mcpPost(t, st.ts.URL, token, "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// Managed Keycloak customers keep today's sign-in with no broker set: the
// metadata names the login realm, a realm token with no audience or sides
// claim is accepted, and the tool list is the one the broker sign-in serves.
func TestManagedKeycloakSignInIsUnchangedWithNoBroker(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)

	_, body, _ := get(t, st.ts.URL+resourceMetadataPath)
	var md struct {
		AuthorizationServers []string `json:"authorization_servers"`
	}
	if err := json.Unmarshal(body, &md); err != nil {
		t.Fatal(err)
	}
	if len(md.AuthorizationServers) != 1 || md.AuthorizationServers[0] != st.realm.srv.URL {
		t.Fatalf("authorization_servers = %v, want only the login realm", md.AuthorizationServers)
	}

	list := func(base, token string) string {
		resp := mcpPost(t, base, token, "", initBody)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		resp = mcpPost(t, base, token, "", `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
		defer func() { _ = resp.Body.Close() }()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("tools/list = %d", resp.StatusCode)
		}
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	realmList := list(st.ts.URL, st.realm.token(t, "user-1"))

	br := newBrokerStack(t, writeSessionScopes)
	brokerList := list(br.ts.URL, br.brokerToken(t, nil))
	if realmList != brokerList {
		t.Errorf("the tool list differs between the realm and the broker sign-in for a Managed Keycloak account")
	}
	if !strings.Contains(realmList, "skycloak_list_clusters") {
		t.Errorf("tool list is missing Managed Keycloak tools")
	}
}

// With no broker set, a token that carries no audience is not held to one.
func TestRealmTokenIsNotHeldToAnAudienceWithNoBroker(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	token := st.realm.tokenWithClaims(t, jwt.MapClaims{
		"iss": st.realm.srv.URL, "sub": "u", "aud": "account",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	resp := mcpPost(t, st.ts.URL, token, "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// The audience is checked against the configured address only. A caller who
// sets Host and the forwarded scheme to match another resource's token gets
// nothing from it.
func TestBrokerAudienceIgnoresSpoofedHost(t *testing.T) {
	st := newBrokerStack(t, writeSessionScopes)
	token := st.brokerToken(t, func(c jwt.MapClaims) { c["aud"] = "https://spoofed.example.test" })

	req, err := http.NewRequest(http.MethodPost, st.ts.URL+"/mcp", strings.NewReader(initBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "spoofed.example.test"
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", resp.StatusCode)
	}
	if calls, _, _ := st.dash.snapshot(); calls != 0 {
		t.Errorf("the dashboard was called %d times", calls)
	}
}

func TestBrokerNeedsAConfiguredPublicURL(t *testing.T) {
	if err := (httpConfig{brokerURL: "https://broker.example.test"}).validate(); err == nil {
		t.Error("a broker with no public URL must be refused")
	}
	if err := (httpConfig{brokerURL: "https://broker.example.test", publicURL: brokerResource}).validate(); err != nil {
		t.Errorf("broker with public URL: %v", err)
	}
	if err := (httpConfig{}).validate(); err != nil {
		t.Errorf("no broker: %v", err)
	}
}

// A broker token that is not an access token, or was granted without openid,
// is re-challenged like a realm token rather than failing later in the exchange.
func TestBrokerTokenKindAndScopeAreChecked(t *testing.T) {
	for name, mutate := range map[string]func(jwt.MapClaims){
		"id token":  func(c jwt.MapClaims) { c["typ"] = "ID" },
		"no openid": func(c jwt.MapClaims) { c["scope"] = "profile email" },
	} {
		t.Run(name, func(t *testing.T) {
			st := newBrokerStack(t, writeSessionScopes)
			resp := mcpPost(t, st.ts.URL, st.brokerToken(t, mutate), "", initBody)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
		})
	}
}
