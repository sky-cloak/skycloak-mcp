package main

import (
	"cmp"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const secondResource = "https://mcp.example.test"

// fakeSecondAPI serves the session key exchange and the few /v1 routes the
// tools call, recording what it was sent.
type fakeSecondAPI struct {
	srv *httptest.Server

	mu       sync.Mutex
	calls    int
	auth     []string
	queries  []string
	toolAuth []string
	status   int
	body     any
	readOnly bool
	// toolStatus, when set, is what every /v1 call answers.
	toolStatus int
	toolBody   string
	// keys, when set, is the key each successful exchange answers with, in turn.
	keys []string
	// revoked keys get a 401 from every /v1 call.
	revoked map[string]bool
	// member, when set, is the only workspace a caller may name, and the one
	// picked when none is; any other is answered with foreign, or 403.
	member  string
	foreign int
	// answers, when set, is the workspace every exchange answers for.
	answers string
}

func newFakeSecondAPI(t *testing.T) *fakeSecondAPI {
	t.Helper()
	a := &fakeSecondAPI{}
	a.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		a.mu.Lock()
		defer a.mu.Unlock()
		if r.URL.Path == "/exchange/session-key" && r.Method == http.MethodPost {
			a.calls++
			a.auth = append(a.auth, r.Header.Get("Authorization"))
			a.queries = append(a.queries, r.URL.Query().Get("workspace"))
			if ws := r.URL.Query().Get("workspace"); a.member != "" && ws != "" && ws != a.member {
				w.WriteHeader(cmp.Or(a.foreign, http.StatusForbidden))
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "not a member of that workspace"})
				return
			}
			if a.status != 0 {
				w.WriteHeader(a.status)
				_ = json.NewEncoder(w).Encode(a.body)
				return
			}
			key := "sk_plt_session_key"
			if n := a.calls - 1; n < len(a.keys) {
				key = a.keys[n]
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"api_key": key, "workspace_id": cmp.Or(a.answers, r.URL.Query().Get("workspace"), a.member, "3f1c2a7e-0000-4000-8000-000000000001"),
				"workspace_name": "Acme", "pick_reason": "only_workspace",
				"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
				"scopes":     []string{"projects:read"}, "read_only": a.readOnly,
			})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/v1/") {
			a.toolAuth = append(a.toolAuth, r.Header.Get("Authorization"))
			if a.revoked[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")] {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"code":"unauthorized","message":"The API key is invalid or revoked."}`)
				return
			}
			if a.toolStatus != 0 {
				w.WriteHeader(a.toolStatus)
				_, _ = io.WriteString(w, a.toolBody)
				return
			}
			_, _ = io.WriteString(w, `{"items":[{"id":"3f1c2a7e-0000-4000-8000-000000000001","name":"Acme"}]}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *fakeSecondAPI) set(f func(a *fakeSecondAPI)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	f(a)
}

func (a *fakeSecondAPI) snapshot() (int, []string, []string, []string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.calls, slices.Clone(a.auth), slices.Clone(a.queries), slices.Clone(a.toolAuth)
}

// secondStack has the Managed Keycloak realm on /mcp and the broker tenant on
// the second path, each with its own issuer.
type secondStack struct {
	realm  *fakeRealm
	broker *fakeRealm
	api    *fakeSecondAPI
	ts     *httptest.Server
	logs   *safeBuffer
	cfg    httpConfig
}

func newSecondStack(t *testing.T, allowWrites bool) *secondStack {
	t.Helper()
	st := &secondStack{realm: newFakeRealm(t), broker: newFakeRealm(t), api: newFakeSecondAPI(t), logs: &safeBuffer{}}
	st.cfg = httpConfig{
		endpoint:         newFakeUpstream(t).srv.URL,
		apiVersion:       "v1",
		userAgent:        "test",
		allowWrites:      allowWrites,
		issuer:           st.realm.srv.URL,
		dashboardURL:     newFakeSessionKeyAPI(t, writeSessionScopes).srv.URL,
		publicURL:        secondResource,
		platformEndpoint: st.api.srv.URL,
		platformIssuer:   st.broker.srv.URL,
		platformScopes:   []string{"projects:read", "projects:write"},
		logger:           log.New(st.logs, "", 0),
	}
	st.ts = httptest.NewServer(newHTTPHandler(st.cfg))
	t.Cleanup(st.ts.Close)
	return st
}

func (st *secondStack) brokerToken(t *testing.T, mutate func(jwt.MapClaims)) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss":   st.broker.srv.URL,
		"sub":   "person-1",
		"aud":   secondResource + secondPath,
		"scope": "projects:read projects:write",
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Add(-time.Minute).Unix(),
	}
	if mutate != nil {
		mutate(claims)
	}
	return st.broker.tokenWithClaims(t, claims)
}

// signedInTools connects to address with token and lists the tools.
func signedInTools(t *testing.T, address, token string) ([]string, *mcp.ClientSession) {
	t.Helper()
	ctx := context.Background()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "1.0.0"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             address,
		HTTPClient:           &http.Client{Transport: headerTransport{"Authorization", "Bearer " + token}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	var names []string
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		names = append(names, tool.Name)
	}
	return names, session
}

func postStatus(t *testing.T, address, token string) (int, string, http.Header) {
	t.Helper()
	resp := mcpPost(t, address, token, "", initBody)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func TestSecondPathIsOffWhenUnset(t *testing.T) {
	realm := newFakeRealm(t)
	base := httpConfig{endpoint: newFakeUpstream(t).srv.URL, issuer: realm.srv.URL, dashboardURL: "https://dash.example.test", publicURL: secondResource}
	on := base
	on.platformIssuer = newFakeRealm(t).srv.URL

	off := httptest.NewServer(newHTTPHandler(base))
	defer off.Close()
	for _, path := range []string{secondPath, secondPath + "/", resourceMetadataPath + secondPath} {
		if status, _, _ := get(t, off.URL+path); status != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, status)
		}
		if status, _, _ := postStatus(t, off.URL+path, "anything"); status != http.StatusNotFound {
			t.Fatalf("POST %s = %d, want 404", path, status)
		}
	}

	// /mcp, its metadata and its challenge are the same with or without the second path.
	wantChallenge := `Bearer realm="skycloak-mcp", resource_metadata="` + secondResource + resourceMetadataPath + `/mcp", scope="openid profile email"`
	withSecond := httptest.NewServer(newHTTPHandler(on))
	defer withSecond.Close()
	var bodies []string
	for _, ts := range []*httptest.Server{off, withSecond} {
		resp, err := http.Post(ts.URL+"/mcp", "application/json", strings.NewReader(initBody))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized || got != wantChallenge {
			t.Fatalf("/mcp = %d %q, want 401 %q", resp.StatusCode, got, wantChallenge)
		}
		status, body, _ := get(t, ts.URL+resourceMetadataPath+"/mcp")
		if status != http.StatusOK || !strings.Contains(string(body), realm.srv.URL) {
			t.Fatalf("/mcp metadata = %d %s", status, body)
		}
		bodies = append(bodies, string(body))
	}
	if bodies[0] != bodies[1] {
		t.Fatalf("/mcp metadata changed:\n%s\n%s", bodies[0], bodies[1])
	}
}

func TestSecondPathChallengesForItsOwnMetadata(t *testing.T) {
	st := newSecondStack(t, true)

	for _, path := range []string{secondPath, secondPath + "/"} {
		resp, err := http.Post(st.ts.URL+path, "application/json", strings.NewReader(initBody))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		want := `Bearer realm="skycloak-mcp", resource_metadata="` + secondResource + resourceMetadataPath + secondPath + `", scope="projects:read projects:write"`
		if got := resp.Header.Get("WWW-Authenticate"); resp.StatusCode != http.StatusUnauthorized || got != want {
			t.Fatalf("%s = %d %q, want 401 %q", path, resp.StatusCode, got, want)
		}
	}

	status, body, _ := get(t, st.ts.URL+resourceMetadataPath+secondPath)
	if status != http.StatusOK {
		t.Fatalf("metadata = %d", status)
	}
	var md struct {
		Resource             string   `json:"resource"`
		AuthorizationServers []string `json:"authorization_servers"`
		ScopesSupported      []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(body, &md); err != nil {
		t.Fatal(err)
	}
	if md.Resource != secondResource+secondPath || !slices.Equal(md.AuthorizationServers, []string{st.broker.srv.URL}) || !slices.Equal(md.ScopesSupported, []string{"projects:read", "projects:write"}) {
		t.Fatalf("metadata = %+v", md)
	}
}

func TestSecondPathRefusesTokensItCannotVerify(t *testing.T) {
	st := newSecondStack(t, true)
	wantChallenge := `resource_metadata="` + secondResource + resourceMetadataPath + secondPath + `"`

	for _, tt := range []struct{ name, token string }{
		{"expired", st.brokerToken(t, func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Hour).Unix() })},
		{"issued for /mcp", st.brokerToken(t, func(c jwt.MapClaims) { c["aud"] = secondResource + "/mcp" })},
		{"another issuer named", st.brokerToken(t, func(c jwt.MapClaims) { c["iss"] = st.realm.srv.URL })},
		{"Managed Keycloak realm token", st.realm.token(t, "user-1")},
		{"signed by the realm's key", st.realm.tokenWithClaims(t, jwt.MapClaims{
			"iss": st.broker.srv.URL, "sub": "x", "aud": secondResource + secondPath, "exp": time.Now().Add(time.Hour).Unix(),
		})},
		{"not a token", "garbage"},
		{"Managed Keycloak key", "sk_sc_live_key"},
		{"a configured key", "sk_plt_some_key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			status, _, header := postStatus(t, st.ts.URL+secondPath, tt.token)
			if status != http.StatusUnauthorized || !strings.Contains(header.Get("WWW-Authenticate"), wantChallenge) {
				t.Fatalf("status = %d, challenge %q", status, header.Get("WWW-Authenticate"))
			}
		})
	}
	if calls, _, _, _ := st.api.snapshot(); calls != 0 {
		t.Fatalf("the exchange was called %d times for tokens that failed verification", calls)
	}
}

func TestBrokerTokenOnMCPIsRefused(t *testing.T) {
	st := newSecondStack(t, true)
	status, _, header := postStatus(t, st.ts.URL+"/mcp", st.brokerToken(t, nil))
	if status != http.StatusUnauthorized || !strings.Contains(header.Get("WWW-Authenticate"), resourceMetadataPath+`/mcp"`) {
		t.Fatalf("status = %d, challenge %q", status, header.Get("WWW-Authenticate"))
	}
}

func TestSecondPathExchangesTheSignInAndServesItsTools(t *testing.T) {
	st := newSecondStack(t, true)
	token := st.brokerToken(t, nil)

	names, session := signedInTools(t, st.ts.URL+secondPath+"?workspace=3f1c2a7e-0000-4000-8000-000000000001", token)
	for _, want := range []string{"skycloak_list_projects", "skycloak_create_project"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing %s: %v", want, names)
		}
	}
	if slices.Contains(names, "skycloak_list_clusters") {
		t.Fatalf("a Managed Keycloak tool was served: %v", names)
	}
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "skycloak_list_projects"})
	if err != nil || res.IsError {
		t.Fatalf("call: res=%+v err=%v", res, err)
	}

	calls, auth, queries, toolAuth := st.api.snapshot()
	if calls != 1 {
		t.Fatalf("exchange calls = %d, want 1 (the key is kept until it lapses)", calls)
	}
	if auth[0] != "Bearer "+token || queries[0] != "3f1c2a7e-0000-4000-8000-000000000001" {
		t.Fatalf("exchange got auth %q workspace %q", auth[0], queries[0])
	}
	for _, a := range toolAuth {
		if a != "Bearer sk_plt_session_key" {
			t.Fatalf("a tool call carried %q, want the session key", a)
		}
	}
	if len(toolAuth) == 0 {
		t.Fatal("no tool call reached the API")
	}
}

func TestSecondPathWritesFollowTheRole(t *testing.T) {
	st := newSecondStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.readOnly = true })
	names, _ := signedInTools(t, st.ts.URL+secondPath, st.brokerToken(t, nil))
	if !slices.Contains(names, "skycloak_list_projects") || slices.Contains(names, "skycloak_create_project") {
		t.Fatalf("a role that only reads was shown %v", names)
	}

	// A server without --allow-writes serves no write tool whatever the role.
	off := newSecondStack(t, false)
	names, _ = signedInTools(t, off.ts.URL+secondPath, off.brokerToken(t, nil))
	if slices.Contains(names, "skycloak_create_project") {
		t.Fatalf("write tool served without allow-writes: %v", names)
	}
}

func TestSecondPathScopeRefusalSaysAnAdminMustDoIt(t *testing.T) {
	st := newSecondStack(t, true)
	_, session := signedInTools(t, st.ts.URL+secondPath, st.brokerToken(t, nil))
	st.api.set(func(a *fakeSecondAPI) {
		a.toolStatus, a.toolBody = http.StatusForbidden, `{"code":"forbidden","message":"The API key's scopes do not allow this."}`
	})
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "skycloak_get_project", Arguments: map[string]any{"project_id": "3f1c2a7e-0000-4000-8000-000000000009"}})
	if err != nil {
		t.Fatal(err)
	}
	text := res.Content[0].(*mcp.TextContent).Text
	if !res.IsError || !strings.Contains(text, "an admin must do this") {
		t.Fatalf("result = %q", text)
	}
}

func TestSecondPathExchangeRefusals(t *testing.T) {
	for _, tt := range []struct {
		name       string
		status     int
		body       any
		wantStatus int
		want       string
	}{
		{"several workspaces", 400, map[string]any{"error": "more than one", "workspaces": []map[string]string{{"id": "id-a", "name": "A"}}}, 400, "several workspaces: add ?workspace=<id>"},
		{"no workspace", 403, map[string]any{"error": "No Platform workspace was found for this email."}, 403, "no Platform workspace for this email"},
		{"unverified email", 403, map[string]any{"error": "The sign-in has no verified email address, so no workspace can be matched."}, 403, "no Platform workspace for this email"},
		{"not a member of the named one", 403, map[string]any{"error": "This email is not a member of that workspace."}, 403, "not a member of that workspace"},
		{"token refused", 401, map[string]any{"error": "The sign-in token is invalid or expired."}, 401, "sign in again"},
		{"exchange down", 500, map[string]any{"error": "boom"}, 502, "try again"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newSecondStack(t, true)
			st.api.set(func(a *fakeSecondAPI) { a.status, a.body = tt.status, tt.body })
			status, body, header := postStatus(t, st.ts.URL+secondPath, st.brokerToken(t, nil))
			if status != tt.wantStatus || !strings.Contains(body, tt.want) {
				t.Fatalf("got %d %q, want %d containing %q", status, body, tt.wantStatus, tt.want)
			}
			if (status == http.StatusUnauthorized) != (header.Get("WWW-Authenticate") != "") {
				t.Fatalf("challenge %q on status %d", header.Get("WWW-Authenticate"), status)
			}
			if strings.Contains(st.logs.String(), "eyJ") {
				t.Fatalf("a token reached the log: %s", st.logs.String())
			}
		})
	}
}

func TestSecondPathRefusesABadWorkspaceParam(t *testing.T) {
	st := newSecondStack(t, true)
	status, body, _ := postStatus(t, st.ts.URL+secondPath+"?workspace=nope", st.brokerToken(t, nil))
	if status != http.StatusBadRequest || !strings.Contains(body, "workspace") {
		t.Fatalf("got %d %q", status, body)
	}
}

func TestSecondPathSettingsAreValidated(t *testing.T) {
	for _, tt := range []struct {
		name string
		cfg  httpConfig
		ok   bool
	}{
		{"unset", httpConfig{}, true},
		{"issuer with public url", httpConfig{platformIssuer: "https://login.example.test/realms/b", publicURL: secondResource}, true},
		{"issuer with audience", httpConfig{platformIssuer: "https://login.example.test/realms/b", platformAudience: "mcp"}, true},
		{"issuer alone", httpConfig{platformIssuer: "https://login.example.test/realms/b"}, false},
		{"plain http issuer", httpConfig{platformIssuer: "http://login.example.test/realms/b", publicURL: secondResource}, false},
		{"audience alone", httpConfig{platformAudience: "mcp"}, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.validate(); (err == nil) != tt.ok {
				t.Fatalf("validate = %v, want ok %t", err, tt.ok)
			}
		})
	}
}

func TestSecondPathAcceptsTheConfiguredAudience(t *testing.T) {
	broker := newFakeRealm(t)
	api := newFakeSecondAPI(t)
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		platformEndpoint: api.srv.URL, platformIssuer: broker.srv.URL, platformAudience: "skycloak-mcp", publicURL: secondResource,
	}))
	defer ts.Close()
	claims := func(aud string) jwt.MapClaims {
		return jwt.MapClaims{"iss": broker.srv.URL, "sub": "p", "aud": aud, "exp": time.Now().Add(time.Hour).Unix()}
	}
	if status, body, _ := postStatus(t, ts.URL+secondPath, broker.tokenWithClaims(t, claims("skycloak-mcp"))); status != http.StatusOK {
		t.Fatalf("configured audience = %d %s", status, body)
	}
	if status, _, _ := postStatus(t, ts.URL+secondPath, broker.tokenWithClaims(t, claims(secondResource+secondPath))); status != http.StatusUnauthorized {
		t.Fatalf("the resource address stood in for the configured audience: %d", status)
	}
}

func TestSecondPathChallengeOmitsScopesWhenNoneAreSet(t *testing.T) {
	broker := newFakeRealm(t)
	ts := httptest.NewServer(newHTTPHandler(httpConfig{platformIssuer: broker.srv.URL, publicURL: secondResource}))
	defer ts.Close()
	resp, err := http.Post(ts.URL+secondPath, "application/json", strings.NewReader(initBody))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	want := `Bearer realm="skycloak-mcp", resource_metadata="` + secondResource + resourceMetadataPath + secondPath + `"`
	if got := resp.Header.Get("WWW-Authenticate"); got != want {
		t.Fatalf("challenge = %q, want %q", got, want)
	}
}
