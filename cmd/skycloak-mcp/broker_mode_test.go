package main

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// modeStack serves /mcp in broker mode: the realm stands in for the broker,
// the dashboard exchange serves Managed Keycloak and the project API serves the
// project side.
type modeStack struct {
	*oauthStack
	api *fakeSecondAPI
}

func newModeStack(t *testing.T, mode bool) *modeStack {
	t.Helper()
	st := &oauthStack{
		realm:    newFakeRealm(t),
		dash:     newFakeSessionKeyAPI(t, writeSessionScopes),
		upstream: newFakeUpstream(t),
		logs:     &safeBuffer{},
	}
	api := newFakeSecondAPI(t)
	st.ts = httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint:         st.upstream.srv.URL,
		apiVersion:       "v1",
		userAgent:        "test",
		allowWrites:      true,
		brokerURL:        st.realm.srv.URL,
		brokerMode:       mode,
		dashboardURL:     st.dash.srv.URL,
		publicURL:        brokerResource,
		platformEndpoint: api.srv.URL,
		logger:           log.New(st.logs, "", 0),
	}))
	t.Cleanup(st.ts.Close)
	return &modeStack{oauthStack: st, api: api}
}

func sidesToken(t *testing.T, st *modeStack, sides ...string) string {
	t.Helper()
	if sides == nil {
		sides = []string{}
	}
	return st.brokerToken(t, func(c jwt.MapClaims) { c["sides"] = sides })
}

func TestBrokerModeAsksForTheSidesScope(t *testing.T) {
	st := newModeStack(t, true)

	_, body, _ := get(t, st.ts.URL+resourceMetadataPath)
	var md struct {
		Scopes []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(body, &md); err != nil {
		t.Fatal(err)
	}
	want := []string{"openid", "profile", "email", "sides"}
	if !slices.Equal(md.Scopes, want) {
		t.Errorf("scopes_supported = %v, want %v", md.Scopes, want)
	}
	_, _, header := get(t, st.ts.URL+"/mcp")
	if got := header.Get("WWW-Authenticate"); !strings.Contains(got, `scope="openid profile email sides"`) {
		t.Errorf("challenge = %q, want the sides scope", got)
	}
}

func TestBrokerModeRoutesEachSideToItsToolsAndExchange(t *testing.T) {
	st := newModeStack(t, true)

	managed := sidesToken(t, st, "managed_keycloak")
	names, _ := signedInTools(t, st.ts.URL+"/mcp", managed)
	if !slices.Contains(names, "skycloak_list_clusters") || slices.Contains(names, "skycloak_list_projects") {
		t.Fatalf("managed_keycloak tools = %v", names)
	}
	if calls, _, _, _ := st.api.snapshot(); calls != 0 {
		t.Errorf("the project exchange was called %d times for a Managed Keycloak sign-in", calls)
	}
	if calls, _, _ := st.dash.snapshot(); calls == 0 {
		t.Error("the Managed Keycloak exchange was never called")
	}

	project := sidesToken(t, st, "platform")
	dashBefore, _, _ := st.dash.snapshot()
	names, session := signedInTools(t, st.ts.URL+"/mcp", project)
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
	calls, auth, _, toolAuth := st.api.snapshot()
	if calls != 1 || auth[0] != "Bearer "+project {
		t.Fatalf("project exchange calls = %d auth = %v", calls, auth)
	}
	if len(toolAuth) == 0 || toolAuth[0] != "Bearer sk_plt_session_key" {
		t.Fatalf("tool calls carried %v, want the session key", toolAuth)
	}
	if dashAfter, _, _ := st.dash.snapshot(); dashAfter != dashBefore {
		t.Error("the Managed Keycloak exchange was called for a project sign-in")
	}
}

func TestBrokerModeRefusesEmptyOrBothSides(t *testing.T) {
	for _, tt := range []struct {
		name  string
		sides []string
		want  string
	}{
		{"neither", nil, "does not cover"},
		{"both", []string{"managed_keycloak", "platform"}, "token carries more than one side. Sign in again with one account"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newModeStack(t, true)
			status, body, _ := postStatus(t, st.ts.URL+"/mcp", sidesToken(t, st, tt.sides...))
			if status != http.StatusForbidden {
				t.Fatalf("status = %d, want 403: %s", status, body)
			}
			if !strings.Contains(body, tt.want) {
				t.Errorf("body = %q, want it to say %q", body, tt.want)
			}
			if calls, _, _ := st.dash.snapshot(); calls != 0 {
				t.Errorf("the dashboard was called %d times", calls)
			}
			if calls, _, _, _ := st.api.snapshot(); calls != 0 {
				t.Errorf("the project exchange was called %d times", calls)
			}
		})
	}
}

func TestBrokerModeProjectExchangeRefusalIsPassedOn(t *testing.T) {
	st := newModeStack(t, true)
	st.api.set(func(a *fakeSecondAPI) {
		a.status = http.StatusForbidden
		a.body = map[string]string{"error": "the sign-in has no verified email address"}
	})
	status, body, _ := postStatus(t, st.ts.URL, sidesToken(t, st, "platform"))
	if status != http.StatusForbidden || !strings.Contains(body, "no verified email address") {
		t.Fatalf("status = %d body = %q", status, body)
	}
}

func TestBrokerModeProjectWritesFollowTheRole(t *testing.T) {
	st := newModeStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.readOnly = true })
	names, _ := signedInTools(t, st.ts.URL+"/mcp", sidesToken(t, st, "platform"))
	if !slices.Contains(names, "skycloak_list_projects") || slices.Contains(names, "skycloak_create_project") {
		t.Fatalf("tools = %v, want the read tools only", names)
	}
}

// With the mode off, /mcp is what it was: the sides scope is not asked for, and
// a platform-only or two-sided token is handled as before.
func TestBrokerModeOffLeavesMCPAsItWas(t *testing.T) {
	st := newModeStack(t, false)

	_, body, _ := get(t, st.ts.URL+resourceMetadataPath)
	var md struct {
		Scopes []string `json:"scopes_supported"`
	}
	if err := json.Unmarshal(body, &md); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(md.Scopes, "sides") {
		t.Errorf("scopes_supported = %v, want no sides scope", md.Scopes)
	}

	if status, _, _ := postStatus(t, st.ts.URL, sidesToken(t, st, "managed_keycloak", "platform")); status != http.StatusOK {
		t.Errorf("both sides = %d, want 200 as before", status)
	}
	if status, _, _ := postStatus(t, st.ts.URL, sidesToken(t, st, "platform")); status != http.StatusForbidden {
		t.Errorf("platform only = %d, want 403 as before", status)
	}
	if calls, _, _, _ := st.api.snapshot(); calls != 0 {
		t.Errorf("the project exchange was called %d times with the mode off", calls)
	}
}

func TestBrokerModeLeavesThePlatformPathAlone(t *testing.T) {
	st := newSecondStack(t, true)
	st.cfg.brokerURL = st.realm.srv.URL
	st.cfg.brokerMode = true
	ts := httptest.NewServer(newHTTPHandler(st.cfg))
	t.Cleanup(ts.Close)

	status, _, header := get(t, ts.URL+secondPath)
	if status != http.StatusUnauthorized {
		t.Fatalf("no credential = %d, want 401", status)
	}
	want := `resource_metadata="` + secondResource + resourceMetadataPath + secondPath + `"`
	if got := header.Get("WWW-Authenticate"); !strings.Contains(got, want) || strings.Contains(got, "sides") {
		t.Errorf("challenge = %q, want the path's own metadata and no sides scope", got)
	}
	names, _ := signedInTools(t, ts.URL+secondPath, st.brokerToken(t, nil))
	if !slices.Contains(names, "skycloak_list_projects") {
		t.Fatalf("tools = %v", names)
	}
}

func TestBrokerModeSettingIsValidated(t *testing.T) {
	if err := (httpConfig{brokerMode: true}).validate(); err == nil {
		t.Error("broker mode with no broker must be refused")
	}
	cfg := httpConfig{brokerMode: true, brokerURL: "https://broker.example.test", consoleIssuer: "https://console.example.test", publicURL: brokerResource}
	if err := cfg.validate(); err == nil {
		t.Error("broker mode with a console issuer must be refused")
	}
	if err := (httpConfig{brokerMode: true, brokerURL: "https://broker.example.test", publicURL: brokerResource}).validate(); err == nil {
		t.Error("broker mode without a dashboard must be refused: Managed Keycloak sign-ins would have nowhere to go")
	}
	if err := (httpConfig{brokerMode: true, brokerURL: "https://broker.example.test", dashboardURL: "https://dash.example.test", publicURL: brokerResource}).validate(); err != nil {
		t.Errorf("broker mode with a broker: %v", err)
	}
}

func TestBrokerModeFromEnvIsOffByDefault(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "0": false, "true": true, " true ": true, "1": true} {
		get := func(string) string { return value }
		got, err := brokerModeFromEnv(get)
		if err != nil || got != want {
			t.Errorf("%q = %v, %v; want %v", value, got, err, want)
		}
	}
	for _, value := range []string{"no", "yes", "on", "ture"} {
		get := func(string) string { return value }
		if _, err := brokerModeFromEnv(get); err == nil {
			t.Errorf("%q must be refused", value)
		}
	}
}

func platformGrantToken(t *testing.T, st *modeStack, grantID string) string {
	t.Helper()
	return st.brokerToken(t, func(c jwt.MapClaims) {
		c["sides"] = []string{"platform"}
		c["grant_id"] = grantID
	})
}

func TestBrokerModeRenewsAProjectKeyTheAPIRefuses(t *testing.T) {
	st := newModeStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.keys = []string{"sk_plt_first", "sk_plt_second"} })
	token := platformGrantToken(t, st, "grant-1")
	_, session := signedInTools(t, st.ts.URL+"/mcp", token)

	st.api.set(func(a *fakeSecondAPI) { a.revoked = map[string]bool{"sk_plt_first": true} })
	if ok, text := listProjects(t, session); !ok {
		t.Fatalf("the call was not retried with a new key: %s", text)
	}
	calls, auth, _, toolAuth := st.api.snapshot()
	if calls != 2 || auth[1] != "Bearer "+token {
		t.Fatalf("exchanges = %d, want one re-exchange with the call's token", calls)
	}
	if last := toolAuth[len(toolAuth)-1]; last != "Bearer sk_plt_second" {
		t.Fatalf("retried with %q", last)
	}
	logs := st.logs.String()
	if !strings.Contains(logs, "request=") || strings.Contains(logs, "request=-") {
		t.Errorf("the project exchange was logged without a request id:\n%s", logs)
	}
	if strings.Contains(logs, "eyJ") || strings.Contains(logs, "sk_plt_") {
		t.Fatalf("a credential reached the log:\n%s", logs)
	}
}

func TestBrokerModeRefusedProjectRenewalAsksToConnectAgain(t *testing.T) {
	st := newModeStack(t, true)
	_, session := signedInTools(t, st.ts.URL+"/mcp", platformGrantToken(t, st, "grant-1"))

	st.api.set(func(a *fakeSecondAPI) {
		a.revoked = map[string]bool{"sk_plt_session_key": true}
		a.status, a.body = http.StatusUnauthorized, map[string]any{"error": "The grant has ended."}
	})
	ok, text := listProjects(t, session)
	if ok || !strings.Contains(text, "reconnect this server") {
		t.Fatalf("result = %q, want a connect again error", text)
	}
	if calls, _, _, _ := st.api.snapshot(); calls != 2 {
		t.Fatalf("exchanges = %d, want exactly one re-exchange", calls)
	}
}

func TestBrokerModeProjectExchangeStaysInTheResolveBudget(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(func() { close(release); slow.Close() })

	st := newModeStack(t, true)
	cfg := httpConfig{
		endpoint: st.upstream.srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
		brokerURL: st.realm.srv.URL, brokerMode: true, dashboardURL: st.dash.srv.URL,
		publicURL: brokerResource, platformEndpoint: slow.URL, resolveBudget: 300 * time.Millisecond, logger: log.New(st.logs, "", 0),
	}
	ts := httptest.NewServer(newHTTPHandler(cfg))
	t.Cleanup(ts.Close)

	start := time.Now()
	status, _, _ := postStatus(t, ts.URL, sidesToken(t, st, "platform"))
	if waited := time.Since(start); waited > 2*time.Second {
		t.Fatalf("/mcp waited %v on a hung project exchange, past the resolve budget", waited)
	}
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", status)
	}
}

func TestBrokerModeProjectNetworkFailureNamesTheProjectHost(t *testing.T) {
	st := newModeStack(t, true)
	st.api.srv.Close()
	status, _, _ := postStatus(t, st.ts.URL, sidesToken(t, st, "platform"))
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", status)
	}
	logs := st.logs.String()
	if !strings.Contains(logs, "project_host=") || strings.Contains(logs, "dashboard_host=") {
		t.Fatalf("a project exchange failure must name the project host, not the dashboard:\n%s", logs)
	}
}

func TestProjectExchangeFailureLogNamesTheDefaultProjectHost(t *testing.T) {
	var logs strings.Builder
	cfg := httpConfig{logger: log.New(&logs, "", 0), dashboardURL: "https://dash.example.test"}
	logOAuthRejection(cfg, http.StatusBadGateway, &oauthFailure{stage: stageExchange, project: true, err: errors.New("connection reset")})
	if want := "project_host=" + hostOf(platform.DefaultEndpoint); !strings.Contains(logs.String(), want) {
		t.Fatalf("log = %q, want %q when no project endpoint is set", logs.String(), want)
	}
}

func TestBrokerModeProjectExchange401ReChallengesOnFirstSignIn(t *testing.T) {
	st := newModeStack(t, true)
	st.api.set(func(a *fakeSecondAPI) {
		a.status, a.body = http.StatusUnauthorized, map[string]any{"error": "The grant has ended."}
	})
	status, body, header := postStatus(t, st.ts.URL, sidesToken(t, st, "platform"))
	if status != http.StatusUnauthorized || !strings.Contains(body, "sign in again") {
		t.Fatalf("status = %d body = %q, want a 401 asking to sign in again", status, body)
	}
	challenge := header.Get("WWW-Authenticate")
	if !strings.Contains(challenge, "resource_metadata=") || !strings.Contains(challenge, "sides") {
		t.Fatalf("challenge = %q, want the /mcp challenge asking for the sides scope", challenge)
	}
	if calls, _, _, _ := st.api.snapshot(); calls != 1 {
		t.Fatalf("exchanges = %d, want 1", calls)
	}
}

func TestBrokerModeProjectExchange400ListsWorkspaces(t *testing.T) {
	st := newModeStack(t, true)
	st.api.set(func(a *fakeSecondAPI) {
		a.status, a.body = http.StatusBadRequest, map[string]any{
			"error": "several workspaces",
			"workspaces": []map[string]string{
				{"id": "3f1c2a7e-0000-4000-8000-000000000001", "name": "Acme"},
				{"id": "3f1c2a7e-0000-4000-8000-000000000002", "name": "Beta"},
			},
		}
	})
	status, body, _ := postStatus(t, st.ts.URL, sidesToken(t, st, "platform"))
	if status != http.StatusBadRequest || !strings.Contains(body, "?workspace=") ||
		!strings.Contains(body, "Acme (3f1c2a7e-0000-4000-8000-000000000001)") || !strings.Contains(body, "Beta") {
		t.Fatalf("status = %d body = %q, want a 400 naming both workspaces", status, body)
	}
}
