package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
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

func TestBrokerModeRefusesBothSidesAndNeither(t *testing.T) {
	for _, tt := range []struct {
		name  string
		sides []string
		want  string
	}{
		{"both", []string{"managed_keycloak", "platform"}, "covers both"},
		{"neither", nil, "does not cover"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newModeStack(t, true)
			status, body, _ := postStatus(t, st.ts.URL, sidesToken(t, st, tt.sides...))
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
		a.body = map[string]string{"message": "no Platform workspace for this email"}
	})
	status, body, _ := postStatus(t, st.ts.URL, sidesToken(t, st, "platform"))
	if status != http.StatusForbidden || !strings.Contains(body, "no Platform workspace") {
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
	if err := (httpConfig{brokerMode: true, brokerURL: "https://broker.example.test", publicURL: brokerResource}).validate(); err != nil {
		t.Errorf("broker mode with a broker: %v", err)
	}
}

func TestBrokerModeFromEnvIsOffByDefault(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "no": false, "true": true, " true ": true, "1": true} {
		get := func(string) string { return value }
		if got := brokerModeFromEnv(get); got != want {
			t.Errorf("%q = %v, want %v", value, got, want)
		}
	}
}
