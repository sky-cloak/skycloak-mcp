package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// refusingAPI stands in for the API in a stack: it refuses the keys in revoked
// with 401 and records the key of every request.
type refusingAPI struct {
	mu      sync.Mutex
	revoked map[string]bool
	all     bool
	// status, when set, answers every request instead.
	status int
	// hold, when set, keeps each refusal back until that many have arrived.
	hold    int
	held    int
	release chan struct{}
	keys    []string
}

func refuse(up *fakeUpstream, keys ...string) *refusingAPI {
	a := &refusingAPI{revoked: map[string]bool{}, release: make(chan struct{})}
	for _, k := range keys {
		a.revoked[k] = true
	}
	up.srv.Config.Handler = a
	return a
}

func (a *refusingAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("API-Key")
	a.mu.Lock()
	a.keys = append(a.keys, key)
	status, refused := a.status, a.all || a.revoked[key]
	wait := refused && a.hold > 0 && a.held < a.hold
	if wait {
		a.held++
		if a.held == a.hold {
			close(a.release)
		}
	}
	a.mu.Unlock()
	if wait {
		<-a.release
	}
	w.Header().Set("Content-Type", "application/json")
	switch {
	case status != 0:
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"detail":"not done"}`))
	case refused:
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"detail":"key refused"}`))
	case r.Method == http.MethodDelete:
		w.WriteHeader(http.StatusNoContent)
	default:
		_, _ = w.Write([]byte(`[]`))
	}
}

func (a *refusingAPI) seen() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.keys)
}

func callTool(t *testing.T, session *mcp.ClientSession, name string, args map[string]any) (bool, string) {
	t.Helper()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Error(err)
		return false, ""
	}
	return !res.IsError, res.Content[0].(*mcp.TextContent).Text
}

var deleteRealmArgs = map[string]any{"cluster_id": "3f1a6c4e-5b2d-4a91-8f77-9c0e1d2b3a45", "name": "acme", "confirm": true}

func assertNoCredentialLogged(t *testing.T, logs *safeBuffer) {
	t.Helper()
	if s := logs.String(); strings.Contains(s, "eyJ") || strings.Contains(s, "sk_sc_") || strings.Contains(s, "sk_plt_") {
		t.Fatalf("a credential reached the log:\n%s", s)
	}
}

func TestMCPRenewsARefusedSessionKeyOnce(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	api := refuse(st.upstream, "sk_sc_session_1")
	token := st.realm.token(t, "user-1")
	_, session := signedInTools(t, st.ts.URL+"/mcp", token)

	if ok, text := callTool(t, session, "skycloak_delete_realm", deleteRealmArgs); !ok {
		t.Fatalf("the call was not repeated with a new key: %s", text)
	}
	if got, want := api.seen(), []string{"sk_sc_session_1", "sk_sc_session_2"}; !slices.Equal(got, want) {
		t.Fatalf("API saw %v, want %v", got, want)
	}
	calls, _, authz := st.dash.snapshot()
	if calls != 2 || authz[1] != "Bearer "+token {
		t.Fatalf("exchanges = %d, want one more with the client's token", calls)
	}

	if ok, text := callTool(t, session, "skycloak_list_clusters", nil); !ok {
		t.Fatal(text)
	}
	if calls, _, _ := st.dash.snapshot(); calls != 2 || api.seen()[2] != "sk_sc_session_2" {
		t.Fatalf("exchanges = %d, keys %v: the new key was not kept", calls, api.seen())
	}
	assertNoCredentialLogged(t, st.logs)
}

func TestMCPASecondRefusalReachesTheClient(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	api := refuse(st.upstream)
	api.all = true
	_, session := signedInTools(t, st.ts.URL+"/mcp", st.realm.token(t, "user-1"))

	ok, text := callTool(t, session, "skycloak_list_clusters", nil)
	if ok || !strings.Contains(text, "key refused") {
		t.Fatalf("result = %t %q, want the 401", ok, text)
	}
	if got := api.seen(); len(got) != 2 {
		t.Fatalf("API saw %v, want two requests", got)
	}
	if calls, _, _ := st.dash.snapshot(); calls != 2 {
		t.Fatalf("exchanges = %d, want 2", calls)
	}
}

func TestMCPTwoRefusalsAtOnceAskForOneKey(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	api := refuse(st.upstream, "sk_sc_session_1")
	api.hold = 2
	_, session := signedInTools(t, st.ts.URL+"/mcp", st.realm.token(t, "user-1"))

	var wg sync.WaitGroup
	for range 2 {
		wg.Go(func() {
			if ok, text := callTool(t, session, "skycloak_list_clusters", nil); !ok {
				t.Errorf("call failed: %s", text)
			}
		})
	}
	wg.Wait()
	if calls, _, _ := st.dash.snapshot(); calls != 2 {
		t.Fatalf("exchanges = %d, want one renewal for both calls", calls)
	}
	want := []string{"sk_sc_session_1", "sk_sc_session_1", "sk_sc_session_2", "sk_sc_session_2"}
	got := api.seen()
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("API saw %v, want %v", got, want)
	}
}

// When no new key is given, the 401 stands and the call is not repeated.
func TestMCPNoNewKeyLeavesThe401(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(d *fakeSessionKeyAPI)
	}{
		{"token no longer good", func(d *fakeSessionKeyAPI) {
			d.status, d.body = http.StatusUnauthorized, map[string]string{"error": "token not accepted"}
		}},
		{"exchange fails", func(d *fakeSessionKeyAPI) {
			d.status, d.body = http.StatusInternalServerError, map[string]string{"error": "boom"}
		}},
		{"key for another workspace", func(d *fakeSessionKeyAPI) { d.answers = "ws-2" }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newOAuthStack(t, writeSessionScopes)
			api := refuse(st.upstream, "sk_sc_session_1")
			token := st.realm.token(t, "user-1")
			_, session := signedInTools(t, st.ts.URL+"/mcp", token)
			st.dash.mu.Lock()
			tt.setup(st.dash)
			st.dash.mu.Unlock()
			before, _, _ := st.dash.snapshot()

			ok, text := callTool(t, session, "skycloak_delete_realm", deleteRealmArgs)
			if ok || !strings.Contains(text, "key refused") {
				t.Fatalf("result = %t %q, want the 401", ok, text)
			}
			if got := api.seen(); len(got) != 1 {
				t.Fatalf("API saw %v, want one request", got)
			}
			if after, _, _ := st.dash.snapshot(); after != before+1 {
				t.Fatalf("exchanges = %d, want %d", after, before+1)
			}
			assertNoCredentialLogged(t, st.logs)
		})
	}
}

// A refused key is not kept once the sign-in is no longer good: the next
// request asks the exchange again and is refused at once.
func TestMCPARefusedKeyIsNotKeptForADeadSignIn(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	api := refuse(st.upstream, "sk_sc_session_1")
	token := st.realm.token(t, "user-1")
	_, session := signedInTools(t, st.ts.URL+"/mcp", token)
	st.dash.mu.Lock()
	st.dash.status, st.dash.body = http.StatusUnauthorized, map[string]string{"error": "token not accepted"}
	st.dash.mu.Unlock()
	callTool(t, session, "skycloak_list_clusters", nil)

	if status, body, _ := postStatus(t, st.ts.URL, token); status != http.StatusUnauthorized {
		t.Fatalf("next request = %d %q, want 401", status, body)
	}
	if got := api.seen(); len(got) != 1 {
		t.Fatalf("API saw %v, want the refused key sent once", got)
	}
}

func TestMCPOtherFailuresStartNoRenewal(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusInternalServerError, http.StatusBadGateway} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			st := newOAuthStack(t, writeSessionScopes)
			api := refuse(st.upstream)
			api.status = status
			_, session := signedInTools(t, st.ts.URL+"/mcp", st.realm.token(t, "user-1"))
			before, _, _ := st.dash.snapshot()

			if ok, _ := callTool(t, session, "skycloak_create_realm", map[string]any{"cluster_id": deleteRealmArgs["cluster_id"], "name": "acme"}); ok {
				t.Fatal("the call succeeded")
			}
			if got := api.seen(); len(got) != 1 {
				t.Fatalf("API saw %v, want one request", got)
			}
			if after, _, _ := st.dash.snapshot(); after != before {
				t.Fatalf("exchanges went from %d to %d", before, after)
			}
		})
	}
}

func TestMCPACallersOwnKeyIsNeverRenewed(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	api := refuse(st.upstream, "sk_sc_own")
	_, session := signedInTools(t, st.ts.URL+"/mcp", "sk_sc_own")

	if ok, text := callTool(t, session, "skycloak_list_clusters", nil); ok || !strings.Contains(text, "key refused") {
		t.Fatalf("result = %t %q, want the 401", ok, text)
	}
	if got := api.seen(); len(got) != 1 {
		t.Fatalf("API saw %v, want one request", got)
	}
	if calls, _, _ := st.dash.snapshot(); calls != 0 {
		t.Fatalf("exchanges = %d, want 0", calls)
	}
}

func TestMCPRenewsAConsoleSessionForItsOrganization(t *testing.T) {
	st, _ := newConsoleStackWithExchange(t)
	api := refuse(st.upstream, "sk_sc_session_1")
	_, session := signedInTools(t, st.ts.URL+"/mcp", consoleToken(t, st.realm, nil))

	if ok, text := callTool(t, session, "skycloak_list_clusters", nil); !ok {
		t.Fatal(text)
	}
	if got := api.seen(); len(got) != 2 {
		t.Fatalf("API saw %v", got)
	}
	if orgs := st.dash.organizations(); !slices.Equal(orgs, []string{"org-1", "org-1"}) {
		t.Fatalf("organizations = %v", orgs)
	}
}

func TestMCPRenewsTheManagedKeyOfATwoSidedSession(t *testing.T) {
	st := newModeStack(t, true)
	api := refuse(st.upstream, "sk_sc_session_1")
	token := st.brokerToken(t, func(c jwt.MapClaims) { c["sides"] = []string{"managed_keycloak", "platform"} })
	_, session := signedInTools(t, st.ts.URL+"/mcp", token)

	if ok, text := callTool(t, session, "skycloak_list_clusters", nil); !ok {
		t.Fatal(text)
	}
	if got, want := api.seen(), []string{"sk_sc_session_1", "sk_sc_session_2"}; !slices.Equal(got, want) {
		t.Fatalf("API saw %v, want %v", got, want)
	}
	if ok, text := listProjects(t, session); !ok {
		t.Fatalf("the project side stopped working: %s", text)
	}
	if calls, _, _, _ := st.api.snapshot(); calls != 1 {
		t.Fatalf("project exchanges = %d, want 1", calls)
	}
}
