package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// queryTransport sends every request with a credential and whatever query the
// test has set, so one connected client can change its grant between requests.
type queryTransport struct {
	token string
	query atomic.Value // string, without the leading "?"
}

func (q *queryTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("Authorization", "Bearer "+q.token)
	if v, _ := q.query.Load().(string); v != "" {
		r.URL.RawQuery = v
	}
	return http.DefaultTransport.RoundTrip(r)
}

// watch connects a client that counts the list-changed notifications it gets.
func watch(t *testing.T, address string, rt http.RoundTripper) (*mcp.ClientSession, <-chan struct{}) {
	t.Helper()
	changed := make(chan struct{}, 8)
	client := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "1.0.0"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { changed <- struct{}{} },
	})
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   address,
		HTTPClient: &http.Client{Transport: rt},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session, changed
}

func toolNames(t *testing.T, s *mcp.ClientSession) []string {
	t.Helper()
	var names []string
	for tool, err := range s.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		names = append(names, tool.Name)
	}
	return names
}

func waitChanged(t *testing.T, changed <-chan struct{}) {
	t.Helper()
	select {
	case <-changed:
	case <-time.After(5 * time.Second):
		t.Fatal("no notifications/tools/list_changed arrived")
	}
}

func expectQuiet(t *testing.T, changed <-chan struct{}) {
	t.Helper()
	select {
	case <-changed:
		t.Fatal("a notification arrived although the grant did not change")
	case <-time.After(300 * time.Millisecond):
	}
}

// Narrowing the write access of a live session takes the write tools away, and
// the client is told, so it fetches the list again.
func TestSessionNotifiesWhenWriteAccessChanges(t *testing.T) {
	upstream := newFakeUpstream(t)
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint: upstream.srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
	}))
	// Closed after the client's session, whose notification stream is open.
	t.Cleanup(ts.Close)

	rt := &queryTransport{token: "sk_sc_test"}
	session, changed := watch(t, ts.URL, rt)

	if names := toolNames(t, session); !slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("a write session lacks skycloak_delete_realm: %v", names)
	}
	// Asking again with the same grant says nothing.
	_ = toolNames(t, session)
	expectQuiet(t, changed)

	rt.query.Store("readonly=true")
	names := toolNames(t, session)
	waitChanged(t, changed)
	if slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("tools/list after the switch to read-only still has the write tool: %v", names)
	}
	if !slices.Contains(names, "skycloak_list_clusters") {
		t.Fatalf("tools/list after the switch to read-only lost the read tools: %v", names)
	}

	// And back: the write tools return, with a notification.
	rt.query.Store("readonly=false")
	names = toolNames(t, session)
	waitChanged(t, changed)
	if !slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("tools/list after the switch back lacks the write tool: %v", names)
	}
}

// A sign-in whose exchange now grants other scopes changes the session's
// tools. The same signed-in person keeps the session: it belongs to their
// subject, and the session key under it changes.
func TestSessionNotifiesWhenExchangeScopesChange(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	rt := &queryTransport{token: st.realm.token(t, "user-1")}
	session, changed := watch(t, st.ts.URL, rt)

	if names := toolNames(t, session); !slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("an owner session lacks skycloak_delete_realm: %v", names)
	}

	// The person's role loses write access; a request for another workspace is
	// a new exchange and sees the new grant.
	st.dash.mu.Lock()
	st.dash.scopes = readSessionScopes()
	st.dash.mu.Unlock()
	rt.query.Store("workspace=3f1c2a7e-0000-4000-8000-000000000002")

	names := toolNames(t, session)
	waitChanged(t, changed)
	if slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("tools/list after the grant narrowed still has the write tool: %v", names)
	}
	if !slices.Contains(names, "skycloak_list_clusters") {
		t.Fatalf("tools/list after the grant narrowed lost the read tools: %v", names)
	}
}

// The signed-in project path holds sessions too, and notifies when the person's
// write access changes.
func TestSignedInSessionNotifiesWhenWriteAccessChanges(t *testing.T) {
	st := newSecondStack(t, true)
	rt := &queryTransport{token: st.brokerToken(t, nil)}
	session, changed := watch(t, st.ts.URL+secondPath, rt)

	if names := toolNames(t, session); !slices.Contains(names, "skycloak_create_project") {
		t.Fatalf("a write session lacks skycloak_create_project: %v", names)
	}
	expectQuiet(t, changed)

	rt.query.Store("readonly=true")
	names := toolNames(t, session)
	waitChanged(t, changed)
	if slices.Contains(names, "skycloak_create_project") || !slices.Contains(names, "skycloak_list_projects") {
		t.Fatalf("tools/list after the switch to read-only = %v", names)
	}
}

// A session id is only good in the process that issued it. After a restart, or
// for an id that was never issued, the answer is 404 so the client starts a new
// session instead of talking to a server that has forgotten it.
func TestUnknownSessionIDIsNotFound(t *testing.T) {
	cfg := httpConfig{endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true}
	before := httptest.NewServer(newHTTPHandler(cfg))
	defer before.Close()
	id := startSession(t, before.URL, "sk_sc_test")

	// The same session works where it was opened.
	resp := mcpPost(t, before.URL, "sk_sc_test", id, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("tools/list on the live session = %d, want 200", resp.StatusCode)
	}

	// A new process with the same configuration has never seen the id.
	after := httptest.NewServer(newHTTPHandler(cfg))
	defer after.Close()

	for _, tt := range []struct {
		name, id string
	}{
		{"issued before the restart", id},
		{"never issued", "not-a-session"},
	} {
		for _, method := range []string{http.MethodPost, http.MethodGet, http.MethodDelete} {
			t.Run(tt.name+" "+method, func(t *testing.T) {
				req, err := http.NewRequest(method, after.URL, strings.NewReader(`{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`))
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/json")
				req.Header.Set("Accept", "application/json, text/event-stream")
				req.Header.Set("Authorization", "Bearer sk_sc_test")
				req.Header.Set("Mcp-Session-Id", tt.id)
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				body, _ := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "session not found") {
					t.Fatalf("%s = %d %q, want 404 session not found", method, resp.StatusCode, truncate(body))
				}
			})
		}
	}

	// The same holds on the signed-in path.
	st := newSecondStack(t, true)
	token := st.brokerToken(t, nil)
	resp = mcpPost(t, st.ts.URL+secondPath, token, "not-a-session", `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown session on %s = %d, want 404", secondPath, resp.StatusCode)
	}
}

// Ending a session forgets its id.
func TestEndedSessionIsNotFound(t *testing.T) {
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
	}))
	defer ts.Close()
	id := startSession(t, ts.URL, "sk_sc_test")

	req, _ := http.NewRequest(http.MethodDelete, ts.URL, nil)
	req.Header.Set("Authorization", "Bearer sk_sc_test")
	req.Header.Set("Mcp-Session-Id", id)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("DELETE = %d, want 204", resp.StatusCode)
	}

	resp = mcpPost(t, ts.URL, "sk_sc_test", id, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("a request on an ended session = %d, want 404", resp.StatusCode)
	}
}

// Another credential presenting a session id is refused before anything is
// served or changed, on both paths.
func TestSessionIsBoundToItsCredential(t *testing.T) {
	st := newSecondStack(t, true)

	for _, tt := range []struct {
		name, url, owner, other string
	}{
		{"keys", st.ts.URL, "sk_sc_OWNER", "sk_sc_OTHER"},
		{"sign-ins", st.ts.URL + secondPath, st.brokerToken(t, nil), st.brokerToken(t, func(c jwt.MapClaims) { c["sub"] = "person-2" })},
	} {
		t.Run(tt.name, func(t *testing.T) {
			id := startSession(t, tt.url, tt.owner)
			for _, query := range []string{"", "?readonly=true"} {
				resp := mcpPost(t, tt.url+query, tt.other, id, `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`)
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					t.Fatalf("another credential on the session (%q) = %d, want 403", query, resp.StatusCode)
				}
			}
			// The owner is unaffected by the refused attempts: still the full set.
			resp := mcpPost(t, tt.url, tt.owner, id, `{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{}}`)
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "skycloak_list_") {
				t.Fatalf("the owner's request = %d %s", resp.StatusCode, truncate(body))
			}
		})
	}
}

// Sessions are capped, and the ones the SDK has closed free their place.
func TestSessionLimit(t *testing.T) {
	sessions := newSessionManager(2, 2)
	m := httpConfig{endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true}
	surface := m.keySurface()

	open := func(key string) (*mcp.Server, bool) {
		c := resolvedCredential{apiKey: key}
		g := grantOf(c, true)
		return sessions.open(c, g, keyServerOptions(g), surface)
	}
	if _, ok := open("sk_sc_a"); !ok {
		t.Fatal("first session refused")
	}
	if !sessions.room(resolvedCredential{apiKey: "sk_sc_b"}.owner()) {
		t.Fatal("full after one of two sessions")
	}

	// A server that is never connected counts until the setup grace passes.
	now := time.Now()
	sessions.now = func() time.Time { return now }
	sessions.mu.Lock()
	sessions.pending = make(map[*session]struct{})
	for i := range 2 {
		sessions.sessions[fmt.Sprint(i)] = &session{owner: fmt.Sprint("o", i), created: now}
	}
	sessions.mu.Unlock()
	if sessions.room("key:other") {
		t.Fatal("room with two live sessions")
	}
	if _, ok := open("sk_sc_b"); ok {
		t.Fatal("a session opened past the limit")
	}

	now = now.Add(2 * sessionSetupGrace)
	if !sessions.room("key:other") {
		t.Fatal("still full after the unconnected sessions were abandoned")
	}
	if _, ok := open("sk_sc_b"); !ok {
		t.Fatal("a session was refused with room free")
	}
}

// One owner cannot take every place: past its own cap it is refused while
// another owner still gets a session.
func TestSessionLimitPerOwner(t *testing.T) {
	sessions := newSessionManager(10, 2)
	m := httpConfig{endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true}
	surface := m.keySurface()
	open := func(key string) bool {
		c := resolvedCredential{apiKey: key}
		g := grantOf(c, true)
		_, ok := sessions.open(c, g, keyServerOptions(g), surface)
		return ok
	}
	for range 2 {
		if !open("sk_sc_a") {
			t.Fatal("an owner was refused below its cap")
		}
	}
	if open("sk_sc_a") {
		t.Fatal("a session opened past the cap with none of the owner's connected")
	}
	if !open("sk_sc_b") {
		t.Fatal("another owner was refused while the process had room")
	}
}

// Concurrent opens that have not yet been entered under an id still count
// against the limit.
func TestSessionLimitHoldsUnderConcurrentOpens(t *testing.T) {
	sessions := newSessionManager(3, 100)
	m := httpConfig{endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true}
	surface := m.keySurface()
	var opened atomic.Int32
	var wg sync.WaitGroup
	for i := range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := resolvedCredential{apiKey: fmt.Sprint("sk_sc_", i)}
			g := grantOf(c, true)
			if _, ok := sessions.open(c, g, keyServerOptions(g), surface); ok {
				opened.Add(1)
			}
		}()
	}
	wg.Wait()
	if got := opened.Load(); got != 3 {
		t.Fatalf("%d sessions opened with a limit of 3", got)
	}
}

// At the owner's cap a new client takes the place of the owner's least
// recently used session, which then answers 404, while the other session and
// other owners are untouched.
const pingBody = `{"jsonrpc":"2.0","id":2,"method":"ping"}`

func TestInitializeAtOwnerLimitClosesOldestSession(t *testing.T) {
	cfg := httpConfig{endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true, maxSessions: 10, maxSessionsPerOwner: 2}
	ts := httptest.NewServer(newHTTPHandler(cfg))
	defer ts.Close()

	var ids []string
	for range 2 {
		resp := mcpPost(t, ts.URL, "sk_sc_one", "", initBody)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("initialize below the owner cap = %d", resp.StatusCode)
		}
		ids = append(ids, resp.Header.Get(sessionIDHeader))
	}
	resp := mcpPost(t, ts.URL, "sk_sc_one", "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize past the owner cap = %d, want 200", resp.StatusCode)
	}
	resp = mcpPost(t, ts.URL, "sk_sc_one", ids[0], pingBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("oldest session after eviction = %d, want 404", resp.StatusCode)
	}
	resp = mcpPost(t, ts.URL, "sk_sc_one", ids[1], pingBody)
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		t.Fatalf("newer session after eviction = %d, want it kept", resp.StatusCode)
	}
	resp = mcpPost(t, ts.URL, "sk_sc_two", "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("another owner's initialize = %d, want 200", resp.StatusCode)
	}
}

// At the limit a new client is told to retry, not given a broken session.
func TestInitializeAtSessionLimitIsUnavailable(t *testing.T) {
	cfg := httpConfig{endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true, maxSessions: 3}
	h := newHTTPHandler(cfg)
	ts := httptest.NewServer(h)
	defer ts.Close()

	// Fill the process with real sessions, then ask for one more.
	for range 3 {
		resp := mcpPost(t, ts.URL, "sk_sc_test", "", initBody)
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("initialize below the limit = %d", resp.StatusCode)
		}
	}
	resp := mcpPost(t, ts.URL, "sk_sc_test", "", initBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("initialize past the limit = %d (Retry-After %q), want 503 with Retry-After", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
}
