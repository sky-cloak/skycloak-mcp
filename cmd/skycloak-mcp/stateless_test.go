package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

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

func connect(t *testing.T, address string, rt http.RoundTripper) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "1.0.0"}, nil)
	session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:   address,
		HTTPClient: &http.Client{Transport: rt},
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	return session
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

// mcpStatus sends one request and returns its status and body.
func mcpStatus(t *testing.T, url, cred, sessionID, body string) (int, string) {
	t.Helper()
	resp := mcpPost(t, url, cred, sessionID, body)
	b, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(b)
}

const sessionIDHeader = "Mcp-Session-Id"

const toolsListBody = `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`

// initialize issues no session id, and the requests after it are served
// without one.
func TestRequestsAfterInitializeNeedNoSessionID(t *testing.T) {
	upstream := newFakeUpstream(t)
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint: upstream.srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
	}))
	defer ts.Close()

	resp := mcpPost(t, ts.URL, "sk_sc_test", "", initBody)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("initialize = %d, want 200", resp.StatusCode)
	}
	if id := resp.Header.Get(sessionIDHeader); id != "" {
		t.Fatalf("initialize issued session id %q, want none", id)
	}
	if code, body := mcpStatus(t, ts.URL, "sk_sc_test", "", listClustersBody); code != http.StatusOK {
		t.Fatalf("tool call with no session id = %d: %s", code, truncate([]byte(body)))
	}
	if len(upstream.seenKeys()) == 0 {
		t.Fatal("the tool call never reached upstream")
	}
}

// Two replicas share nothing. A client that initialized on one is served by
// the other, on both addresses.
func TestAnyReplicaServesAClient(t *testing.T) {
	cfg := httpConfig{endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true}
	a := httptest.NewServer(newHTTPHandler(cfg))
	defer a.Close()
	b := httptest.NewServer(newHTTPHandler(cfg))
	defer b.Close()

	if code, _ := mcpStatus(t, a.URL, "sk_sc_test", "", initBody); code != http.StatusOK {
		t.Fatalf("initialize on replica a = %d", code)
	}
	for _, step := range []struct{ name, url, body string }{
		{"tools/list on b", b.URL, toolsListBody},
		{"tools/call on b", b.URL, listClustersBody},
		{"tools/call on a", a.URL, listClustersBody},
	} {
		if code, body := mcpStatus(t, step.url, "sk_sc_test", "", step.body); code != http.StatusOK || !strings.Contains(body, `"result"`) {
			t.Fatalf("%s = %d: %s", step.name, code, truncate([]byte(body)))
		}
	}

	// A real client, its requests alternating between the two replicas.
	var n atomic.Int32
	rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		r = r.Clone(r.Context())
		target := a.URL
		if n.Add(1)%2 == 0 {
			target = b.URL
		}
		r.URL.Host = strings.TrimPrefix(target, "http://")
		r.Host = r.URL.Host
		r.Header.Set("Authorization", "Bearer sk_sc_test")
		return http.DefaultTransport.RoundTrip(r)
	})
	session := connect(t, a.URL, rt)
	for range 3 {
		if names := toolNames(t, session); !slices.Contains(names, "skycloak_list_clusters") {
			t.Fatalf("tools/list = %v", names)
		}
	}

	// The signed-in path too.
	st := newSecondStack(t, true)
	other := httptest.NewServer(newHTTPHandler(st.cfg))
	defer other.Close()
	token := st.brokerToken(t, nil)
	if code, _ := mcpStatus(t, st.ts.URL+secondPath, token, "", initBody); code != http.StatusOK {
		t.Fatalf("initialize on %s = %d", secondPath, code)
	}
	if code, body := mcpStatus(t, other.URL+secondPath, token, "", toolsListBody); code != http.StatusOK || !strings.Contains(body, "skycloak_list_projects") {
		t.Fatalf("tools/list on the other replica = %d: %s", code, truncate([]byte(body)))
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A client still holding a session id from before the switch, or from a
// replica that is gone, is served as if it sent none. GET and DELETE answer
// 405, which clients read as "no notification stream" and "nothing to end".
func TestOldSessionIDIsServed(t *testing.T) {
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
	}))
	defer ts.Close()

	if code, body := mcpStatus(t, ts.URL, "sk_sc_test", "issued-by-a-gone-replica", listClustersBody); code != http.StatusOK {
		t.Fatalf("POST with an old session id = %d: %s", code, truncate([]byte(body)))
	}
	for _, method := range []string{http.MethodGet, http.MethodDelete} {
		req, _ := http.NewRequest(method, ts.URL, nil)
		req.Header.Set("Accept", "text/event-stream")
		req.Header.Set("Authorization", "Bearer sk_sc_test")
		req.Header.Set(sessionIDHeader, "issued-by-a-gone-replica")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusMethodNotAllowed {
			t.Fatalf("%s = %d, want 405", method, resp.StatusCode)
		}
	}

	st := newSecondStack(t, true)
	if code, _ := mcpStatus(t, st.ts.URL+secondPath, st.brokerToken(t, nil), "issued-by-a-gone-replica", toolsListBody); code != http.StatusOK {
		t.Fatalf("old session id on %s = %d, want 200", secondPath, code)
	}
}

// Each request is served the tools its own grant allows, so a connected client
// that switches to read-only gets the read-only list on its next request.
func TestEachRequestGetsItsOwnGrant(t *testing.T) {
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
	}))
	defer ts.Close()
	rt := &queryTransport{token: "sk_sc_test"}
	session := connect(t, ts.URL, rt)

	if names := toolNames(t, session); !slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("a write grant lacks skycloak_delete_realm: %v", names)
	}
	rt.query.Store("readonly=true")
	if names := toolNames(t, session); slices.Contains(names, "skycloak_delete_realm") || !slices.Contains(names, "skycloak_list_clusters") {
		t.Fatalf("tools/list after the switch to read-only = %v", names)
	}
	rt.query.Store("readonly=false")
	if names := toolNames(t, session); !slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("tools/list after the switch back lacks the write tool: %v", names)
	}
}

// A sign-in whose exchange now grants other scopes is served the new tools.
func TestExchangeScopeChangeTakesEffect(t *testing.T) {
	st := newOAuthStack(t, writeSessionScopes)
	rt := &queryTransport{token: st.realm.token(t, "user-1")}
	session := connect(t, st.ts.URL, rt)

	if names := toolNames(t, session); !slices.Contains(names, "skycloak_delete_realm") {
		t.Fatalf("an owner grant lacks skycloak_delete_realm: %v", names)
	}
	st.dash.mu.Lock()
	st.dash.scopes = readSessionScopes()
	st.dash.mu.Unlock()
	rt.query.Store("workspace=3f1c2a7e-0000-4000-8000-000000000002")
	if names := toolNames(t, session); slices.Contains(names, "skycloak_delete_realm") || !slices.Contains(names, "skycloak_list_clusters") {
		t.Fatalf("tools/list after the grant narrowed = %v", names)
	}
}

// The signed-in project path follows the request's write access too.
func TestSignedInRequestGetsItsOwnGrant(t *testing.T) {
	st := newSecondStack(t, true)
	rt := &queryTransport{token: st.brokerToken(t, nil)}
	session := connect(t, st.ts.URL+secondPath, rt)

	if names := toolNames(t, session); !slices.Contains(names, "skycloak_create_project") {
		t.Fatalf("a write grant lacks skycloak_create_project: %v", names)
	}
	rt.query.Store("readonly=true")
	if names := toolNames(t, session); slices.Contains(names, "skycloak_create_project") || !slices.Contains(names, "skycloak_list_projects") {
		t.Fatalf("tools/list after the switch to read-only = %v", names)
	}
}
