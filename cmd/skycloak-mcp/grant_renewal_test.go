package main

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func withGrant(id string) func(jwt.MapClaims) {
	return func(c jwt.MapClaims) { c["grant_id"] = id }
}

func listProjects(t *testing.T, session *mcp.ClientSession) (bool, string) {
	t.Helper()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "skycloak_list_projects"})
	if err != nil {
		t.Fatal(err)
	}
	return !res.IsError, res.Content[0].(*mcp.TextContent).Text
}

func TestSecondPathReconnectGetsAFreshKey(t *testing.T) {
	st := newSecondStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.keys = []string{"sk_plt_old_grant", "sk_plt_new_grant"} })
	_, first := signedInTools(t, st.ts.URL+secondPath, st.brokerToken(t, withGrant("grant-1")))
	if ok, text := listProjects(t, first); !ok {
		t.Fatalf("first grant: %s", text)
	}

	// The person reconnects: the console ends the old grant and its key.
	st.api.set(func(a *fakeSecondAPI) { a.revoked = map[string]bool{"sk_plt_old_grant": true} })
	_, second := signedInTools(t, st.ts.URL+secondPath, st.brokerToken(t, withGrant("grant-2")))
	if ok, text := listProjects(t, second); !ok {
		t.Fatalf("after reconnecting: %s", text)
	}
	calls, _, _, toolAuth := st.api.snapshot()
	if calls != 2 {
		t.Fatalf("exchanges = %d, want 2: the new grant must not reuse the old key", calls)
	}
	if last := toolAuth[len(toolAuth)-1]; last != "Bearer sk_plt_new_grant" {
		t.Fatalf("the new grant called with %q", last)
	}
}

func TestSecondPathRenewsAKeyRevokedMidSession(t *testing.T) {
	st := newSecondStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.keys = []string{"sk_plt_first", "sk_plt_second"} })
	token := st.brokerToken(t, withGrant("grant-1"))
	_, session := signedInTools(t, st.ts.URL+secondPath, token)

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
	// The next call goes straight out with the new key.
	if ok, text := listProjects(t, session); !ok {
		t.Fatal(text)
	}
	if calls, _, _, _ := st.api.snapshot(); calls != 2 {
		t.Fatalf("exchanges = %d after a later call", calls)
	}
	logs := st.logs.String()
	for _, want := range []string{"evicted after an API 401", `grant="grant-1"`, "request="} {
		if !strings.Contains(logs, want) {
			t.Errorf("logs lack %q:\n%s", want, logs)
		}
	}
	if strings.Contains(logs, "eyJ") || strings.Contains(logs, "sk_plt_") {
		t.Fatalf("a credential reached the log:\n%s", logs)
	}
}

func TestSecondPathRefusedRenewalAsksToConnectAgain(t *testing.T) {
	st := newSecondStack(t, true)
	_, session := signedInTools(t, st.ts.URL+secondPath, st.brokerToken(t, withGrant("grant-1")))

	st.api.set(func(a *fakeSecondAPI) {
		a.revoked = map[string]bool{"sk_plt_session_key": true}
		a.status, a.body = http.StatusUnauthorized, map[string]any{"error": "The grant has ended."}
	})
	ok, text := listProjects(t, session)
	if ok || !strings.Contains(text, "reconnect this server") {
		t.Fatalf("result = %q, want a connect again error", text)
	}
	calls, _, _, toolAuth := st.api.snapshot()
	if calls != 2 {
		t.Fatalf("exchanges = %d, want exactly one re-exchange", calls)
	}
	if n := strings.Count(strings.Join(toolAuth, ","), "sk_plt_session_key"); n > 3 {
		t.Fatalf("the refused key was sent %d times", n)
	}
}
