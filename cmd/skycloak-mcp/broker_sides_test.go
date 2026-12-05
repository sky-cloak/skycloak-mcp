package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

var bothSides = []string{"managed_keycloak", "platform"}

func TestBrokerModeServesTheUnionOfBothSides(t *testing.T) {
	st := newModeStack(t, true)
	token := sidesToken(t, st, bothSides...)

	names, session := signedInTools(t, st.ts.URL+"/mcp", token)
	for _, want := range []string{"skycloak_list_clusters", "skycloak_list_projects", "skycloak_create_project"} {
		if !slices.Contains(names, want) {
			t.Fatalf("missing %s in %v", want, names)
		}
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("tool %s is listed twice", n)
		}
		seen[n] = true
	}

	// One exchange per side, each with the same token and nothing else.
	if calls, _, _ := st.dash.snapshot(); calls != 1 {
		t.Errorf("Managed Keycloak exchanges = %d, want 1", calls)
	}
	if calls, auth, _, _ := st.api.snapshot(); calls != 1 || auth[0] != "Bearer "+token {
		t.Errorf("project exchanges = %d auth = %v, want one with the token", calls, auth)
	}

	// Each call runs on its own side's key.
	ctx := context.Background()
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "skycloak_list_projects"}); err != nil || res.IsError {
		t.Fatalf("project call: res=%+v err=%v", res, err)
	}
	_, _, _, toolAuth := st.api.snapshot()
	if len(toolAuth) == 0 || slices.ContainsFunc(toolAuth, func(a string) bool { return a != "Bearer sk_plt_session_key" }) {
		t.Fatalf("project tool calls carried %v, want the project key only", toolAuth)
	}
	projectCalls := len(toolAuth)
	if keys := st.upstream.seenKeys(); len(keys) != 0 {
		t.Fatalf("a project call reached Managed Keycloak with %v", keys)
	}
	if res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "skycloak_list_clusters"}); err != nil || res.IsError {
		t.Fatalf("Managed Keycloak call: res=%+v err=%v", res, err)
	}
	keys := st.upstream.seenKeys()
	if len(keys) != 1 || !strings.HasPrefix(keys[0], "sk_sc_session_") {
		t.Fatalf("Managed Keycloak calls carried %v, want its own key only", keys)
	}
	if _, _, _, toolAuth := st.api.snapshot(); len(toolAuth) != projectCalls {
		t.Fatalf("a Managed Keycloak call reached the project API: %v", toolAuth)
	}
}

func TestBrokerModeKeepsTheOtherSideWhenOneExchangeFails(t *testing.T) {
	for _, tt := range []struct {
		name       string
		breakIt    func(st *modeStack)
		want, miss string
		side       string
	}{
		{
			name: "project",
			breakIt: func(st *modeStack) {
				st.api.set(func(a *fakeSecondAPI) {
					a.status = http.StatusForbidden
					a.body = map[string]string{"error": "no access"}
				})
			},
			want: "skycloak_list_clusters", miss: "skycloak_list_projects", side: "side=project",
		},
		{
			name:    "managed",
			breakIt: func(st *modeStack) { st.dash.status = http.StatusBadGateway },
			want:    "skycloak_list_projects", miss: "skycloak_list_clusters", side: "side=managed_keycloak",
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newModeStack(t, true)
			tt.breakIt(st)
			token := sidesToken(t, st, bothSides...)

			names, _ := signedInTools(t, st.ts.URL+"/mcp", token)
			if !slices.Contains(names, tt.want) || slices.Contains(names, tt.miss) {
				t.Fatalf("tools = %v, want %s and not %s", names, tt.want, tt.miss)
			}
			logs := st.logs.String()
			if !strings.Contains(logs, "broker side left out of the session") || !strings.Contains(logs, tt.side) {
				t.Fatalf("the failure was not logged with its side:\n%s", logs)
			}
			if strings.Contains(logs, token) || strings.Contains(logs, "sk_plt_") || strings.Contains(logs, "sk_sc_") {
				t.Fatalf("the log carries a credential:\n%s", logs)
			}
		})
	}
}

func TestBrokerModeRefusesWhenBothExchangesFail(t *testing.T) {
	st := newModeStack(t, true)
	st.dash.status = http.StatusBadGateway
	st.api.set(func(a *fakeSecondAPI) { a.status = http.StatusBadGateway; a.body = map[string]string{"error": "down"} })

	status, _, _ := postStatus(t, st.ts.URL, sidesToken(t, st, bothSides...))
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", status)
	}
}

func TestBrokerModeBothSidesProjectWritesFollowThatRoleOnly(t *testing.T) {
	st := newModeStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.readOnly = true })

	names, _ := signedInTools(t, st.ts.URL+"/mcp", sidesToken(t, st, bothSides...))
	if slices.Contains(names, "skycloak_create_project") {
		t.Errorf("a read-only project role was served a project write tool: %v", names)
	}
	if !slices.Contains(names, "skycloak_list_projects") || !slices.Contains(names, "skycloak_create_cluster") {
		t.Errorf("tools = %v, want the project read tools and the Managed Keycloak write tools", names)
	}
}
