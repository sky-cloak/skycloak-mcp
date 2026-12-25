package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	otherManagedWorkspace = "33333333-0000-4000-8000-000000000003"
	otherProjectWorkspace = "44444444-0000-4000-8000-000000000004"
)

// pickedToken is a broker token of a connection limited to picks, one workspace
// per side it names.
func pickedToken(t *testing.T, st *modeStack, picks map[string]string) string {
	t.Helper()
	return st.brokerToken(t, func(c jwt.MapClaims) {
		c["sides"] = bothSides
		c["workspaces"] = picks
	})
}

func bothPicks(managed, project string) map[string]string {
	return map[string]string{"managed_keycloak": managed, "platform": project}
}

func callOK(t *testing.T, session *mcp.ClientSession, tool string) {
	t.Helper()
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: tool})
	if err != nil || res.IsError {
		t.Fatalf("%s: res = %+v, err = %v", tool, res, err)
	}
}

func TestPickedConnectionsKeepTheirOwnKeys(t *testing.T) {
	st := newModeStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.keys = []string{"sk_plt_first", "sk_plt_second", "sk_plt_renewed"} })

	_, first := signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, bothPicks(managedWorkspace, projectWorkspace)))
	_, second := signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, bothPicks(otherManagedWorkspace, otherProjectWorkspace)))

	lastKeys := func(session *mcp.ClientSession) (string, string) {
		callOK(t, session, "skycloak_list_projects")
		callOK(t, session, "skycloak_list_clusters")
		_, _, _, toolAuth := st.api.snapshot()
		managed := st.upstream.seenKeys()
		return toolAuth[len(toolAuth)-1], managed[len(managed)-1]
	}
	firstProject, firstManaged := lastKeys(first)
	secondProject, secondManaged := lastKeys(second)
	if firstProject != "Bearer sk_plt_first" || secondProject != "Bearer sk_plt_second" || firstManaged == secondManaged {
		t.Fatalf("keys = %s %s / %s %s", firstProject, firstManaged, secondProject, secondManaged)
	}

	st.api.set(func(a *fakeSecondAPI) { a.revoked = map[string]bool{"sk_plt_first": true} })
	if project, managed := lastKeys(first); project != "Bearer sk_plt_renewed" || managed != firstManaged {
		t.Fatalf("after renewal: %s %s", project, managed)
	}
	if project, managed := lastKeys(second); project != "Bearer sk_plt_second" || managed != secondManaged {
		t.Fatalf("the other connection moved: %s %s", project, managed)
	}

	_, _, queries, _ := st.api.snapshot()
	if want := []string{projectWorkspace, otherProjectWorkspace, projectWorkspace}; !slices.Equal(queries, want) {
		t.Errorf("project exchanges asked for %q, want %q", queries, want)
	}
	_, asked, _ := st.dash.snapshot()
	if want := []string{managedWorkspace, otherManagedWorkspace}; !slices.Equal(asked, want) {
		t.Errorf("Managed Keycloak exchanges asked for %q, want %q", asked, want)
	}

	for session, picks := range map[*mcp.ClientSession][]string{
		first:  {managedWorkspace, projectWorkspace},
		second: {otherManagedWorkspace, otherProjectWorkspace},
	} {
		text := session.InitializeResult().Instructions
		for _, want := range append(picks, "sign in to this server again") {
			if !strings.Contains(text, want) {
				t.Errorf("instructions = %q, want %q", text, want)
			}
		}
		if strings.Contains(text, "?workspace=") || strings.Count(text, "sign in to this server again") != 1 {
			t.Errorf("instructions = %q", text)
		}
	}
}

// Two picks that share one side's workspace are still two sessions.
func TestPickedConnectionsSharingOneSideAreSeparate(t *testing.T) {
	st := newModeStack(t, true)
	signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, bothPicks(managedWorkspace, projectWorkspace)))
	signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, bothPicks(managedWorkspace, otherProjectWorkspace)))
	if calls, _, _ := st.dash.snapshot(); calls != 2 {
		t.Errorf("Managed Keycloak exchanges = %d, want 2", calls)
	}
}

func TestPickedConnectionOfOneSide(t *testing.T) {
	for _, tt := range []struct {
		side, workspace, has, lacks, names string
	}{
		{"managed_keycloak", managedWorkspace, "skycloak_list_clusters", "skycloak_list_projects", "Every tool call"},
		{"platform", projectWorkspace, "skycloak_list_projects", "skycloak_list_clusters", "Platform workspace"},
	} {
		t.Run(tt.side, func(t *testing.T) {
			st := newModeStack(t, true)
			// sides still names both: the pick alone says what is served.
			token := pickedToken(t, st, map[string]string{tt.side: tt.workspace})
			names, session := signedInTools(t, st.ts.URL+"/mcp", token)
			if !slices.Contains(names, tt.has) || slices.Contains(names, tt.lacks) {
				t.Fatalf("tools = %v", names)
			}
			text := session.InitializeResult().Instructions
			for _, want := range []string{tt.names, tt.workspace, "sign in to this server again"} {
				if !strings.Contains(text, want) {
					t.Errorf("instructions = %q, want %q", text, want)
				}
			}
			dashCalls, _, _ := st.dash.snapshot()
			apiCalls, _, _, _ := st.api.snapshot()
			if dashCalls+apiCalls != 1 {
				t.Errorf("exchanges = %d and %d, want the picked side only", dashCalls, apiCalls)
			}
		})
	}
}

func TestPickedConnectionSaysToSignInAgainInTheWorkspaceTool(t *testing.T) {
	st := newModeStack(t, true)
	_, session := signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, map[string]string{"managed_keycloak": managedWorkspace}))
	for tool, err := range session.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if tool.Name == "skycloak_get_workspace" && (strings.Contains(tool.Description, "?workspace=") || !strings.Contains(tool.Description, "sign in")) {
			t.Errorf("description = %q", tool.Description)
		}
	}
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "skycloak_get_workspace"})
	if err != nil || res.IsError {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, managedWorkspace) || !strings.Contains(text, "chose it when signing in") {
		t.Errorf("text = %q", text)
	}
}

func TestPickedConnectionRefusesAnotherWorkspace(t *testing.T) {
	both := bothPicks(managedWorkspace, projectWorkspace)
	for _, tt := range []struct {
		name  string
		picks map[string]string
		named string
	}{
		{"a third one", both, otherManagedWorkspace},
		{"managed only", map[string]string{"managed_keycloak": managedWorkspace}, projectWorkspace},
		{"project only", map[string]string{"platform": projectWorkspace}, managedWorkspace},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newModeStack(t, true)
			status, body, _ := postStatus(t, st.ts.URL+"/mcp?workspace="+tt.named, pickedToken(t, st, tt.picks))
			if status != http.StatusForbidden || !strings.Contains(body, "sign in again to switch") {
				t.Fatalf("status = %d body = %q", status, body)
			}
			dashCalls, _, _ := st.dash.snapshot()
			if apiCalls, _, _, _ := st.api.snapshot(); dashCalls+apiCalls != 0 {
				t.Errorf("exchanges = %d and %d, want none", dashCalls, apiCalls)
			}
		})
	}
	for _, named := range []string{managedWorkspace, projectWorkspace} {
		st := newModeStack(t, true)
		names, _ := signedInTools(t, st.ts.URL+"/mcp?workspace="+named, pickedToken(t, st, both))
		if !slices.Contains(names, "skycloak_list_clusters") || !slices.Contains(names, "skycloak_list_projects") {
			t.Errorf("naming the picked %s: tools = %v", named, names)
		}
		if _, _, queries, _ := st.api.snapshot(); !slices.Equal(queries, []string{projectWorkspace}) {
			t.Errorf("project exchanges asked for %q", queries)
		}
		if _, asked, _ := st.dash.snapshot(); !slices.Equal(asked, []string{managedWorkspace}) {
			t.Errorf("Managed Keycloak exchanges asked for %q", asked)
		}
	}
}

// Losing access to a picked workspace never moves the connection to another,
// and the person is told why in the product's own words.
func TestARefusedPickIsNotReplaced(t *testing.T) {
	st := newModeStack(t, true)
	st.dash.member = otherManagedWorkspace
	st.api.set(func(a *fakeSecondAPI) { a.member = projectWorkspace })

	names, _ := signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, bothPicks(managedWorkspace, projectWorkspace)))
	if slices.Contains(names, "skycloak_list_clusters") || !slices.Contains(names, "skycloak_list_projects") {
		t.Fatalf("tools = %v, want the project side only", names)
	}
	for picks, reason := range map[[2]string]string{
		{"managed_keycloak", managedWorkspace}: "not a member of this workspace",
		{"platform", otherProjectWorkspace}:    "not a member of that workspace",
	} {
		status, body, _ := postStatus(t, st.ts.URL+"/mcp", pickedToken(t, st, map[string]string{picks[0]: picks[1]}))
		if status != http.StatusForbidden || !strings.Contains(body, reason) || strings.Contains(body, "?workspace=") {
			t.Errorf("%s: status = %d body = %q", picks[0], status, body)
		}
	}
	// Naming the refused side's pick does not serve the other side in its place.
	status, _, _ := postStatus(t, st.ts.URL+"/mcp?workspace="+managedWorkspace, pickedToken(t, st, bothPicks(managedWorkspace, projectWorkspace)))
	if status != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", status)
	}
	if _, asked, _ := st.dash.snapshot(); slices.Contains(asked, "") {
		t.Errorf("Managed Keycloak exchanges asked for %q", asked)
	}
}

// An answer for another workspace than the pick is a failed exchange: its key is
// never used, on either product or address, at sign-in or on a renewal.
func TestAnAnswerForAnotherWorkspaceIsNeverServed(t *testing.T) {
	both := bothPicks(managedWorkspace, projectWorkspace)

	t.Run("one side", func(t *testing.T) {
		st := newModeStack(t, true)
		st.api.set(func(a *fakeSecondAPI) { a.answers = otherProjectWorkspace })
		names, _ := signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, both))
		if !slices.Contains(names, "skycloak_list_clusters") || slices.Contains(names, "skycloak_list_projects") {
			t.Fatalf("tools = %v, want Managed Keycloak only", names)
		}
		status, _, _ := postStatus(t, st.ts.URL, pickedToken(t, st, map[string]string{"platform": projectWorkspace}))
		if status != http.StatusBadGateway {
			t.Errorf("project only = %d, want 502", status)
		}
		st.dash.mu.Lock()
		st.dash.answers = otherManagedWorkspace
		st.dash.mu.Unlock()
		status, _, _ = postStatus(t, st.ts.URL, pickedToken(t, st, map[string]string{"managed_keycloak": otherManagedWorkspace}))
		if status != http.StatusOK {
			t.Errorf("matching answer = %d, want 200", status)
		}
		status, _, _ = postStatus(t, st.ts.URL, pickedToken(t, st, map[string]string{"managed_keycloak": projectWorkspace}))
		if status != http.StatusBadGateway {
			t.Errorf("Managed Keycloak only = %d, want 502", status)
		}
	})

	t.Run("second address", func(t *testing.T) {
		st := newSecondStack(t, true)
		st.api.set(func(a *fakeSecondAPI) { a.answers = otherProjectWorkspace })
		token := st.brokerToken(t, func(c jwt.MapClaims) { c["workspaces"] = map[string]string{"platform": projectWorkspace} })
		if status, _, _ := postStatus(t, st.ts.URL+secondPath, token); status != http.StatusBadGateway {
			t.Errorf("status = %d, want 502", status)
		}
	})

	t.Run("renewal", func(t *testing.T) {
		st := newModeStack(t, true)
		st.api.set(func(a *fakeSecondAPI) { a.keys = []string{"sk_plt_first", "sk_plt_other"} })
		_, session := signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, both))
		st.api.set(func(a *fakeSecondAPI) {
			a.answers, a.revoked = otherProjectWorkspace, map[string]bool{"sk_plt_first": true}
		})
		if ok, text := listProjects(t, session); ok {
			t.Fatalf("result = %q, want a failure", text)
		}
		if _, _, _, toolAuth := st.api.snapshot(); slices.Contains(toolAuth, "Bearer sk_plt_other") {
			t.Errorf("the key of another workspace was used: %v", toolAuth)
		}
	})
}

// A sign-in that never picks is refused when it carries the claim anyway.
func TestARealmTokenWithPicksIsRefused(t *testing.T) {
	st := newBrokerStack(t, writeSessionScopes)
	status, _, _ := postStatus(t, st.ts.URL, st.brokerToken(t, func(c jwt.MapClaims) { c["workspaces"] = "x" }))
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
}

func TestAMalformedPickIsRefused(t *testing.T) {
	st := newModeStack(t, true)
	token := st.brokerToken(t, func(c jwt.MapClaims) { c["sides"], c["workspaces"] = bothSides, []string{managedWorkspace} })
	status, _, _ := postStatus(t, st.ts.URL, token)
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	dashCalls, _, _ := st.dash.snapshot()
	if apiCalls, _, _, _ := st.api.snapshot(); dashCalls+apiCalls != 0 {
		t.Errorf("exchanges = %d and %d, want none", dashCalls, apiCalls)
	}
}

func TestWithoutPicksNothingSaysSignInAgain(t *testing.T) {
	st := newModeStack(t, true)
	_, session := signedInTools(t, st.ts.URL+"/mcp", sidesToken(t, st, bothSides...))
	if text := session.InitializeResult().Instructions; strings.Contains(text, "sign in to this server again") {
		t.Errorf("instructions = %q", text)
	}
	_, asked, _ := st.dash.snapshot()
	if _, _, queries, _ := st.api.snapshot(); !slices.Equal(asked, []string{""}) || !slices.Equal(queries, []string{""}) {
		t.Errorf("asked for %q and %q, want none named", asked, queries)
	}
}

// With broker mode off the sign-in covers Managed Keycloak only, picks or not.
func TestBrokerModeOffHonoursThePick(t *testing.T) {
	st := newModeStack(t, false)
	_, session := signedInTools(t, st.ts.URL+"/mcp", pickedToken(t, st, bothPicks(managedWorkspace, projectWorkspace)))
	if text := session.InitializeResult().Instructions; !strings.Contains(text, managedWorkspace) {
		t.Errorf("instructions = %q", text)
	}
	if _, asked, _ := st.dash.snapshot(); !slices.Equal(asked, []string{managedWorkspace}) {
		t.Errorf("asked for %q", asked)
	}
	for _, tt := range []struct{ address, pickSide, pick string }{
		{"/mcp?workspace=" + projectWorkspace, "managed_keycloak", managedWorkspace},
		{"/mcp", "platform", projectWorkspace},
	} {
		status, body, _ := postStatus(t, st.ts.URL+tt.address, pickedToken(t, st, map[string]string{tt.pickSide: tt.pick}))
		if status != http.StatusForbidden || !strings.Contains(body, "sign in again") {
			t.Errorf("%s: status = %d body = %q", tt.address, status, body)
		}
	}
}

func TestSecondPathHonoursThePick(t *testing.T) {
	st := newSecondStack(t, true)
	st.api.set(func(a *fakeSecondAPI) { a.keys = []string{"sk_plt_first", "sk_plt_second", "sk_plt_renewed"} })
	picked := func(workspace string) string {
		return st.brokerToken(t, func(c jwt.MapClaims) { c["workspaces"] = map[string]string{"platform": workspace} })
	}
	_, first := signedInTools(t, st.ts.URL+secondPath, picked(projectWorkspace))
	_, second := signedInTools(t, st.ts.URL+secondPath, picked(otherProjectWorkspace))
	if text := first.InitializeResult().Instructions; !strings.Contains(text, projectWorkspace) || !strings.Contains(text, "sign in to this server again") {
		t.Errorf("instructions = %q", text)
	}
	wantAll(t, "text", askWorkspace(t, first).text, "Skycloak Platform workspace", projectWorkspace, "chose it when signing in")
	st.api.set(func(a *fakeSecondAPI) { a.revoked = map[string]bool{"sk_plt_first": true} })
	for session, want := range map[*mcp.ClientSession]string{first: "sk_plt_renewed", second: "sk_plt_second"} {
		callOK(t, session, "skycloak_list_projects")
		if _, _, _, toolAuth := st.api.snapshot(); toolAuth[len(toolAuth)-1] != "Bearer "+want {
			t.Errorf("called with %q, want %s", toolAuth[len(toolAuth)-1], want)
		}
	}
	if _, _, queries, _ := st.api.snapshot(); !slices.Equal(queries, []string{projectWorkspace, otherProjectWorkspace, projectWorkspace}) {
		t.Errorf("exchanges asked for %q", queries)
	}

	for name, address := range map[string]string{
		"another workspace": secondPath + "?workspace=" + otherProjectWorkspace,
		"other side only":   secondPath,
	} {
		token := picked(projectWorkspace)
		if name == "other side only" {
			token = st.brokerToken(t, func(c jwt.MapClaims) { c["workspaces"] = map[string]string{"managed_keycloak": managedWorkspace} })
		}
		status, body, _ := postStatus(t, st.ts.URL+address, token)
		if status != http.StatusForbidden || !strings.Contains(body, "sign in again") {
			t.Errorf("%s: status = %d body = %q", name, status, body)
		}
	}
}
