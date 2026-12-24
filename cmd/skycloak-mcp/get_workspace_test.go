package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

type workspaceAnswer struct {
	description, text string
	out               map[string]any
}

func askWorkspace(t *testing.T, session *mcp.ClientSession) workspaceAnswer {
	t.Helper()
	var a workspaceAnswer
	for tool, err := range session.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if tool.Name == "skycloak_get_workspace" {
			a.description = tool.Description
		}
	}
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "skycloak_get_workspace"})
	if err != nil || res.IsError {
		t.Fatalf("res = %+v, err = %v", res, err)
	}
	a.text = res.Content[0].(*mcp.TextContent).Text
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &a.out); err != nil {
		t.Fatal(err)
	}
	return a
}

func wantAll(t *testing.T, what, got string, wants ...string) {
	t.Helper()
	for _, want := range wants {
		if !strings.Contains(got, want) {
			t.Errorf("%s lacks %q: %s", what, want, got)
		}
	}
}

func TestGetWorkspaceOnAManagedOnlyConnection(t *testing.T) {
	st := newModeStack(t, true)
	_, session := signedInTools(t, st.ts.URL+"/mcp", singlePick(t, st, "managed_keycloak", managedWorkspace))
	got := askWorkspace(t, session)

	wantAll(t, "text", got.text, managedWorkspace)
	wantAll(t, "instructions", session.InitializeResult().Instructions, managedWorkspace)
	wantAll(t, "description", got.description, "workspace this session acts on")
	if got.out["workspace_id"] != managedWorkspace || got.out["pick_reason"] != tools.ReasonPickedAtSignIn {
		t.Errorf("out = %v", got.out)
	}
	if _, ok := got.out["project_workspace"]; ok {
		t.Errorf("unexpected project_workspace = %v", got.out["project_workspace"])
	}
}

func TestGetWorkspaceOnAProjectOnlyConnection(t *testing.T) {
	st := newModeStack(t, true)
	_, session := signedInTools(t, st.ts.URL+"/mcp", sidesToken(t, st, "platform"))
	got := askWorkspace(t, session)
	wantAll(t, "text", got.text, "Skycloak Platform workspace")
	wantAll(t, "description", got.description, "Skycloak Platform workspace", "project tools")
	project, _ := got.out["project_workspace"].(map[string]any)
	if project["workspace_id"] == nil || got.out["workspace_id"] != nil {
		t.Errorf("out = %v", got.out)
	}
}

// The tool answers from the grant, so two grants that differ only in why the
// project workspace was picked must not share a server.
func TestGrantsWithAnotherProjectPickReasonAreSeparate(t *testing.T) {
	g := grant{apiKey: "k", projectKey: "p"}
	g.platformWorkspace.Current = tools.Workspace{ID: "ws", Name: "Acme", Reason: "owned"}
	other := g
	other.platformWorkspace.Current.Reason = "requested"
	if g.fingerprint() == other.fingerprint() {
		t.Fatal("same fingerprint")
	}
}
