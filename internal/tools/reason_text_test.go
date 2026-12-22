package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// The two products name the same reasons differently.
func TestReasonsReadTheSameForBothProducts(t *testing.T) {
	for project, managed := range map[string]string{"only_workspace": "only_membership", "named": "requested"} {
		if got, want := reasonText(project), reasonText(managed); got != want {
			t.Errorf("%s reads %q, want %q", project, got, want)
		}
	}
}

func TestProjectWorkspaceSchemaListsItsOwnReasons(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterWorkspaces(s, Workspace{ID: "ws-1"}, PlatformWorkspace{Current: Workspace{ID: "ws-2"}})
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(t.Context(), st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(list.Tools[0].OutputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]struct {
			Properties map[string]struct{ Description string }
		}
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	got := schema.Properties["project_workspace"].Properties["pick_reason"].Description
	for _, want := range []string{"named", "only_workspace"} {
		if !strings.Contains(got, want) {
			t.Errorf("description lacks %q: %s", want, got)
		}
	}
}
