package tools

import (
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// A Managed Keycloak session is told exactly what it was told before two
// products were supported.
func TestOneWorkspaceToolIsUnchanged(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterWorkspace(s, Workspace{ID: "ws-1", Name: "Acme", Reason: "owned"})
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
	const want = "Get the workspace this session acts on: its name, its ID and why it was picked (requested, only_membership, owned or oldest_membership). Every other tool reads and changes this workspace only. To act on another one, reconnect with ?workspace=<id> on the server URL."
	if len(list.Tools) != 1 || list.Tools[0].Description != want {
		t.Fatalf("tools = %+v", list.Tools)
	}
	schema, err := json.Marshal(list.Tools[0].OutputSchema)
	if err != nil {
		t.Fatal(err)
	}
	const wantSchema = `{"properties":{"pick_reason":{"description":"why it was picked: requested, only_membership, owned, oldest_membership or picked_at_sign_in","type":"string"},"workspace_id":{"description":"the workspace ID the session acts on","type":"string"},"workspace_name":{"description":"the workspace name","type":"string"}},"type":"object"}`
	if string(schema) != wantSchema {
		t.Fatalf("output schema = %s", schema)
	}
}
