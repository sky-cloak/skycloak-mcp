package tools

import (
	"context"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// PlatformWorkspace says which Platform workspace a session holding both
// products acts on, or that one still has to be picked. The zero value means
// there is nothing to say.
type PlatformWorkspace struct {
	// Current is the workspace the project tools act on.
	Current Workspace
	// Choices are the workspaces to pick from. When there are any, the session
	// has no project tools.
	Choices []Workspace
}

// Instructions is the text added to the connect instructions.
func (p PlatformWorkspace) Instructions() string {
	if len(p.Choices) > 0 {
		return "This account also has Skycloak Platform projects, but it belongs to several Platform workspaces and none was picked, so the project tools are missing from this session. " +
			"When the user asks about projects, apps or Platform sign-in, do not say there are none: tell them to pick a workspace. " + p.pickText()
	}
	if w := p.Current.sanitized(); w.Known() {
		return "The project and app tools act on the Skycloak Platform workspace " + w.label() + " instead. It is separate from the workspace the other tools act on."
	}
	return ""
}

// pickText tells a person how to pick, and from what.
func (p PlatformWorkspace) pickText() string {
	labels := make([]string, 0, len(p.Choices))
	for _, c := range p.Choices {
		labels = append(labels, c.sanitized().label())
	}
	return "To pick one, add ?workspace=<id> to this server's address and connect again. Platform workspaces: " + strings.Join(labels, ", ") + "."
}

// PlatformWorkspaces is the answer of skycloak_list_project_workspaces.
type PlatformWorkspaces struct {
	Workspaces []Workspace `json:"workspaces" jsonschema:"the Platform workspaces this account belongs to"`
}

// RegisterPlatformWorkspaces adds skycloak_list_project_workspaces to a session
// that has no project tools because a workspace has to be picked first.
func RegisterPlatformWorkspaces(s *mcp.Server, p PlatformWorkspace) {
	if len(p.Choices) == 0 {
		return
	}
	out := PlatformWorkspaces{}
	for _, c := range p.Choices {
		out.Workspaces = append(out.Workspaces, c.sanitized())
	}
	text := "The project tools need a Platform workspace. " + p.pickText()
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_project_workspaces",
		Description: "List the Skycloak Platform workspaces this account belongs to. Call this when the user asks about their projects, apps or Platform sign-in: those tools are missing until one of these workspaces is picked by adding ?workspace=<id> to the server address and connecting again.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List Platform workspaces"},
	}, func(context.Context, *mcp.CallToolRequest, NoInput) (*mcp.CallToolResult, PlatformWorkspaces, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, out, nil
	})
}
