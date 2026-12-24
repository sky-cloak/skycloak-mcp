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
	// ReplacesNamed is true when the address already names a Managed Keycloak
	// workspace, which picking one of Choices takes the place of.
	ReplacesNamed bool
	// ProjectUnreachable and ManagedUnreachable mark a product picked at
	// sign-in that did not answer this time, so its tools are missing.
	ProjectUnreachable bool
	ManagedUnreachable bool
}

const (
	projectUnreachableText = "A Skycloak Platform workspace was also picked at sign-in. It could not be reached just now, so the project tools are missing from this session. This is temporary: reconnect this server in a moment. Do not tell the user there are no projects."
	managedUnreachableText = "A Managed Keycloak workspace was also picked at sign-in. It could not be reached just now, so the Managed Keycloak tools are missing from this session. This is temporary: reconnect this server in a moment. Do not tell the user there are no clusters or realms."
)

// Beside is the connect instructions of a session that acts on the Managed
// Keycloak workspace managed.
func (p PlatformWorkspace) Beside(managed Workspace) string {
	project, mk := p.Current.sanitized(), managed.sanitized()
	if len(p.Choices) == 0 && !project.Known() && !p.ProjectUnreachable {
		return managed.Instructions()
	}
	if len(p.Choices) == 0 && project.Known() && mk.Known() {
		text := "This session acts on two Skycloak workspaces, one per product. Managed Keycloak tool calls read and change the Managed Keycloak workspace " + mk.label() + "."
		if r := reasonText(mk.Reason); r != "" {
			text += " It was picked because " + r + "."
		}
		text += " The project tools read and change the Skycloak Platform workspace " + project.label() + ". Call skycloak_get_workspace to check them again, and tell the user which workspace you are acting on before making a change."
		if mk.Reason == ReasonPickedAtSignIn || project.Reason == ReasonPickedAtSignIn {
			text += " To switch to another workspace, sign in to this server again."
		}
		return text
	}
	return strings.TrimSpace(managed.instructions("Every Managed Keycloak tool call") + "\n\n" + p.Instructions())
}

// Instructions is the text added to the connect instructions.
func (p PlatformWorkspace) Instructions() string {
	if p.ProjectUnreachable {
		return projectUnreachableText
	}
	if len(p.Choices) > 0 {
		return "This account also has Skycloak Platform projects, but it belongs to several Platform workspaces and none was picked, so the project tools are missing from this session. " +
			"When the user asks about projects, apps or Platform sign-in, do not say there are none: tell them to pick a workspace. " + p.pickText()
	}
	if w := p.Current.sanitized(); w.Known() {
		text := "The project and app tools act on the Skycloak Platform workspace " + w.label() + ", which is separate from any Managed Keycloak workspace." + w.switchText()
		if p.ManagedUnreachable {
			text += "\n\n" + managedUnreachableText
		}
		return text
	}
	if p.ManagedUnreachable {
		return managedUnreachableText
	}
	return ""
}

// pickText tells a person how to pick, and from what.
func (p PlatformWorkspace) pickText() string {
	labels := make([]string, 0, len(p.Choices))
	for _, c := range p.Choices {
		labels = append(labels, c.sanitized().label())
	}
	text := "To pick one, add ?workspace=<id> to this server's address and connect again. Platform workspaces: " + strings.Join(labels, ", ") + "."
	if p.ReplacesNamed {
		text += " It takes the place of the Managed Keycloak workspace the address names now, so the Managed Keycloak tools then act on this account's default workspace, or need a connection of their own to keep acting on this one."
	}
	return text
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
