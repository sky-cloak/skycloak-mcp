package tools

import (
	"context"
	"fmt"
	"strings"
	"unicode"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Workspace is the workspace a session acts on and why it was picked. The
// zero value means the session has not told us: an API key names no workspace
// we can read back, and an older server does not report one.
type Workspace struct {
	ID     string `json:"workspace_id,omitempty" jsonschema:"the workspace ID the session acts on"`
	Name   string `json:"workspace_name,omitempty" jsonschema:"the workspace name"`
	Reason string `json:"pick_reason,omitempty" jsonschema:"why it was picked: requested, only_membership, owned, oldest_membership or picked_at_sign_in"`
}

// ReasonPickedAtSignIn marks a workspace the person picked when signing in,
// which the connection is limited to.
const ReasonPickedAtSignIn = "picked_at_sign_in"

// maxWorkspaceFieldRunes caps how much of a workspace name, ID or reason is
// passed on to the assistant. A longer value is cut and ends in an ellipsis.
const (
	maxWorkspaceFieldRunes = 80
	cutMarker              = "..."
)

// clean makes a value that someone else chose safe to place in text the
// assistant treats as the server's own: control characters, newlines and other
// invisible separators are dropped, whitespace runs collapse, and the result is
// cut to a fixed length.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxWorkspaceFieldRunes {
		s = strings.TrimSpace(string(r[:maxWorkspaceFieldRunes-len(cutMarker)])) + cutMarker
	}
	return s
}

// sanitized returns w with every field cleaned.
func (w Workspace) sanitized() Workspace {
	return Workspace{ID: clean(w.ID), Name: clean(w.Name), Reason: clean(w.Reason)}
}

// Known reports whether there is anything to tell the assistant.
func (w Workspace) Known() bool {
	return w.ID != "" || w.Name != ""
}

// reasonText spells a pick reason out for a person. An unrecognised value is
// passed through quoted, so a reason a newer server adds still shows up and
// reads as a value.
func reasonText(reason string) string {
	switch reason {
	case ReasonPickedAtSignIn:
		return "the person chose it when signing in"
	case "requested", "named":
		return "it was named in the connection URL"
	case "only_membership", "only_workspace":
		return "it is the only workspace this account belongs to"
	case "owned":
		return "this account owns it and no workspace was named"
	case "oldest_membership":
		return "no workspace was named and this is the one this account joined first"
	case "":
		return ""
	default:
		return fmt.Sprintf("%q", reason)
	}
}

// label names the workspace with its name quoted, so the name reads as a value
// and not as part of the sentence around it. w must be sanitized.
func (w Workspace) label() string {
	switch {
	case w.Name != "" && w.ID != "":
		return fmt.Sprintf("%q (%s)", w.Name, w.ID)
	case w.Name != "":
		return fmt.Sprintf("%q", w.Name)
	default:
		return w.ID
	}
}

// Instructions is the text a server hands a client when it connects, naming the
// workspace the session acts on. It is empty when the workspace is not known.
func (w Workspace) Instructions() string { return w.instructions("Every tool call") + w.switchText() }

// switchText says how to change a picked workspace.
func (w Workspace) switchText() string {
	if w.Reason != ReasonPickedAtSignIn {
		return ""
	}
	return " To switch to another workspace, sign in to this server again."
}

func (w Workspace) instructions(calls string) string {
	w = w.sanitized()
	if !w.Known() {
		return ""
	}
	text := "This session acts on the Skycloak workspace " + w.label() + "."
	if r := reasonText(w.Reason); r != "" {
		text += " It was picked because " + r + "."
	}
	text += " " + calls + " reads and changes that workspace only. Call skycloak_get_workspace to check it again, and tell the user which workspace you are acting on before making a change."
	return text
}

// RegisterWorkspace adds skycloak_get_workspace for a session with one Managed
// Keycloak workspace.
func RegisterWorkspace(s *mcp.Server, w Workspace) { RegisterWorkspaces(s, w, PlatformWorkspace{}) }

// sessionWorkspaces is the answer of a session with a project workspace. The
// top level stays the Managed Keycloak one, empty when there is none.
type sessionWorkspaces struct {
	Workspace
	Project *projectWorkspace `json:"project_workspace,omitempty" jsonschema:"the Skycloak Platform workspace the project tools act on"`
}

// projectWorkspace is Workspace with the project product's reasons in its schema.
type projectWorkspace struct {
	ID     string `json:"workspace_id,omitempty" jsonschema:"the workspace ID the project tools act on"`
	Name   string `json:"workspace_name,omitempty" jsonschema:"the workspace name"`
	Reason string `json:"pick_reason,omitempty" jsonschema:"why it was picked: requested, named, only_membership, only_workspace, owned, oldest_membership or picked_at_sign_in"`
}

const (
	projectToolsText = "The project tools (projects, apps, sign-in providers, sessions and looks)"
	allReasons       = "requested, named, only_membership, only_workspace, owned, oldest_membership or picked_at_sign_in"
	pendingText      = "This account also has Skycloak Platform projects, but no Skycloak Platform workspace has been picked, so the project tools are missing from this session."
)

// howToSwitch says how to act on another workspace than these.
func howToSwitch(ws ...Workspace) string {
	for _, w := range ws {
		if w.Reason == ReasonPickedAtSignIn {
			return "sign in to this server again."
		}
	}
	return "reconnect with ?workspace=<id> on the server URL."
}

// answer is one workspace as get_workspace words it. w must be sanitized.
func (w Workspace) answer(kind string) string {
	text := kind + ": " + w.label()
	if r := reasonText(w.Reason); r != "" {
		text += ". Picked because " + r
	}
	return text
}

// RegisterWorkspaces adds skycloak_get_workspace, naming the Managed Keycloak
// workspace, the project one of p, or both. It needs no scope, because the
// answer is what the session was connected with rather than anything read from
// the API, and nothing is registered when neither is known.
func RegisterWorkspaces(s *mcp.Server, managed Workspace, p PlatformWorkspace) {
	managed, project := managed.sanitized(), p.Current.sanitized()
	tool := func(description string) *mcp.Tool {
		return &mcp.Tool{
			Name:        "skycloak_get_workspace",
			Description: description,
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get workspace"},
		}
	}
	switch {
	case project.Known():
		info := projectWorkspace(project)
		out := sessionWorkspaces{Workspace: managed, Project: &info}
		text := project.answer("Skycloak Platform workspace") + ". The project tools act on it."
		description := "Get the Skycloak Platform workspace this session acts on: its name, its ID and why it was picked (" + allReasons + "). " +
			projectToolsText + " read and change the workspace " + project.label() + " only. To act on another one, " + howToSwitch(project)
		if managed.Known() {
			text = managed.answer("Managed Keycloak workspace") + ". Every tool but the project tools acts on it.\n" + text
			description = "Get the two workspaces this session acts on, one per product: the name and ID of each and why it was picked (" + allReasons + "). " +
				projectToolsText + " act on the Skycloak Platform workspace " + project.label() + ". Every other tool acts on the Managed Keycloak workspace " + managed.label() + ". To change one, " + howToSwitch(managed, project)
		}
		if p.ManagedUnreachable {
			text += "\n" + managedUnreachableText
			description += " " + managedUnreachableText
		}
		addTool(s, tool(description), func(context.Context, *mcp.CallToolRequest, NoInput) (*mcp.CallToolResult, sessionWorkspaces, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, out, nil
		})
	case !managed.Known():
	case len(p.Choices) > 0 || p.ProjectUnreachable:
		// Why the project tools are missing, and what the text adds to it.
		why, inText, inDescription := pendingText, " Call skycloak_list_project_workspaces to see the choices.", " skycloak_list_project_workspaces lists the choices."
		if p.ProjectUnreachable {
			why, inText, inDescription = projectUnreachableText, "", ""
		}
		text := managed.answer("Managed Keycloak workspace") + ".\n" + why + inText
		description := "Get the Managed Keycloak workspace this session acts on: its name, its ID and why it was picked (" + allReasons + "). " +
			why + inDescription + " The Managed Keycloak tools read and change this workspace only. To act on another one, " + howToSwitch(managed)
		addTool(s, tool(description), func(context.Context, *mcp.CallToolRequest, NoInput) (*mcp.CallToolResult, Workspace, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, managed, nil
		})
	default:
		reasons := "requested, only_membership, owned or oldest_membership"
		if managed.Reason == ReasonPickedAtSignIn {
			reasons = ReasonPickedAtSignIn
		}
		addTool(s, tool("Get the workspace this session acts on: its name, its ID and why it was picked ("+reasons+"). Every other tool reads and changes this workspace only. To act on another one, "+howToSwitch(managed)), getWorkspaceHandler(managed))
	}
}

func getWorkspaceHandler(w Workspace) mcp.ToolHandlerFor[NoInput, Workspace] {
	w = w.sanitized()
	return func(context.Context, *mcp.CallToolRequest, NoInput) (*mcp.CallToolResult, Workspace, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: w.answer("Workspace")}}}, w, nil
	}
}
