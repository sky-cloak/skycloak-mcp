package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// PlatformAPI is the subset of the Platform client the Platform tools depend
// on. It is an interface so handlers can be tested against a stub.
type PlatformAPI interface {
	BrokerAPI
	LookAPI
	SettingsAPI
	SessionsAPI
	MatchAPI
	ListRegions(ctx context.Context) ([]platform.Region, error)
	ListProjects(ctx context.Context) ([]platform.Project, error)
	CreateProject(ctx context.Context, displayName, region string) (platform.Project, error)
	GetProject(ctx context.Context, projectID string) (platform.Project, error)
	DeleteProject(ctx context.Context, projectID string) (platform.DeletedProject, error)
	RestoreProject(ctx context.Context, projectID string) (platform.Project, error)
	ListApps(ctx context.Context, projectID string) ([]platform.App, error)
	CreateApp(ctx context.Context, projectID, name, clientType string, redirectURIs, postLogoutURIs []string) (platform.CreatedApp, error)
	UpdateApp(ctx context.Context, projectID, appID string, redirectURIs, postLogoutURIs []string) (platform.App, error)
}

// RegisterPlatform adds the Platform tools. A nil api means the Platform API is
// not configured, and nothing is registered. Mutating tools need allowWrites,
// as in Register.
func RegisterPlatform(s *mcp.Server, api PlatformAPI, allowWrites bool, opts ...PlatformOption) {
	if api == nil {
		return
	}
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_projects",
		Description: "List the projects in the Platform workspace this server's Platform API key belongs to. A project is one isolated sign-in space with its own apps, users and settings, served at its own address in one region.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List projects"},
	}, listProjectsHandler(api))
	registerPlatformRegions(s, api)
	registerBrokerTools(s, api, allowWrites)
	registerPlatformProjects(s, api, allowWrites)
	registerPlatformProjectDelete(s, api, allowWrites)
	registerPlatformApps(s, api, allowWrites)
	registerPlatformSettings(s, api, allowWrites)
	registerPlatformSessions(s, api, allowWrites)
	var o platformOptions
	for _, opt := range opts {
		opt(&o)
	}
	registerPlatformLook(s, api, allowWrites, o.consoleURL)
	registerPlatformMatch(s, api)
	registerSignInPrompt(s, api)
}

// ListProjectsOutput is the structured project list.
type ListProjectsOutput struct {
	Projects []platform.Project `json:"projects"`
}

func listProjectsHandler(api PlatformAPI) mcp.ToolHandlerFor[NoInput, ListProjectsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ NoInput) (*mcp.CallToolResult, ListProjectsOutput, error) {
		projects, err := api.ListProjects(ctx)
		if err != nil {
			return platformToolError(err), ListProjectsOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d project(s).", len(projects))
		for _, p := range projects {
			fmt.Fprintf(&b, "\n- %s (%s), region %s", p.Name, p.DisplayName, p.Region)
			if p.State != "" {
				fmt.Fprintf(&b, ", %s", p.State)
			}
			if p.ID != "" {
				fmt.Fprintf(&b, ", id %s", p.ID)
			}
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, ListProjectsOutput{Projects: projects}, nil
	}
}

// platformToolError turns a Platform failure into a tool error result. A
// refusal keeps the API's status, code and message, with a hint for the
// statuses a caller can act on.
func platformToolError(err error) *mcp.CallToolResult {
	if errors.Is(err, platform.ErrConnectAgain) {
		return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: platform.ErrConnectAgain.Error()}}}
	}
	msg := err.Error()
	if apiErr, ok := platform.AsAPIError(err); ok {
		switch apiErr.StatusCode {
		case 401:
			msg = "Unauthorized, the Platform API key is invalid or revoked. " + msg
		case 403:
			if apiErr.SignIn && apiErr.Code == "forbidden" {
				msg = "Forbidden: an admin must do this. This sign-in's role in the workspace does not allow it; ask an Owner or Admin. " + msg
			} else {
				msg = "Forbidden, the Platform API key may not do this. " + msg
			}
		case 404:
			msg = "Not found. " + msg
		case 409:
			msg = "Conflict with the current state of the resource. " + msg
		case 429:
			msg = "Rate limited by the Platform API, wait and retry. " + msg
		}
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
