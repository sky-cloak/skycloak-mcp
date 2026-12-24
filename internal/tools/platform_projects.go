package tools

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

func registerPlatformProjects(s *mcp.Server, api PlatformAPI, allowWrites bool) {
	if allowWrites {
		addTool(s, &mcp.Tool{
			Name:        "skycloak_create_project",
			Description: "Create a project in one region, a code from skycloak_list_regions. The region cannot be changed later. The project gets its own permanent sign-in address, which is also its token issuer, and a default app. The result includes the address and issuer.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), Title: "Create project"},
		}, createProjectHandler(api))
	}
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_project",
		Description: "Get one project, including its sign-in address and token issuer, which an app needs to connect.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get project"},
	}, getProjectHandler(api))
}

// CreateProjectInput is the input of skycloak_create_project.
type CreateProjectInput struct {
	Name   string `json:"name" jsonschema:"the project's name for people, for example Production"`
	Region string `json:"region" jsonschema:"the region the project's users live in, a code from skycloak_list_regions. Permanent."`
}

// GetProjectInput is the input of skycloak_get_project.
type GetProjectInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID"`
}

func createProjectHandler(api PlatformAPI) mcp.ToolHandlerFor[CreateProjectInput, platform.Project] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CreateProjectInput) (*mcp.CallToolResult, platform.Project, error) {
		name := strings.TrimSpace(in.Name)
		if name == "" {
			return errResult("name is required."), platform.Project{}, nil
		}
		region := strings.ToLower(strings.TrimSpace(in.Region))
		regions, err := api.ListRegions(ctx)
		if err != nil {
			return platformToolError(err), platform.Project{}, nil
		}
		if len(regions) == 0 {
			return errResult("no regions are available to create a project in right now."), platform.Project{}, nil
		}
		if codes := regionCodes(regions); !slices.Contains(codes, region) {
			return errResult(fmt.Sprintf("region must be one of %s, got %q. skycloak_list_regions shows each with its data country.", strings.Join(codes, ", "), in.Region)), platform.Project{}, nil
		}
		p, err := api.CreateProject(ctx, name, region)
		if err != nil {
			return platformToolError(err), platform.Project{}, nil
		}
		return projectResult("Created project.", p), p, nil
	}
}

func getProjectHandler(api PlatformAPI) mcp.ToolHandlerFor[GetProjectInput, platform.Project] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in GetProjectInput) (*mcp.CallToolResult, platform.Project, error) {
		p, err := api.GetProject(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.Project{}, nil
		}
		return projectResult("Project.", p), p, nil
	}
}

func projectResult(head string, p platform.Project) *mcp.CallToolResult {
	var b strings.Builder
	b.WriteString(head)
	fmt.Fprintf(&b, "\n- name: %s", p.DisplayName)
	fmt.Fprintf(&b, "\n- region: %s", p.Region)
	for _, f := range [][2]string{{"id", p.ID}, {"state", p.State}, {"sign-in address", p.Address}} {
		if f[1] != "" {
			fmt.Fprintf(&b, "\n- %s: %s", f[0], f[1])
		}
	}
	// An app cannot connect without the issuer, so say so rather than drop the line.
	issuer := p.Issuer
	if issuer == "" {
		issuer = "missing, the project may still be starting; get it again shortly"
	}
	fmt.Fprintf(&b, "\n- issuer: %s", issuer)
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}
}
