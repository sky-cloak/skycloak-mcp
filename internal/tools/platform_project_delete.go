package tools

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// deleteRefusal is what a person is told when the API refuses a delete or a
// restore on permission. Only an Owner who ticked the box when connecting holds
// the permission, so the cure is the same for an admin, a viewer and an Owner
// who left the box unticked.
const deleteRefusal = "Not allowed: deleting and restoring projects is only for an Owner who ticked the box to delete and restore projects when connecting this server. An Owner must reconnect it and tick that box."

// DeleteProjectInput is the input of skycloak_delete_project.
type DeleteProjectInput struct {
	ProjectID string `json:"project_id" jsonschema:"the ID of the project to delete"`
	Confirm   string `json:"confirm" jsonschema:"the project's exact name (display name) or its slug (the first label of its sign-in address), typed as it is, to confirm the delete"`
}

// DeleteProjectOutput is the structured result of skycloak_delete_project.
type DeleteProjectOutput struct {
	ProjectID string `json:"project_id,omitempty" jsonschema:"the ID of the deleted project"`
	Name      string `json:"name,omitempty" jsonschema:"the name of the deleted project"`
	Deleted   bool   `json:"deleted" jsonschema:"true when the project was deleted"`
	RestoreBy string `json:"restore_by,omitempty" jsonschema:"the last moment the project can be restored, in RFC 3339 form"`
}

// RestoreProjectInput is the input of skycloak_restore_project.
type RestoreProjectInput struct {
	ProjectID string `json:"project_id" jsonschema:"the ID of the project to restore"`
}

func registerPlatformProjectDelete(s *mcp.Server, api PlatformAPI, allowWrites bool) {
	if !allowWrites {
		return
	}
	addTool(s, &mcp.Tool{
		Name:        "skycloak_delete_project",
		Description: "Delete a project: sign-in at its address stops at once. The project is kept for 7 days and can be brought back with skycloak_restore_project until then; after that it is purged for good. Only an Owner who ticked the box to delete and restore projects when connecting can use it. confirm must be the project's exact name or slug, or nothing is deleted. The result gives the restore deadline.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(true), Title: "Delete project"},
	}, deleteProjectHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_restore_project",
		Description: "Restore a project deleted less than 7 days ago, or one suspended for inactivity. It is active again with its apps, users, settings and address unchanged. Only an Owner who ticked the box to delete and restore projects when connecting can use it.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), IdempotentHint: true, Title: "Restore project"},
	}, restoreProjectHandler(api))
}

func deleteProjectHandler(api PlatformAPI) mcp.ToolHandlerFor[DeleteProjectInput, DeleteProjectOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in DeleteProjectInput) (*mcp.CallToolResult, DeleteProjectOutput, error) {
		if in.Confirm == "" {
			return errResult("Nothing was deleted: confirm is required. Set it to the project's exact name or slug to delete it."), DeleteProjectOutput{}, nil
		}
		p, err := api.GetProject(ctx, in.ProjectID)
		if err != nil {
			return platformDeleteError(err), DeleteProjectOutput{}, nil
		}
		if in.Confirm != p.DisplayName && in.Confirm != p.Name {
			return errResult("Nothing was deleted: confirm is not this project's exact name or slug. Ask the person for the name or slug and type it exactly."), DeleteProjectOutput{}, nil
		}
		d, err := api.DeleteProject(ctx, in.ProjectID)
		if err != nil {
			return platformDeleteError(err), DeleteProjectOutput{}, nil
		}
		out := DeleteProjectOutput{ProjectID: p.ID, Name: p.DisplayName, Deleted: true}
		text := fmt.Sprintf("Deleted project %s.", p.DisplayName)
		if !d.RestoreBy.IsZero() {
			out.RestoreBy = d.RestoreBy.UTC().Format(time.RFC3339)
			text += fmt.Sprintf(" It can be restored until %s with skycloak_restore_project; after that it is purged.", out.RestoreBy)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}}, out, nil
	}
}

func restoreProjectHandler(api PlatformAPI) mcp.ToolHandlerFor[RestoreProjectInput, platform.Project] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in RestoreProjectInput) (*mcp.CallToolResult, platform.Project, error) {
		p, err := api.RestoreProject(ctx, in.ProjectID)
		if err != nil {
			return platformDeleteError(err), platform.Project{}, nil
		}
		return projectResult("Restored project.", p), p, nil
	}
}

// platformDeleteError words the refusals specific to delete and restore, and
// leaves the rest to platformToolError.
func platformDeleteError(err error) *mcp.CallToolResult {
	if apiErr, ok := platform.AsAPIError(err); ok {
		switch apiErr.StatusCode {
		case 403:
			if !apiErr.SignIn {
				return errResult("Not allowed: the Platform API key does not have the projects:delete scope.")
			}
			if apiErr.Code == "forbidden" {
				return errResult(deleteRefusal)
			}
			// Any other sign-in 403 (a suspended workspace, for one) is not cured by
			// reconnecting, so it keeps its own message.
			return platformToolError(err)
		case 409:
			msg := strings.TrimSpace(apiErr.Message)
			if msg == "" {
				msg = "The project is not in a state that allows this: a project can be restored only within 7 days of its delete, and a protected project cannot be deleted."
			}
			return errResult("Conflict with the current state of the project. " + msg)
		}
	}
	return platformToolError(err)
}
