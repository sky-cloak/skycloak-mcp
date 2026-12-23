package tools

import (
	"context"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// SettingsAPI is the part of the Platform client the project sign-in settings
// tools use.
type SettingsAPI interface {
	GetLinkOptions(ctx context.Context, projectID string) (platform.LinkOptions, error)
	SetLinkOptions(ctx context.Context, projectID string, passwordResetLink, passkeyRecoveryLink *bool) (platform.LinkOptions, error)
}

func registerPlatformSettings(s *mcp.Server, api SettingsAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_link_options",
		Description: "Read the two link options of a project's sign-in settings: password_reset_link (the sign-in page shows its Forgot password link) and passkey_recovery_link (it shows its passkey recovery link). Both are on by default. They hide the link only: the password reset and recovery pages still work at their addresses, so they are not a security setting.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get link options"},
	}, getLinkOptionsHandler(api))
	if allowWrites {
		addTool(s, &mcp.Tool{
			Name:        "skycloak_set_link_options",
			Description: "Show or hide the password reset and passkey recovery links on a project's sign-in page. Set password_reset_link, passkey_recovery_link or both; one you leave out keeps its value. The links also show only while their sign-in method is on. Hiding a link does not turn the feature off: the reset and recovery pages still work at their addresses. Every other sign-in setting stays as it is.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), IdempotentHint: true, Title: "Set link options"},
		}, setLinkOptionsHandler(api))
	}
}

func getLinkOptionsHandler(api SettingsAPI) mcp.ToolHandlerFor[ProjectInput, platform.LinkOptions] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, platform.LinkOptions, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.LinkOptions{}, nil
		}
		o, err := api.GetLinkOptions(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.LinkOptions{}, nil
		}
		return okResult(linkOptionsText(o)), o, nil
	}
}

// SetLinkOptionsInput is the input for skycloak_set_link_options. Each option
// is a pointer so that one left out keeps its value.
type SetLinkOptionsInput struct {
	ProjectID           string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	PasswordResetLink   *bool  `json:"password_reset_link,omitempty" jsonschema:"true to show the Forgot password link on the project's sign-in page, false to hide it; leave out to keep it"`
	PasskeyRecoveryLink *bool  `json:"passkey_recovery_link,omitempty" jsonschema:"true to show the passkey recovery link on the project's sign-in page, false to hide it; leave out to keep it"`
}

func setLinkOptionsHandler(api SettingsAPI) mcp.ToolHandlerFor[SetLinkOptionsInput, platform.LinkOptions] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SetLinkOptionsInput) (*mcp.CallToolResult, platform.LinkOptions, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.LinkOptions{}, nil
		case in.PasswordResetLink == nil && in.PasskeyRecoveryLink == nil:
			return errResult("Set password_reset_link, passkey_recovery_link or both."), platform.LinkOptions{}, nil
		}
		o, err := api.SetLinkOptions(ctx, in.ProjectID, in.PasswordResetLink, in.PasskeyRecoveryLink)
		if err != nil {
			return platformToolError(err), platform.LinkOptions{}, nil
		}
		return okResult("Updated the link options. " + linkOptionsText(o)), o, nil
	}
}

func linkOptionsText(o platform.LinkOptions) string {
	return "The project's sign-in page " + shownText(o.PasswordResetLink) + " its Forgot password link and " + shownText(o.PasskeyRecoveryLink) + " its passkey recovery link. A hidden link still works at its address."
}

func shownText(on bool) string {
	if on {
		return "shows"
	}
	return "hides"
}
