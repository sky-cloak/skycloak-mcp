package tools

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// APIKeysAPI is the part of the Platform client the API key tools use.
type APIKeysAPI interface {
	CreateAPIKey(ctx context.Context, in platform.NewAPIKey) (platform.CreatedKey, error)
}

func registerPlatformAPIKeys(s *mcp.Server, api APIKeysAPI, allowWrites bool) {
	if !allowWrites {
		return
	}
	addTool(s, &mcp.Tool{
		Name:        "skycloak_create_api_key",
		Description: "Create an API key for the Platform workspace, from a name and a list of scopes, optionally limited to one project or expiring. The scopes are: " + strings.Join(platform.KeyScopes(), ", ") + ". The scopes projects:delete, signing_keys:rotate and api_keys:write are given only by an Owner. A new key cannot hold a scope or reach a project that the key making it lacks. When the key making it expires, as a sign-in's key does, the new key needs an expires_at no later than that. The key's secret is returned once and is not shown again, so store it now.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), Title: "Create API key"},
	}, createAPIKeyHandler(api))
}

// CreateAPIKeyInput is the input of skycloak_create_api_key.
type CreateAPIKeyInput struct {
	Name      string   `json:"name" jsonschema:"what the key is for, for example CI deploys"`
	Scopes    []string `json:"scopes" jsonschema:"the scopes the key gets, for example apps:read; the tool's description lists them all"`
	ProjectID string   `json:"project_id,omitempty" jsonschema:"the one project the key may act on, as shown by skycloak_list_projects; leave out to cover the whole workspace"`
	ExpiresAt string   `json:"expires_at,omitempty" jsonschema:"when the key stops working, as an RFC 3339 time such as 2027-01-31T00:00:00Z; leave out for a key that does not expire"`
}

// CreateAPIKeyOutput is the new key. The secret is in it once.
type CreateAPIKeyOutput struct {
	platform.CreatedKey
	Note string `json:"note" jsonschema:"what to do with the secret"`
}

func createAPIKeyHandler(api APIKeysAPI) mcp.ToolHandlerFor[CreateAPIKeyInput, CreateAPIKeyOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CreateAPIKeyInput) (*mcp.CallToolResult, CreateAPIKeyOutput, error) {
		req := platform.NewAPIKey{Name: strings.TrimSpace(in.Name), ProjectID: strings.TrimSpace(in.ProjectID)}
		for _, s := range in.Scopes {
			if s = strings.TrimSpace(s); s != "" {
				req.Scopes = append(req.Scopes, s)
			}
		}
		switch {
		case req.Name == "":
			return errResult("name is required."), CreateAPIKeyOutput{}, nil
		case len(req.Scopes) == 0:
			return errResult("Give at least one scope."), CreateAPIKeyOutput{}, nil
		}
		if v := strings.TrimSpace(in.ExpiresAt); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return errResult("expires_at must be an RFC 3339 time, such as 2027-01-31T00:00:00Z."), CreateAPIKeyOutput{}, nil
			}
			req.ExpiresAt = &t
		}
		k, err := api.CreateAPIKey(ctx, req)
		if err != nil {
			return createKeyError(err), CreateAPIKeyOutput{}, nil
		}
		out := CreateAPIKeyOutput{CreatedKey: k, Note: "The secret is shown only now and is not shown again. Store it before you go on."}
		var b strings.Builder
		fmt.Fprintf(&b, "Created API key.\n- name: %s", k.Name)
		for _, f := range [][2]string{{"id", k.ID}, {"prefix", k.Prefix}, {"project_id", k.ProjectID}, {"expires_at", k.ExpiresAt}} {
			if f[1] != "" {
				fmt.Fprintf(&b, "\n- %s: %s", f[0], f[1])
			}
		}
		fmt.Fprintf(&b, "\n- scopes: %s\n- secret: %s\n%s", strings.Join(k.Scopes, ", "), k.Secret, out.Note)
		return okResult(b.String()), out, nil
	}
}

// createKeyError is platformToolError, except that a sign-in refused here is
// not sent to an Admin, who cannot create a key either.
func createKeyError(err error) *mcp.CallToolResult {
	if apiErr, ok := platform.AsAPIError(err); ok && apiErr.StatusCode == 403 && apiErr.SignIn && apiErr.Code == "forbidden" {
		return errResult("Forbidden: only an Owner can create an API key. An Owner is also refused a key that outlives or out-reaches the sign-in's own key, so check expires_at, project_id and scopes. " + err.Error())
	}
	return platformToolError(err)
}
