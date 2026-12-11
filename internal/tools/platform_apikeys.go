package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// APIKeysAPI is the part of the Platform client the API key tools use.
type APIKeysAPI interface {
	ListKeyTemplates(ctx context.Context) ([]platform.KeyTemplate, error)
	CreateAPIKey(ctx context.Context, name, template string, scopes []string) (platform.CreatedKey, error)
}

func registerPlatformAPIKeys(s *mcp.Server, api APIKeysAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_api_key_templates",
		Description: "List the templates an API key can be made from, each with its id, name, what it is for and the scopes it gives. The list comes from the Platform API. Only an Owner can read it: a call made with an API key is refused with 403, because no API key may read the scope list, so use sign-in as an Owner, or give scopes to skycloak_create_api_key instead.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List API key templates"},
	}, listKeyTemplatesHandler(api))
	if allowWrites {
		addTool(s, &mcp.Tool{
			Name:        "skycloak_create_api_key",
			Description: "Create an API key for the Platform workspace, with a name and either a template (an id or name from skycloak_list_api_key_templates) or a list of scopes, never both. A template only fills in the scopes: the key keeps a plain list of them. Giving a template reads the API's template list, which only an Owner can read, so with an API key the call is refused with 403; give scopes then. The scopes projects:delete, signing_keys:rotate and api_keys:write are given only by an Owner, and no template holds them. The key's secret is returned once and is not shown again, so store it now.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), Title: "Create API key"},
		}, createAPIKeyHandler(api))
	}
}

// ListKeyTemplatesOutput is the structured template list.
type ListKeyTemplatesOutput struct {
	Templates []platform.KeyTemplate `json:"templates"`
}

func listKeyTemplatesHandler(api APIKeysAPI) mcp.ToolHandlerFor[NoInput, ListKeyTemplatesOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ NoInput) (*mcp.CallToolResult, ListKeyTemplatesOutput, error) {
		templates, err := api.ListKeyTemplates(ctx)
		if err != nil {
			return platformToolError(err), ListKeyTemplatesOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d template(s).", len(templates))
		for _, t := range templates {
			fmt.Fprintf(&b, "\n- %s (%s): %s Scopes: %s.", t.ID, t.Name, t.Description, strings.Join(t.Scopes, ", "))
		}
		return okResult(b.String()), ListKeyTemplatesOutput{Templates: templates}, nil
	}
}

// CreateAPIKeyInput is the input of skycloak_create_api_key.
type CreateAPIKeyInput struct {
	Name     string   `json:"name" jsonschema:"what the key is for, for example CI deploys"`
	Template string   `json:"template,omitempty" jsonschema:"the id or name of a template, as listed by skycloak_list_api_key_templates; give this or scopes, not both"`
	Scopes   []string `json:"scopes,omitempty" jsonschema:"the scopes the key gets, for example apps:read; give this or template, not both"`
}

// CreateAPIKeyOutput is the new key. The secret is in it once.
type CreateAPIKeyOutput struct {
	platform.CreatedKey
	Note string `json:"note" jsonschema:"what to do with the secret"`
}

func createAPIKeyHandler(api APIKeysAPI) mcp.ToolHandlerFor[CreateAPIKeyInput, CreateAPIKeyOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CreateAPIKeyInput) (*mcp.CallToolResult, CreateAPIKeyOutput, error) {
		name := strings.TrimSpace(in.Name)
		template := strings.TrimSpace(in.Template)
		scopes := in.Scopes[:0:0]
		for _, s := range in.Scopes {
			if s = strings.TrimSpace(s); s != "" {
				scopes = append(scopes, s)
			}
		}
		switch {
		case name == "":
			return errResult("name is required."), CreateAPIKeyOutput{}, nil
		case template != "" && len(scopes) > 0:
			return errResult("Give either template or scopes, not both."), CreateAPIKeyOutput{}, nil
		case template == "" && len(scopes) == 0:
			return errResult("Give a template (see skycloak_list_api_key_templates) or scopes."), CreateAPIKeyOutput{}, nil
		}
		k, err := api.CreateAPIKey(ctx, name, template, scopes)
		if err != nil {
			return platformToolError(err), CreateAPIKeyOutput{}, nil
		}
		out := CreateAPIKeyOutput{CreatedKey: k, Note: "The secret is shown only now and is not shown again. Store it before you go on."}
		var b strings.Builder
		fmt.Fprintf(&b, "Created API key.\n- name: %s", k.Name)
		for _, f := range [][2]string{{"id", k.ID}, {"prefix", k.Prefix}} {
			if f[1] != "" {
				fmt.Fprintf(&b, "\n- %s: %s", f[0], f[1])
			}
		}
		fmt.Fprintf(&b, "\n- scopes: %s\n- secret: %s\n%s", strings.Join(k.Scopes, ", "), k.Secret, out.Note)
		return okResult(b.String()), out, nil
	}
}
