package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

// RevertRecipeInput is the input schema for skycloak_revert_recipe.
type RevertRecipeInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	Realm     string `json:"realm" jsonschema:"the realm name"`
	Recipe    string `json:"recipe" jsonschema:"passkeys or mfa (case-insensitive)"`
	Confirm   bool   `json:"confirm" jsonschema:"set true after the person confirms the revert"`
	Force     bool   `json:"force,omitempty" jsonschema:"overwrite edits or restore defaults only after the person approves the listed changes"`
}

func revertRecipeHandler(api API) mcp.ToolHandlerFor[RevertRecipeInput, skycloak.RevertRecipeResult] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in RevertRecipeInput) (*mcp.CallToolResult, skycloak.RevertRecipeResult, error) {
		var empty skycloak.RevertRecipeResult
		recipe := strings.ToLower(in.Recipe)
		if in.ClusterID == "" || in.Realm == "" || (recipe != "passkeys" && recipe != "mfa") {
			return toolError(errors.New("cluster_id, realm and recipe (passkeys or mfa) are required")), empty, nil
		}
		if !in.Confirm {
			return toolError(errors.New("reverting a recipe changes sign-in. Set confirm=true after the person agrees")), empty, nil
		}
		out, err := api.RevertRecipe(ctx, in.ClusterID, in.Realm, recipe, in.Force)
		if err != nil && out == nil {
			return toolError(err), empty, nil
		}
		msg := fmt.Sprintf("Reverted %s on realm %q.", recipe, in.Realm)
		if err != nil {
			msg = "Nothing was reverted. Show these changes to the person and ask again before retrying with force=true."
		}
		if out.UsingDefaults {
			msg += " These changes use defaults because saved settings are unavailable."
		}
		if len(out.Changes) > 0 {
			changes, e := json.Marshal(out.Changes)
			if e != nil {
				return toolError(e), empty, nil
			}
			msg += "\n" + string(changes)
		}
		return &mcp.CallToolResult{IsError: err != nil, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}, *out, nil
	}
}
