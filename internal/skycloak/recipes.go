package skycloak

import (
	"context"
	"fmt"
	"net/http"
	"strconv"

	"github.com/sky-cloak/skycloak-mcp/internal/apiclient"
)

// RecipeSettingChange pairs a current realm setting with the value to restore.
type RecipeSettingChange = apiclient.RecipeSettingChange

// RevertRecipeResult includes the proposed changes even when the API refuses to apply them.
type RevertRecipeResult struct {
	Reverted          bool                  `json:"reverted"`
	Changes           []RecipeSettingChange `json:"changes,omitempty"`
	UsingDefaults     bool                  `json:"using_defaults"`
	BrandingReapplied bool                  `json:"branding_reapplied"`
}

// RevertRecipe restores the settings saved when the recipe was applied.
func (c *Client) RevertRecipe(ctx context.Context, clusterID, realm, recipe string, force bool) (*RevertRecipeResult, error) {
	body := apiclient.RevertRecipeRequest{}
	if force {
		body.Force = &force
	}
	name := apiclient.RealmName(realm)
	switch recipe {
	case "mfa":
		resp, err := c.gen.RevertMFARecipeWithResponse(ctx, cid(clusterID), name, nil, body)
		if err != nil {
			return nil, err
		}
		return recipeResult(resp.HTTPResponse, resp.Body, resp.JSON200, resp.ApplicationproblemJSON409)
	case "passkeys":
		resp, err := c.gen.RevertPasskeysRecipeWithResponse(ctx, cid(clusterID), name, nil, body)
		if err != nil {
			return nil, err
		}
		return recipeResult(resp.HTTPResponse, resp.Body, resp.JSON200, resp.ApplicationproblemJSON409)
	default:
		return nil, fmt.Errorf("recipe must be passkeys or mfa")
	}
}

func recipeResult(resp *http.Response, body []byte, result *apiclient.RevertRecipeResult, conflict *apiclient.RevertRecipeConflict) (*RevertRecipeResult, error) {
	if result != nil {
		return &RevertRecipeResult{Reverted: true, Changes: result.Changes, UsingDefaults: result.UsingDefaults, BrandingReapplied: result.BrandingReapplied}, nil
	}
	err := statusError(resp, body)
	if conflict != nil {
		switch conflict.Code {
		case "revert_would_overwrite":
			if conflict.Changes != nil && len(*conflict.Changes) > 0 {
				return &RevertRecipeResult{Changes: *conflict.Changes, UsingDefaults: conflict.UsingDefaults != nil && *conflict.UsingDefaults}, err
			}
		case "cluster_updating":
			if seconds, e := strconv.Atoi(resp.Header.Get("Retry-After")); e == nil && seconds >= 0 {
				err = fmt.Errorf("%w. Retry in %d seconds without changing force", err, seconds)
			}
		}
	}
	return nil, err
}
