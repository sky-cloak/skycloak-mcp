package platform

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// NewAPIKey is what a new API key is made from.
type NewAPIKey struct {
	Name   string
	Scopes []string
	// ProjectID limits the key to one project; empty covers the whole workspace.
	ProjectID string
	// ExpiresAt is when the key stops working; nil means it never does.
	ExpiresAt *time.Time
}

// CreatedKey is a new API key. Its secret is answered once and cannot be read
// again.
type CreatedKey struct {
	ID        string   `json:"id,omitempty" jsonschema:"the API key ID"`
	Name      string   `json:"name" jsonschema:"what the key is for"`
	Prefix    string   `json:"prefix,omitempty" jsonschema:"the first characters of the secret, to tell keys apart"`
	Scopes    []string `json:"scopes" jsonschema:"what the key may do"`
	ProjectID string   `json:"project_id,omitempty" jsonschema:"the one project the key may act on; absent when it covers the whole workspace"`
	ExpiresAt string   `json:"expires_at,omitempty" jsonschema:"when the key stops working; absent when it never expires"`
	Secret    string   `json:"secret" jsonschema:"the key's secret, shown only now"`
}

// KeyTemplate is a named set of scopes the API offers for a new key.
type KeyTemplate struct {
	ID          string   `json:"id" jsonschema:"the template's ID"`
	Name        string   `json:"name" jsonschema:"the template's name"`
	Description string   `json:"description" jsonschema:"what a key made from it is for"`
	Scopes      []string `json:"scopes" jsonschema:"the scopes the template gives a key"`
}

// KeyTemplates returns the API's key templates, in the order it offers them.
func (c *Client) KeyTemplates(ctx context.Context) ([]KeyTemplate, error) {
	ws, err := c.workspace(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := c.gen.ApiKeyScopesListWithResponse(ctx, ws)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, c.statusError(resp.HTTPResponse, resp.Body)
	}
	out := make([]KeyTemplate, 0, len(resp.JSON200.Templates))
	for _, t := range resp.JSON200.Templates {
		out = append(out, KeyTemplate{ID: t.Id, Name: t.Name, Description: t.Description, Scopes: scopeStrings(t.Scopes)})
	}
	return out, nil
}

// KeyScopes returns every scope an API key can be given, as the API's
// description names them. A test holds the list to that description.
func KeyScopes() []string {
	return scopeStrings([]platformclient.Scope{
		platformclient.ScopeWorkspacesRead, platformclient.ScopeWorkspacesWrite,
		platformclient.ScopeProjectsRead, platformclient.ScopeProjectsWrite, platformclient.ScopeProjectsDelete,
		platformclient.ScopeAppsRead, platformclient.ScopeAppsWrite,
		platformclient.ScopeUsersRead, platformclient.ScopeUsersWrite,
		platformclient.ScopeOrganizationsRead, platformclient.ScopeOrganizationsWrite,
		platformclient.ScopeSettingsRead, platformclient.ScopeSettingsWrite,
		platformclient.ScopeSigningKeysRotate, platformclient.ScopeApiKeysWrite,
		platformclient.ScopeRoutesRead, platformclient.ScopeRoutesWrite,
		platformclient.ScopeRulesRead, platformclient.ScopeRulesWrite,
		platformclient.ScopeDecisionsRead, platformclient.ScopeDecisionsWrite,
		platformclient.ScopeSdkKeysRead, platformclient.ScopeSdkKeysWrite,
		platformclient.ScopeMembersRead, platformclient.ScopeMembersWrite, platformclient.ScopeMembersManageOwners,
		platformclient.ScopeRolesRead, platformclient.ScopeRolesWrite,
	})
}

func scopeStrings(in []platformclient.Scope) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, string(s))
	}
	return out
}

// CreateAPIKey makes an API key in the key's workspace. At least one scope is
// needed, as the API reads a request without any as every read scope. The API
// refuses a scope, project reach or lifetime the caller may not grant.
func (c *Client) CreateAPIKey(ctx context.Context, in NewAPIKey) (CreatedKey, error) {
	if len(in.Scopes) == 0 {
		return CreatedKey{}, fmt.Errorf("give at least one scope")
	}
	list := make([]platformclient.Scope, 0, len(in.Scopes))
	for _, s := range in.Scopes {
		list = append(list, platformclient.Scope(strings.TrimSpace(s)))
	}
	body := platformclient.ApiKey{Name: in.Name, Scopes: &list, ExpiresAt: in.ExpiresAt}
	if in.ProjectID != "" {
		id, err := ParseProjectID(in.ProjectID)
		if err != nil {
			return CreatedKey{}, err
		}
		body.ProjectId = &id
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return CreatedKey{}, err
	}
	resp, err := c.gen.ApiKeysCreateWithResponse(ctx, ws, body)
	if err != nil {
		return CreatedKey{}, err
	}
	if resp.JSON201 == nil {
		return CreatedKey{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	k := resp.JSON201
	out := CreatedKey{Name: k.Name, Prefix: deref(k.Prefix), Secret: deref(k.Secret), Scopes: []string{}}
	if k.Id != nil {
		out.ID = k.Id.String()
	}
	if k.Scopes != nil {
		out.Scopes = scopeStrings(*k.Scopes)
	}
	if k.ProjectId != nil {
		out.ProjectID = k.ProjectId.String()
	}
	if k.ExpiresAt != nil {
		out.ExpiresAt = k.ExpiresAt.Format(time.RFC3339)
	}
	return out, nil
}
