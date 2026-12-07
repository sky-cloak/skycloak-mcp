package platform

import (
	"context"
	"fmt"
	"strings"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// KeyTemplate is a named set of scopes the API offers for a new API key. A key
// made from one stores the plain scope list, so a later change to a template
// does not reach it.
type KeyTemplate struct {
	ID          string   `json:"id" jsonschema:"the template's stable name, as skycloak_create_api_key takes it"`
	Name        string   `json:"name" jsonschema:"the template's name for people"`
	Description string   `json:"description" jsonschema:"what a key made from the template is for"`
	Scopes      []string `json:"scopes" jsonschema:"the scopes the template gives the key"`
}

// CreatedKey is a new API key. Its secret is answered once and cannot be read
// again.
type CreatedKey struct {
	ID     string   `json:"id,omitempty" jsonschema:"the API key ID"`
	Name   string   `json:"name" jsonschema:"what the key is for"`
	Prefix string   `json:"prefix,omitempty" jsonschema:"the first characters of the secret, to tell keys apart"`
	Scopes []string `json:"scopes" jsonschema:"what the key may do"`
	Secret string   `json:"secret" jsonschema:"the key's secret, shown only now"`
}

// ListKeyTemplates returns the templates the API offers for a new API key, in
// the order the API gives them.
func (c *Client) ListKeyTemplates(ctx context.Context) ([]KeyTemplate, error) {
	ws, err := c.workspace(ctx)
	if err != nil {
		return nil, err
	}
	return c.keyTemplates(ctx, ws)
}

func (c *Client) keyTemplates(ctx context.Context, ws platformclient.Id) ([]KeyTemplate, error) {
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

func scopeStrings(in []platformclient.Scope) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, string(s))
	}
	return out
}

// CreateAPIKey makes an API key in the key's workspace. The scopes come from
// the named template, which is read from the API, or from scopes; exactly one
// of the two is given. The API refuses a scope the caller may not grant.
func (c *Client) CreateAPIKey(ctx context.Context, name, template string, scopes []string) (CreatedKey, error) {
	template = strings.TrimSpace(template)
	if (template == "") == (len(scopes) == 0) {
		return CreatedKey{}, fmt.Errorf("give either template or scopes, not both and not neither")
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return CreatedKey{}, err
	}
	if template != "" {
		templates, err := c.keyTemplates(ctx, ws)
		if err != nil {
			return CreatedKey{}, err
		}
		t, ok := findKeyTemplate(templates, template)
		if !ok {
			ids := make([]string, 0, len(templates))
			for _, t := range templates {
				ids = append(ids, t.ID)
			}
			return CreatedKey{}, fmt.Errorf("template %q is not one of: %s", template, strings.Join(ids, ", "))
		}
		scopes = t.Scopes
	}
	body := platformclient.ApiKey{Name: name}
	list := make([]platformclient.Scope, 0, len(scopes))
	for _, s := range scopes {
		list = append(list, platformclient.Scope(strings.TrimSpace(s)))
	}
	body.Scopes = &list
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
	return out, nil
}

// findKeyTemplate matches a template by its ID, then by its name, ignoring case, so an ID wins over another template's name.
func findKeyTemplate(templates []KeyTemplate, want string) (KeyTemplate, bool) {
	for _, t := range templates {
		if strings.EqualFold(t.ID, want) {
			return t, true
		}
	}
	for _, t := range templates {
		if strings.EqualFold(t.Name, want) {
			return t, true
		}
	}
	return KeyTemplate{}, false
}
