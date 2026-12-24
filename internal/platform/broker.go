package platform

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// CallbackPath is where a project's sign-in address receives the answer from a
// sign-in provider. A provider's console asks for the full address to be
// registered as an allowed redirect.
const CallbackPath = "/broker/callback"

// Provider is one sign-in provider of a project, as the tools show it. The
// client secret is kept sealed by the API and never appears here.
type Provider struct {
	ID        string `json:"id,omitempty" jsonschema:"the provider ID"`
	Name      string `json:"name,omitempty" jsonschema:"the provider's name for the project's admins"`
	Type      string `json:"type,omitempty" jsonschema:"the kind of provider: oidc, google or github"`
	ClientID  string `json:"client_id,omitempty" jsonschema:"the client ID the project holds at the provider"`
	Issuer    string `json:"issuer,omitempty" jsonschema:"the provider's issuer"`
	CreatedAt string `json:"created_at,omitempty" jsonschema:"when the provider was added"`
	DevKeys   bool   `json:"dev_keys,omitempty" jsonschema:"whether the provider uses Skycloak dev keys instead of the project's own OAuth client"`
}

// BrokerSetting is whether a project's sign-in uses its providers.
type BrokerSetting struct {
	Enabled bool `json:"enabled" jsonschema:"whether the project's sign-in offers its providers"`
}

func parseID(what, s string) (platformclient.Id, error) {
	var id openapi_types.UUID
	if err := id.UnmarshalText([]byte(strings.TrimSpace(s))); err != nil {
		return platformclient.Id{}, fmt.Errorf("%s must be an ID, as shown by skycloak_list_projects", what)
	}
	return id, nil
}

// CallbackURL is the address to register at a provider for a project served at
// address. The address may carry a scheme, a path or a trailing slash; only its
// host is used.
func CallbackURL(address string) string {
	host := strings.TrimSpace(address)
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	if u, err := url.Parse(host); err == nil && u.Host != "" {
		host = u.Host
	} else {
		host = strings.Trim(strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://"), "/")
	}
	return "https://" + host + CallbackPath
}

func providerFromAPI(p *platformclient.BrokerProvider) Provider {
	out := Provider{
		Name:     deref(p.Name),
		ClientID: deref(p.ClientId),
		Issuer:   deref(p.Issuer),
		DevKeys:  p.DevKeys != nil && *p.DevKeys,
	}
	if p.Id != nil {
		out.ID = p.Id.String()
	}
	if p.Type != nil {
		out.Type = string(*p.Type)
	}
	if p.CreatedAt != nil {
		out.CreatedAt = p.CreatedAt.UTC().Format("2006-01-02T15:04:05Z")
	}
	return out
}

// ListProviders returns every provider of a project, oldest first.
func (c *Client) ListProviders(ctx context.Context, projectID string) ([]Provider, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return nil, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return nil, err
	}
	out := []Provider{}
	params := &platformclient.BrokerProvidersListParams{}
	for range maxPages {
		resp, err := c.gen.BrokerProvidersListWithResponse(ctx, ws, pid, params)
		if err != nil {
			return nil, err
		}
		if resp.JSON200 == nil {
			return nil, c.statusError(resp.HTTPResponse, resp.Body)
		}
		for i := range resp.JSON200.Items {
			out = append(out, providerFromAPI(&resp.JSON200.Items[i]))
		}
		next := resp.JSON200.NextCursor
		if next == nil || *next == "" {
			return out, nil
		}
		params.Cursor = next
	}
	return nil, fmt.Errorf("providers list did not end after %d pages", maxPages)
}

// NewProvider is what a project sends to add a sign-in provider. Kind is one of
// the API's provider kinds. A provider with its own keys carries OAuthID and
// ClientSecret; DevKeys replaces both on the kinds and projects that allow it.
// Issuer is for an oidc provider only.
type NewProvider struct {
	Kind         string
	Name         string
	Issuer       string
	OAuthID      string
	ClientSecret string
	DevKeys      bool
}

// AddProvider adds a sign-in provider to a project and returns it with the
// address to register at the provider. The API does not answer that address, so
// it is built from the project's sign-in address; the project is read first so
// a project that does not exist is refused before a secret is sent. With dev
// keys nothing is registered at the provider, so no project is read and the
// address is empty.
func (c *Client) AddProvider(ctx context.Context, projectID string, p NewProvider) (Provider, string, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return Provider{}, "", err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return Provider{}, "", err
	}
	address := ""
	if !p.DevKeys {
		proj, err := c.gen.ProjectsReadWithResponse(ctx, ws, pid)
		if err != nil {
			return Provider{}, "", err
		}
		if proj.JSON200 == nil {
			return Provider{}, "", c.statusError(proj.HTTPResponse, proj.Body)
		}
		address = deref(proj.JSON200.Address)
		if address == "" {
			return Provider{}, "", fmt.Errorf("the project has no sign-in address yet")
		}
	}
	typ := platformclient.BrokerProviderType(p.Kind)
	body := platformclient.BrokerProviderCreate{Type: &typ}
	if p.Name != "" {
		body.Name = &p.Name
	}
	if p.Issuer != "" {
		body.Issuer = &p.Issuer
	}
	if p.DevKeys {
		yes := true
		body.DevKeys = &yes
	} else {
		body.ClientId = &p.OAuthID
		body.ClientSecret = &p.ClientSecret
	}
	resp, err := c.gen.BrokerProvidersCreateWithResponse(ctx, ws, pid, body)
	if err != nil {
		return Provider{}, "", err
	}
	if resp.JSON201 == nil {
		return Provider{}, "", c.statusError(resp.HTTPResponse, resp.Body)
	}
	callback := ""
	if address != "" {
		callback = CallbackURL(address)
	}
	return providerFromAPI(resp.JSON201), callback, nil
}

// AddGoogleProvider adds the Google provider with the project's own keys, the
// same way as AddProvider with kind google.
func (c *Client) AddGoogleProvider(ctx context.Context, projectID, clientID, clientSecret string) (Provider, string, error) {
	return c.AddProvider(ctx, projectID, NewProvider{Kind: string(platformclient.BrokerProviderTypeGoogle), OAuthID: clientID, ClientSecret: clientSecret})
}

// AddGithubProvider adds the GitHub provider to a project and returns it with
// the address to register at GitHub, built the same way as for Google.
func (c *Client) AddGithubProvider(ctx context.Context, projectID, clientID, clientSecret string) (Provider, string, error) {
	return c.AddProvider(ctx, projectID, NewProvider{Kind: string(platformclient.BrokerProviderTypeGithub), OAuthID: clientID, ClientSecret: clientSecret})
}

// AddGoogleDevKeysProvider adds the Google provider with Skycloak dev keys, so
// no OAuth client is needed. The API allows it on development projects only.
func (c *Client) AddGoogleDevKeysProvider(ctx context.Context, projectID string) (Provider, error) {
	p, _, err := c.AddProvider(ctx, projectID, NewProvider{Kind: string(platformclient.BrokerProviderTypeGoogle), DevKeys: true})
	return p, err
}

// AddGithubDevKeysProvider adds the GitHub provider with Skycloak dev keys, so
// no OAuth app is needed. The API allows it on development projects only.
func (c *Client) AddGithubDevKeysProvider(ctx context.Context, projectID string) (Provider, error) {
	p, _, err := c.AddProvider(ctx, projectID, NewProvider{Kind: string(platformclient.BrokerProviderTypeGithub), DevKeys: true})
	return p, err
}

// DeleteProvider removes a provider from a project.
func (c *Client) DeleteProvider(ctx context.Context, projectID, providerID string) error {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return err
	}
	prov, err := parseID("provider_id", providerID)
	if err != nil {
		return err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return err
	}
	resp, err := c.gen.BrokerProvidersDeleteWithResponse(ctx, ws, pid, prov)
	if err != nil {
		return err
	}
	if resp.StatusCode() != 204 {
		return c.statusError(resp.HTTPResponse, resp.Body)
	}
	return nil
}

// GetBrokerSetting reads whether a project's sign-in uses its providers.
func (c *Client) GetBrokerSetting(ctx context.Context, projectID string) (BrokerSetting, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return BrokerSetting{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return BrokerSetting{}, err
	}
	resp, err := c.gen.ProjectBrokerSettingReadWithResponse(ctx, ws, pid)
	if err != nil {
		return BrokerSetting{}, err
	}
	if resp.JSON200 == nil {
		return BrokerSetting{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return BrokerSetting{Enabled: resp.JSON200.Enabled}, nil
}

// SetBrokerSetting turns a project's use of its providers on or off.
func (c *Client) SetBrokerSetting(ctx context.Context, projectID string, enabled bool) (BrokerSetting, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return BrokerSetting{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return BrokerSetting{}, err
	}
	resp, err := c.gen.ProjectBrokerSettingSetWithResponse(ctx, ws, pid, platformclient.BrokerSetting{Enabled: enabled})
	if err != nil {
		return BrokerSetting{}, err
	}
	if resp.JSON200 == nil {
		return BrokerSetting{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return BrokerSetting{Enabled: resp.JSON200.Enabled}, nil
}
