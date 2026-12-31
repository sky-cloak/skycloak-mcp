// Package platform is a thin facade over the generated Skycloak Platform API
// client (internal/platformclient). It holds the configuration read from the
// environment and the domain structs the Platform tools consume.
package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/oapi-codegen/nullable"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// Environment variables that turn the Platform tools on. Both must be set.
const (
	EnvEndpoint = "SKYCLOAK_PLATFORM_ENDPOINT"
	EnvAPIKey   = "SKYCLOAK_PLATFORM_API_KEY"
)

// DefaultEndpoint is where the Platform API is served when no endpoint is set. The
// API paths already start with /v1, so the address carries no path.
const DefaultEndpoint = "https://api.skycloak.io"

// KeyPrefix is what every Platform API key starts with.
const KeyPrefix = "sk_plt_"

// maxPages bounds how many pages a list call follows, so a cursor that never
// ends cannot keep a tool call running forever.
const maxPages = 50

// Config is where the Platform API lives and the key to call it with.
type Config struct {
	Endpoint string
	APIKey   string
}

// String hides the key, so a config that reaches a log line leaks nothing.
func (c Config) String() string {
	return fmt.Sprintf("platform.Config{Endpoint: %q, APIKey: <redacted>}", c.Endpoint)
}

// GoString hides the key from %#v too.
func (c Config) GoString() string { return c.String() }

// ConfigFromEnv reads the Platform settings. enabled is false, with no error,
// when neither variable is set. Setting only one, or a key that is not a
// Platform key, is an error. No error ever contains the key.
func ConfigFromEnv(getenv func(string) string) (cfg Config, enabled bool, err error) {
	endpoint := strings.TrimSpace(getenv(EnvEndpoint))
	key := strings.TrimSpace(getenv(EnvAPIKey))
	switch {
	case endpoint == "" && key == "":
		return Config{}, false, nil
	case key == "":
		return Config{}, false, fmt.Errorf("%s is set but %s is not: set both to enable the Platform tools, or neither", EnvEndpoint, EnvAPIKey)
	case endpoint == "":
		return Config{}, false, fmt.Errorf("%s is set but %s is not: set both to enable the Platform tools, or neither", EnvAPIKey, EnvEndpoint)
	case !strings.HasPrefix(key, KeyPrefix):
		return Config{}, false, fmt.Errorf("%s is not a Platform API key: it must start with %q", EnvAPIKey, KeyPrefix)
	}
	if err := ValidateEndpoint(endpoint); err != nil {
		return Config{}, false, err
	}
	return Config{Endpoint: endpoint, APIKey: key}, true, nil
}

// ValidateEndpoint checks the address SKYCLOAK_PLATFORM_ENDPOINT names. A key
// travels to it as a bearer token, so plain http is allowed only to this
// machine, for local testing, or to an in-cluster Service (a host ending in
// .svc.cluster.local), whose traffic never leaves the cluster.
func ValidateEndpoint(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" {
		return fmt.Errorf("%s must be an https URL", EnvEndpoint)
	}
	h := u.Hostname()
	local := h == "localhost" || h == "127.0.0.1" || strings.HasSuffix(h, ".svc.cluster.local")
	if u.Scheme != "https" && (u.Scheme != "http" || !local) {
		return fmt.Errorf("%s must be an https URL (plain http only for localhost, 127.0.0.1 or an in-cluster service)", EnvEndpoint)
	}
	return nil
}

// Client calls the Platform API with one key. That key belongs to one
// workspace, which is looked up on first use and remembered. A call made with
// WithKeyRenewal may replace the key once when the API refuses it.
type Client struct {
	gen    *platformclient.ClientWithResponses
	signIn bool

	mu          sync.Mutex
	workspaceID platformclient.Id
	resolved    bool
}

// Option configures a Client.
type Option func(*options)

type options struct {
	httpClient *http.Client
	userAgent  string
	signIn     bool
}

// WithHTTPClient overrides the HTTP client (useful in tests).
func WithHTTPClient(h *http.Client) Option { return func(o *options) { o.httpClient = h } }

// WithUserAgent sets the User-Agent header sent on every request.
func WithUserAgent(ua string) Option { return func(o *options) { o.userAgent = ua } }

// WithSignIn marks the key as one the exchange issued for a person's sign-in,
// so a refusal on scope reads as a matter of their role.
func WithSignIn() Option { return func(o *options) { o.signIn = true } }

// New builds a Client for cfg.
func New(cfg Config, opts ...Option) (*Client, error) {
	o := &options{httpClient: &http.Client{Timeout: 30 * time.Second}}
	for _, opt := range opts {
		opt(o)
	}
	keys := &keyHolder{key: cfg.APIKey}
	editor := func(_ context.Context, req *http.Request) error {
		req.Header.Set("Authorization", "Bearer "+keys.get())
		req.Header.Set("Accept", "application/json")
		if o.userAgent != "" {
			req.Header.Set("User-Agent", o.userAgent)
		}
		return nil
	}
	// A copy, so the caller's client is not changed by wrapping its transport.
	hc := *o.httpClient
	base := hc.Transport
	if base == nil {
		base = http.DefaultTransport
	}
	hc.Transport = &renewingTransport{base: base, keys: keys}
	gen, err := platformclient.NewClientWithResponses(cfg.Endpoint,
		platformclient.WithHTTPClient(&hc),
		platformclient.WithRequestEditorFn(editor),
	)
	if err != nil {
		return nil, fmt.Errorf("platform client: invalid endpoint: %w", err)
	}
	return &Client{gen: gen, signIn: o.signIn}, nil
}

// APIError is a refusal from the Platform API.
type APIError struct {
	StatusCode int
	// Code is the API's stable reason, such as `not_found`. It may be empty.
	Code string
	// Message is the API's sentence for people. It may be empty.
	Message string
	// Field names the request field that was refused, when there is one.
	Field string
	// SignIn is true when the key was issued for a person's sign-in, whose
	// role, not the key's settings, decides what it may do.
	SignIn bool
}

func (e *APIError) Error() string {
	msg := fmt.Sprintf("platform api %d", e.StatusCode)
	if e.Code != "" {
		msg += " (" + e.Code + ")"
	}
	if e.Field != "" {
		msg += " on " + e.Field
	}
	if e.Message != "" {
		msg += ": " + e.Message
	} else if t := http.StatusText(e.StatusCode); t != "" {
		msg += ": " + t
	}
	return msg
}

// AsAPIError returns the underlying *APIError if err is (or wraps) one.
func AsAPIError(err error) (*APIError, bool) {
	var e *APIError
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

func (c *Client) statusError(resp *http.Response, body []byte) error {
	e := &APIError{SignIn: c.signIn}
	if resp != nil {
		e.StatusCode = resp.StatusCode
	}
	var p platformclient.Error
	if json.Unmarshal(body, &p) == nil {
		e.Code = p.Code
		e.Message = p.Message
		if e.Message == "" {
			e.Message = p.Detail
		}
		if p.Field != nil {
			e.Field = *p.Field
		}
	}
	return e
}

// workspace returns the key's workspace, looking it up once. A Platform key
// sees only its own workspace, so the list has exactly one entry.
func (c *Client) workspace(ctx context.Context) (platformclient.Id, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.resolved {
		return c.workspaceID, nil
	}
	resp, err := c.gen.WorkspacesListWithResponse(ctx, nil)
	if err != nil {
		return platformclient.Id{}, err
	}
	if resp.JSON200 == nil {
		return platformclient.Id{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	items := resp.JSON200.Items
	if len(items) != 1 || items[0].Id == nil {
		return platformclient.Id{}, fmt.Errorf("the Platform API key must see exactly one workspace, it sees %d", len(items))
	}
	c.workspaceID, c.resolved = *items[0].Id, true
	return c.workspaceID, nil
}

// Project is one project, as the tools show it.
type Project struct {
	ID          string `json:"id,omitempty" jsonschema:"the project ID"`
	Name        string `json:"name,omitempty" jsonschema:"the first label of the project's sign-in address"`
	DisplayName string `json:"display_name" jsonschema:"the project's name for people"`
	Region      string `json:"region" jsonschema:"the region the project's users live in"`
	Environment string `json:"environment,omitempty" jsonschema:"what the project is for: production, staging or development"`
	State       string `json:"state,omitempty" jsonschema:"whether the project serves sign-in"`
	Address     string `json:"address,omitempty" jsonschema:"the project's sign-in address"`
	Issuer      string `json:"issuer,omitempty" jsonschema:"the project's token issuer"`
}

// ListProjects returns every project in the key's workspace, oldest first.
func (c *Client) ListProjects(ctx context.Context) ([]Project, error) {
	ws, err := c.workspace(ctx)
	if err != nil {
		return nil, err
	}
	out := []Project{}
	params := &platformclient.ProjectsListParams{}
	for range maxPages {
		resp, err := c.gen.ProjectsListWithResponse(ctx, ws, params)
		if err != nil {
			return nil, err
		}
		if resp.JSON200 == nil {
			return nil, c.statusError(resp.HTTPResponse, resp.Body)
		}
		for i := range resp.JSON200.Items {
			out = append(out, projectFromAPI(&resp.JSON200.Items[i]))
		}
		next := resp.JSON200.NextCursor
		if next == nil || *next == "" {
			return out, nil
		}
		params.Cursor = next
	}
	return nil, fmt.Errorf("projects list did not end after %d pages", maxPages)
}

func projectFromAPI(p *platformclient.Project) Project {
	out := Project{
		Name:        deref(p.Name),
		DisplayName: p.DisplayName,
		Region:      string(p.Region),
		Address:     deref(p.Address),
		Issuer:      deref(p.Issuer),
	}
	if p.Id != nil {
		out.ID = p.Id.String()
	}
	if p.Environment != nil {
		out.Environment = string(*p.Environment)
	}
	if p.State != nil {
		out.State = string(*p.State)
	}
	return out
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

// ParseProjectID checks that s is a project ID.
func ParseProjectID(s string) (platformclient.Id, error) {
	id, err := uuid.Parse(strings.TrimSpace(s))
	if err != nil {
		return platformclient.Id{}, fmt.Errorf("project_id %q is not a valid project ID", s)
	}
	return id, nil
}

// CreateProject creates a project in one region. The sign-in address is
// generated by the API and never changes, and neither does the region.
func (c *Client) CreateProject(ctx context.Context, displayName, region string) (Project, error) {
	ws, err := c.workspace(ctx)
	if err != nil {
		return Project{}, err
	}
	resp, err := c.gen.ProjectsCreateWithResponse(ctx, ws, platformclient.Project{
		DisplayName: displayName,
		Region:      platformclient.Region(region),
	})
	if err != nil {
		return Project{}, err
	}
	if resp.JSON201 == nil {
		return Project{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return projectFromAPI(resp.JSON201), nil
}

// GetProject reads one project of the key's workspace.
func (c *Client) GetProject(ctx context.Context, projectID string) (Project, error) {
	id, err := ParseProjectID(projectID)
	if err != nil {
		return Project{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return Project{}, err
	}
	resp, err := c.gen.ProjectsReadWithResponse(ctx, ws, id)
	if err != nil {
		return Project{}, err
	}
	if resp.JSON200 == nil {
		return Project{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return projectFromAPI(resp.JSON200), nil
}

// App is one app of a project, as the tools show it. It never carries a
// secret; a create answers with a reveal link in CreatedApp.
type App struct {
	ID                     string   `json:"id,omitempty" jsonschema:"the app ID"`
	Name                   string   `json:"name" jsonschema:"the app's name, shown to users on the sign-in page"`
	ClientID               string   `json:"client_id,omitempty" jsonschema:"the client ID the app sends at sign-in"`
	Type                   string   `json:"type,omitempty" jsonschema:"confidential if the app keeps a client secret, public if it cannot"`
	Protocol               string   `json:"protocol,omitempty" jsonschema:"how the app signs in: oidc or saml"`
	RedirectURIs           []string `json:"redirect_uris,omitempty" jsonschema:"the addresses users are sent back to after sign-in"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty" jsonschema:"the addresses users are sent back to after sign-out"`
}

// CreatedApp is an app as it was just created. A confidential app's client
// secret is never part of it: the API holds the secret behind RevealLink, a
// console address that shows it once to a signed-in member of the workspace.
// A public app has no secret and no link.
type CreatedApp struct {
	App
	RevealLink      string `json:"reveal_link,omitempty" jsonschema:"the console link that shows the client secret once; the secret is never part of a result"`
	RevealExpiresAt string `json:"reveal_expires_at,omitempty" jsonschema:"when the link stops opening"`
}

// appGrants are the grants a new app may use: the code flow, and refresh
// tokens so a signed-in user is not sent back to sign in again.
var appGrants = []platformclient.GrantType{platformclient.GrantTypeAuthorizationCode, platformclient.GrantTypeRefreshToken}

// ListApps returns every app of one project, newest first.
func (c *Client) ListApps(ctx context.Context, projectID string) ([]App, error) {
	pid, err := ParseProjectID(projectID)
	if err != nil {
		return nil, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return nil, err
	}
	out := []App{}
	params := &platformclient.AppsListParams{}
	for range maxPages {
		resp, err := c.gen.AppsListWithResponse(ctx, ws, pid, params)
		if err != nil {
			return nil, err
		}
		if resp.JSON200 == nil {
			return nil, c.statusError(resp.HTTPResponse, resp.Body)
		}
		for i := range resp.JSON200.Items {
			a := &resp.JSON200.Items[i]
			out = append(out, appFromAPI(a.Id, a.Name, a.ClientId, string(a.ClientType), a.Protocol, a.RedirectUris, a.PostLogoutRedirectUris))
		}
		next := resp.JSON200.NextCursor
		if next == nil || *next == "" {
			return out, nil
		}
		params.Cursor = next
	}
	return nil, fmt.Errorf("apps list did not end after %d pages", maxPages)
}

// CreateApp adds an OIDC app to a project. clientType is confidential or
// public; a confidential app comes back with a reveal link in place of its
// client secret. A server that cannot make links still creates the app: it
// comes back with no link, and any secret in the answer is dropped. Each
// address is sent as given. No post-logout addresses leaves the field out of
// the request.
func (c *Client) CreateApp(ctx context.Context, projectID, name, clientType string, redirectURIs, postLogoutURIs []string) (CreatedApp, error) {
	pid, err := ParseProjectID(projectID)
	if err != nil {
		return CreatedApp{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return CreatedApp{}, err
	}
	ct := platformclient.ClientType(clientType)
	grants := slices.Clone(appGrants)
	req := platformclient.AppCreate{
		Name:         name,
		ClientType:   &ct,
		GrantTypes:   &grants,
		RedirectUris: &redirectURIs,
	}
	if len(postLogoutURIs) > 0 {
		req.PostLogoutRedirectUris = &postLogoutURIs
	}
	link := platformclient.SecretDeliveryLink
	resp, err := c.gen.AppsCreateWithResponse(ctx, ws, pid, &platformclient.AppsCreateParams{SecretDelivery: &link}, req)
	if err != nil {
		return CreatedApp{}, err
	}
	// A refused link changes nothing, so the create can be sent again without
	// asking for one.
	if e := resp.ApplicationproblemJSON503; e != nil && e.Code == platformclient.RevealLinksNotAvailableErrorCodeNotAvailableYet {
		resp, err = c.gen.AppsCreateWithResponse(ctx, ws, pid, &platformclient.AppsCreateParams{}, req)
		if err != nil {
			return CreatedApp{}, err
		}
	}
	if resp.HTTPResponse == nil || resp.HTTPResponse.StatusCode != http.StatusCreated {
		return CreatedApp{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	// The answer is read into a type that has no secret field, so a server
	// that answered the secret anyway cannot pass it on. The client ID is
	// answered as clientId, or as oauthId by the reveal-link shape.
	var a struct {
		ID                     *platformclient.Id          `json:"id"`
		Name                   string                      `json:"name"`
		ClientID               *string                     `json:"clientId"`
		OauthID                *string                     `json:"oauthId"`
		ClientType             string                      `json:"clientType"`
		Protocol               *platformclient.AppProtocol `json:"protocol"`
		RedirectURIs           []string                    `json:"redirectUris"`
		PostLogoutRedirectURIs *[]string                   `json:"postLogoutRedirectUris"`
		RevealLink             string                      `json:"revealLink"`
		RevealExpiresAt        string                      `json:"revealExpiresAt"`
	}
	if err := json.Unmarshal(resp.Body, &a); err != nil {
		return CreatedApp{}, fmt.Errorf("read the created app: %w", err)
	}
	clientID := a.ClientID
	if clientID == nil {
		clientID = a.OauthID
	}
	return CreatedApp{
		App:             appFromAPI(a.ID, a.Name, clientID, a.ClientType, a.Protocol, a.RedirectURIs, a.PostLogoutRedirectURIs),
		RevealLink:      a.RevealLink,
		RevealExpiresAt: a.RevealExpiresAt,
	}, nil
}

// UpdateApp changes an app's redirect URIs, post-logout redirect URIs or both.
// The update is a merge patch, so a nil list is left out of the request and
// stays as it is on the app. Each address is sent as given.
func (c *Client) UpdateApp(ctx context.Context, projectID, appID string, redirectURIs, postLogoutURIs []string) (App, error) {
	pid, err := ParseProjectID(projectID)
	if err != nil {
		return App{}, err
	}
	aid, err := uuid.Parse(strings.TrimSpace(appID))
	if err != nil {
		return App{}, fmt.Errorf("app_id %q is not a valid app ID", appID)
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return App{}, err
	}
	var req platformclient.AppMergePatchUpdate
	if redirectURIs != nil {
		req.RedirectUris = &redirectURIs
	}
	if postLogoutURIs != nil {
		req.PostLogoutRedirectUris = nullable.NewNullableWithValue(postLogoutURIs)
	}
	resp, err := c.gen.AppsUpdateWithApplicationMergePatchPlusJSONBodyWithResponse(ctx, ws, pid, aid, req)
	if err != nil {
		return App{}, err
	}
	if resp.JSON200 == nil {
		return App{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	a := resp.JSON200
	return appFromAPI(a.Id, a.Name, a.ClientId, string(a.ClientType), a.Protocol, a.RedirectUris, a.PostLogoutRedirectUris), nil
}

func appFromAPI(id *platformclient.Id, name string, clientID *string, clientType string, protocol *platformclient.AppProtocol, redirectURIs []string, postLogoutURIs *[]string) App {
	out := App{Name: name, ClientID: deref(clientID), Type: clientType, RedirectURIs: redirectURIs}
	if postLogoutURIs != nil {
		out.PostLogoutRedirectURIs = *postLogoutURIs
	}
	if id != nil {
		out.ID = id.String()
	}
	if protocol != nil {
		out.Protocol = string(*protocol)
	}
	return out
}

// Region is one region a project can be created in, as the tools show it.
type Region struct {
	Code        string `json:"code" jsonschema:"the region code to give skycloak_create_project, and the second label of a project's sign-in address"`
	Name        string `json:"name" jsonschema:"the region's name for people"`
	DataCountry string `json:"data_country" jsonschema:"the country the region's data is kept in"`
}

// ListRegions returns the regions a project can be created in, in the order
// the API offers them.
func (c *Client) ListRegions(ctx context.Context) ([]Region, error) {
	resp, err := c.gen.RegionsListWithResponse(ctx)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, c.statusError(resp.HTTPResponse, resp.Body)
	}
	out := make([]Region, 0, len(resp.JSON200.Items))
	for _, r := range resp.JSON200.Items {
		out = append(out, Region{Code: string(r.Code), Name: r.Name, DataCountry: r.DataCountry})
	}
	return out, nil
}
