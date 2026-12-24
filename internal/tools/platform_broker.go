package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// BrokerAPI is the part of the Platform client the sign-in provider tools use.
type BrokerAPI interface {
	ListProviders(ctx context.Context, projectID string) ([]platform.Provider, error)
	AddGoogleProvider(ctx context.Context, projectID, clientID, clientSecret string) (platform.Provider, string, error)
	AddGoogleDevKeysProvider(ctx context.Context, projectID string) (platform.Provider, error)
	AddGithubProvider(ctx context.Context, projectID, clientID, clientSecret string) (platform.Provider, string, error)
	AddGithubDevKeysProvider(ctx context.Context, projectID string) (platform.Provider, error)
	DeleteProvider(ctx context.Context, projectID, providerID string) error
	GetBrokerSetting(ctx context.Context, projectID string) (platform.BrokerSetting, error)
	SetBrokerSetting(ctx context.Context, projectID string, enabled bool) (platform.BrokerSetting, error)
}

func registerBrokerTools(s *mcp.Server, api BrokerAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_providers",
		Description: "List the sign-in providers of a project, such as Google or GitHub. The client secret is never shown.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List providers"},
	}, listProvidersHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_broker_setting",
		Description: "Read whether a project's broker is on (enabled). On, the sign-in page asks for an email first and sends the person to the provider a rule names; off, it is the password sign-in page. A provider's button shows either way.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get broker setting"},
	}, getBrokerSettingHandler(api))

	if allowWrites {
		addTool(s, &mcp.Tool{
			Name: "skycloak_add_google_provider",
			Description: "Add Google sign-in to a project. By default it uses Skycloak dev keys: leave out client_id and client_secret and there is no Google console step and no redirect URI to register. Dev keys work on development projects only; use your own keys for production. " +
				"To use your own keys, give both client_id and client_secret, created at Google; giving only one is refused. With your own keys, returns the callback address to register at Google as an authorized redirect URI; the address is for the project's own sign-in address, and each custom domain serving sign-in needs its own https://<host>/broker/callback entry. A project holds at most one Google provider. " +
				"Once it exists the Google button shows on the project's sign-in page, whether the broker setting is on or off; no rule and no setting change is needed. The secret is stored sealed and is never shown again.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), Title: "Add Google provider"},
		}, addGoogleProviderHandler(api))
		addTool(s, &mcp.Tool{
			Name: "skycloak_add_github_provider",
			Description: "Add GitHub sign-in to a project. By default it uses Skycloak dev keys: leave out client_id and client_secret and there is no GitHub console step and no callback URL to register. Dev keys work on development projects only; use your own keys for production. " +
				"To use your own keys, give both client_id and client_secret, created at GitHub as an OAuth app; giving only one is refused. With your own keys, returns the callback address to register at GitHub as the authorization callback URL; the address is for the project's own sign-in address, and each custom domain serving sign-in needs its own https://<host>/broker/callback entry. A project holds at most one GitHub provider. " +
				"Once it exists the GitHub button shows on the project's sign-in page, whether the broker setting is on or off; no rule and no setting change is needed. The secret is stored sealed and is never shown again.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), Title: "Add GitHub provider"},
		}, addGithubProviderHandler(api))
		addTool(s, &mcp.Tool{
			Name:        "skycloak_delete_provider",
			Description: "Delete a sign-in provider from a project, and the record of the people who signed in through it. Refused while a rule names the provider. Requires confirm=true.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), Title: "Delete provider"},
		}, deleteProviderHandler(api))
		addTool(s, &mcp.Tool{
			Name:        "skycloak_set_broker_setting",
			Description: "Turn a project's broker on or off (enabled). On, the sign-in page asks for an email first and sends the person to the provider a rule names; off, it is the password sign-in page. A provider's button shows either way. Adding or deleting a provider never changes it.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), IdempotentHint: true, Title: "Set broker setting"},
		}, setBrokerSettingHandler(api))
	}
}

// ProjectInput names the project a tool works on.
type ProjectInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
}

// ListProvidersOutput is the structured provider list.
type ListProvidersOutput struct {
	Providers []platform.Provider `json:"providers"`
}

func listProvidersHandler(api BrokerAPI) mcp.ToolHandlerFor[ProjectInput, ListProvidersOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, ListProvidersOutput, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), ListProvidersOutput{}, nil
		}
		providers, err := api.ListProviders(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), ListProvidersOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d provider(s).", len(providers))
		for _, p := range providers {
			kind := p.Type
			if p.DevKeys {
				kind += ", dev keys"
			}
			fmt.Fprintf(&b, "\n- %s (%s), id %s", p.Name, kind, p.ID)
		}
		return brokerText(b.String()), ListProvidersOutput{Providers: providers}, nil
	}
}

// AddGoogleProviderInput is the input for skycloak_add_google_provider. The
// client secret is a plain field because the tool has to send it; it is never
// echoed back.
type AddGoogleProviderInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	ClientID     string `json:"client_id,omitempty" jsonschema:"optional: the OAuth client ID created at Google; give it together with client_secret to use your own keys, or leave both out to use Skycloak dev keys"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"optional: the OAuth client secret created at Google (at least 4 characters); give it together with client_id to use your own keys, or leave both out to use Skycloak dev keys"`
}

// AddGoogleProviderOutput is the new provider and where to register it.
type AddGoogleProviderOutput struct {
	Provider    platform.Provider `json:"provider"`
	CallbackURL string            `json:"callback_url,omitempty" jsonschema:"the address to register at Google as an authorized redirect URI; empty with dev keys, which need none"`
}

// AddGithubProviderInput is the input for skycloak_add_github_provider. The
// client secret is a plain field because the tool has to send it; it is never
// echoed back.
type AddGithubProviderInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	ClientID     string `json:"client_id,omitempty" jsonschema:"optional: the OAuth app client ID created at GitHub; give it together with client_secret to use your own keys, or leave both out to use Skycloak dev keys"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"optional: the OAuth app client secret created at GitHub (at least 4 characters); give it together with client_id to use your own keys, or leave both out to use Skycloak dev keys"`
}

// AddGithubProviderOutput is the new provider and where to register it.
type AddGithubProviderOutput struct {
	Provider    platform.Provider `json:"provider"`
	CallbackURL string            `json:"callback_url,omitempty" jsonschema:"the address to register at GitHub as the authorization callback URL; empty with dev keys, which need none"`
}

// socialProvider is what differs between the Google and GitHub tools.
type socialProvider struct {
	name         string // as shown to people: Google, GitHub
	callbackKind string // what the provider calls the registered address, with its article
	callbackName string // the same term without an article
	entryName    string // what a registered address is called as an entry in the provider's list
	keyKind      string // what the provider calls the app that holds the keys
	addOwn       func(ctx context.Context, projectID, clientID, clientSecret string) (platform.Provider, string, error)
	addDev       func(ctx context.Context, projectID string) (platform.Provider, error)
}

func addGoogleProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[AddGoogleProviderInput, AddGoogleProviderOutput] {
	sp := socialProvider{name: "Google", callbackKind: "an authorized redirect URI", callbackName: "redirect URI", entryName: "redirect entry", keyKind: "OAuth client", addOwn: api.AddGoogleProvider, addDev: api.AddGoogleDevKeysProvider}
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddGoogleProviderInput) (*mcp.CallToolResult, AddGoogleProviderOutput, error) {
		res, p, callback := addSocialProvider(ctx, sp, in.ProjectID, in.ClientID, in.ClientSecret)
		return res, AddGoogleProviderOutput{Provider: p, CallbackURL: callback}, nil
	}
}

func addGithubProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[AddGithubProviderInput, AddGithubProviderOutput] {
	sp := socialProvider{name: "GitHub", callbackKind: "the authorization callback URL", callbackName: "authorization callback URL", entryName: "authorization callback URL entry", keyKind: "OAuth app", addOwn: api.AddGithubProvider, addDev: api.AddGithubDevKeysProvider}
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddGithubProviderInput) (*mcp.CallToolResult, AddGithubProviderOutput, error) {
		res, p, callback := addSocialProvider(ctx, sp, in.ProjectID, in.ClientID, in.ClientSecret)
		return res, AddGithubProviderOutput{Provider: p, CallbackURL: callback}, nil
	}
}

// addSocialProvider adds a Google or GitHub provider: with dev keys when no key
// is given, with the given keys when both are, and refused when only one is.
// The secret is sent to the API and never appears in the result.
func addSocialProvider(ctx context.Context, sp socialProvider, projectID, clientID, clientSecret string) (*mcp.CallToolResult, platform.Provider, string) {
	clientID = strings.TrimSpace(clientID)
	rawSecret := clientSecret
	clientSecret = strings.TrimSpace(clientSecret)
	switch {
	case projectID == "":
		return errResult("project_id is required"), platform.Provider{}, ""
	case clientID == "" && clientSecret == "":
		return addSocialDevKeys(ctx, sp, projectID)
	case clientID == "":
		return errResult("client_secret was given without client_id. Give both to use your own keys, or leave both out to use Skycloak dev keys."), platform.Provider{}, ""
	case clientSecret == "":
		return errResult("client_id was given without client_secret. Give both to use your own keys, or leave both out to use Skycloak dev keys."), platform.Provider{}, ""
	case utf8.RuneCountInString(clientSecret) < 4:
		// Redacting shorter values can obscure ordinary words in a refusal.
		return errResult("client_secret must be at least 4 characters long."), platform.Provider{}, ""
	}
	p, callback, err := sp.addOwn(ctx, projectID, clientID, clientSecret)
	if err != nil {
		res := platformToolError(err)
		redact := providerSecretRedactor(rawSecret, clientSecret)
		for _, content := range res.Content {
			if text, ok := content.(*mcp.TextContent); ok {
				text.Text = redact.Replace(text.Text)
			}
		}
		return res, platform.Provider{}, ""
	}
	text := fmt.Sprintf("Added the %[1]s provider with your own keys (id %[2]s). Register this address at %[1]s as %[3]s:\n%[4]s\nThe %[1]s button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. If it does not show, call skycloak_list_providers to check that the %[1]s provider is listed.\nIf the project is also served on a custom domain, register https://<host>%[5]s at %[1]s as well for each such host, because each sign-in host needs its own %[6]s.", sp.name, p.ID, sp.callbackKind, callback, platform.CallbackPath, sp.entryName)
	return brokerText(text), p, callback
}

// A refusal may quote the input as JSON (with or without HTML escaping) or include it in a URL.
func providerSecretRedactor(raw, trimmed string) *strings.Replacer {
	var pairs []string
	for _, value := range []string{raw, trimmed} {
		quoted, _ := json.Marshal(value)
		var unescaped strings.Builder
		enc := json.NewEncoder(&unescaped)
		enc.SetEscapeHTML(false)
		_ = enc.Encode(value)
		plain := strings.TrimSuffix(unescaped.String(), "\n")
		for _, form := range []string{value, string(quoted[1 : len(quoted)-1]), plain[1 : len(plain)-1], url.QueryEscape(value), url.PathEscape(value)} {
			pairs = append(pairs, form, "[redacted]")
		}
	}
	return strings.NewReplacer(pairs...)
}

func addSocialDevKeys(ctx context.Context, sp socialProvider, projectID string) (*mcp.CallToolResult, platform.Provider, string) {
	p, err := sp.addDev(ctx, projectID)
	if apiErr, ok := platform.AsAPIError(err); ok && apiErr.StatusCode == 409 {
		// The API answers every refusal here with the same conflict code, so the
		// hint names the likely causes and the API's own message follows.
		return errResult(fmt.Sprintf("Could not use dev keys. They work only on development projects in regions that offer them, and the project may already have a %s provider (check with skycloak_list_providers). For a production project, create an %s at %s and pass its id and secret as client_id and client_secret. ", sp.name, sp.keyKind, sp.name) + err.Error()), platform.Provider{}, ""
	}
	if err != nil {
		return platformToolError(err), platform.Provider{}, ""
	}
	text := fmt.Sprintf("Added the %[1]s provider with dev keys (id %[2]s). No %[3]s needs registering at %[1]s. The %[1]s button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. Dev keys are for trying things out: use your own keys for production.", sp.name, p.ID, sp.callbackName)
	return brokerText(text), p, ""
}

// DeleteProviderInput is the input for skycloak_delete_provider.
type DeleteProviderInput struct {
	ProjectID  string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	ProviderID string `json:"provider_id" jsonschema:"the provider ID, as shown by skycloak_list_providers"`
	Confirm    bool   `json:"confirm" jsonschema:"must be true to confirm the deletion"`
}

func deleteProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[DeleteProviderInput, struct{}] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in DeleteProviderInput) (*mcp.CallToolResult, struct{}, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), struct{}{}, nil
		case in.ProviderID == "":
			return errResult("provider_id is required"), struct{}{}, nil
		case !in.Confirm:
			return errResult("Refusing to delete the provider: set confirm=true. This also removes the record of the people who signed in through it."), struct{}{}, nil
		}
		if err := api.DeleteProvider(ctx, in.ProjectID, in.ProviderID); err != nil {
			return platformToolError(err), struct{}{}, nil
		}
		return brokerText("Deleted provider " + in.ProviderID), struct{}{}, nil
	}
}

func getBrokerSettingHandler(api BrokerAPI) mcp.ToolHandlerFor[ProjectInput, platform.BrokerSetting] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, platform.BrokerSetting, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.BrokerSetting{}, nil
		}
		st, err := api.GetBrokerSetting(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.BrokerSetting{}, nil
		}
		return brokerText(brokerSettingText(st.Enabled)), st, nil
	}
}

// SetBrokerSettingInput is the input for skycloak_set_broker_setting. Enabled
// is a plain bool, so omitting it would silently turn the setting off; it is
// required in the schema for that reason.
type SetBrokerSettingInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Enabled   bool   `json:"enabled" jsonschema:"true for a sign-in page that asks for an email first and follows the project's rules, false for the password sign-in page"`
}

func setBrokerSettingHandler(api BrokerAPI) mcp.ToolHandlerFor[SetBrokerSettingInput, platform.BrokerSetting] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SetBrokerSettingInput) (*mcp.CallToolResult, platform.BrokerSetting, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.BrokerSetting{}, nil
		}
		st, err := api.SetBrokerSetting(ctx, in.ProjectID, in.Enabled)
		if err != nil {
			return platformToolError(err), platform.BrokerSetting{}, nil
		}
		return brokerText(brokerSettingText(st.Enabled)), st, nil
	}
}

// brokerSettingText says what the setting means for the sign-in page, since "enabled" alone reads
// as if it gated the providers' buttons, which show either way.
func brokerSettingText(enabled bool) string {
	if enabled {
		return "Broker enabled: true. The sign-in page asks for an email first and sends the person to the provider a rule names. A provider's button shows either way."
	}
	return "Broker enabled: false. The sign-in page is the password sign-in page. A provider's button shows either way."
}

func brokerText(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}
