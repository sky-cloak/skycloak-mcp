package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// BrokerAPI is the part of the Platform client the sign-in provider tools use.
type BrokerAPI interface {
	ListProviders(ctx context.Context, projectID string) ([]platform.Provider, error)
	AddGoogleProvider(ctx context.Context, projectID, oauthID, clientSecret string) (platform.Provider, string, error)
	AddGoogleDevKeysProvider(ctx context.Context, projectID string) (platform.Provider, error)
	DeleteProvider(ctx context.Context, projectID, providerID string) error
	GetBrokerSetting(ctx context.Context, projectID string) (platform.BrokerSetting, error)
	SetBrokerSetting(ctx context.Context, projectID string, enabled bool) (platform.BrokerSetting, error)
}

func registerBrokerTools(s *mcp.Server, api BrokerAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_providers",
		Description: "List the sign-in providers of a project, such as Google. The client secret is never shown.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List providers"},
	}, listProvidersHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_broker_setting",
		Description: "Read whether a project's broker is on (enabled). On, the sign-in page asks for an email first and sends the person to the provider a rule names; off, it is the password sign-in page. A Google provider's button shows either way.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get broker setting"},
	}, getBrokerSettingHandler(api))

	if allowWrites {
		addTool(s, &mcp.Tool{
			Name: "skycloak_add_google_provider",
			Description: "Add Google sign-in to a project with the OAuth client ID and client secret created at Google. " +
				"Or set use_dev_keys=true and leave out client_id and client_secret: dev keys let you try Google sign-in on a development project with no Google console step and no redirect URI to register. Use your own keys for production; a production project refuses dev keys. " +
				"With your own keys, returns the callback address to register at Google as an authorized redirect URI; the address is for the project's own sign-in address, and each custom domain serving sign-in needs its own https://<host>/broker/callback entry. A project holds at most one Google provider. " +
				"Once it exists the Google button shows on the project's sign-in page, whether the broker setting is on or off; no rule and no setting change is needed. The secret is stored sealed and is never shown again.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), Title: "Add Google provider"},
		}, addGoogleProviderHandler(api))
		addTool(s, &mcp.Tool{
			Name:        "skycloak_delete_provider",
			Description: "Delete a sign-in provider from a project, and the record of the people who signed in through it. Refused while a rule names the provider. Requires confirm=true.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), Title: "Delete provider"},
		}, deleteProviderHandler(api))
		addTool(s, &mcp.Tool{
			Name:        "skycloak_set_broker_setting",
			Description: "Turn a project's broker on or off (enabled). On, the sign-in page asks for an email first and sends the person to the provider a rule names; off, it is the password sign-in page. A Google provider's button shows either way. Adding or deleting a provider never changes it.",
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
	ClientID     string `json:"client_id,omitempty" jsonschema:"the OAuth client ID created at Google; required unless use_dev_keys is true, and then left out"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"the OAuth client secret created at Google; required unless use_dev_keys is true, and then left out"`
	UseDevKeys   bool   `json:"use_dev_keys,omitempty" jsonschema:"true to use Skycloak dev keys instead of your own OAuth client; development projects only"`
}

// AddGoogleProviderOutput is the new provider and where to register it.
type AddGoogleProviderOutput struct {
	Provider    platform.Provider `json:"provider"`
	CallbackURL string            `json:"callback_url,omitempty" jsonschema:"the address to register at Google as an authorized redirect URI; empty with dev keys, which need none"`
}

func addGoogleProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[AddGoogleProviderInput, AddGoogleProviderOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddGoogleProviderInput) (*mcp.CallToolResult, AddGoogleProviderOutput, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), AddGoogleProviderOutput{}, nil
		case in.UseDevKeys && (in.ClientID != "" || in.ClientSecret != ""):
			return errResult("With use_dev_keys=true, leave out client_id and client_secret. To use your own keys, set use_dev_keys=false."), AddGoogleProviderOutput{}, nil
		case in.UseDevKeys:
			return addGoogleDevKeys(ctx, api, in.ProjectID)
		case in.ClientID == "":
			return errResult("client_id is required"), AddGoogleProviderOutput{}, nil
		case in.ClientSecret == "":
			return errResult("client_secret is required"), AddGoogleProviderOutput{}, nil
		}
		p, callback, err := api.AddGoogleProvider(ctx, in.ProjectID, in.ClientID, in.ClientSecret)
		if err != nil {
			return platformToolError(err), AddGoogleProviderOutput{}, nil
		}
		text := fmt.Sprintf("Added the Google provider (id %s). Register this address at Google as an authorized redirect URI:\n%s\nThe Google button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. If it does not show, call skycloak_list_providers to check that the Google provider is listed.\nIf the project is also served on a custom domain, register https://<host>%s at Google as well for each such host, because each sign-in host needs its own redirect entry.", p.ID, callback, platform.CallbackPath)
		return brokerText(text), AddGoogleProviderOutput{Provider: p, CallbackURL: callback}, nil
	}
}

func addGoogleDevKeys(ctx context.Context, api BrokerAPI, projectID string) (*mcp.CallToolResult, AddGoogleProviderOutput, error) {
	p, err := api.AddGoogleDevKeysProvider(ctx, projectID)
	if apiErr, ok := platform.AsAPIError(err); ok && apiErr.StatusCode == 409 {
		// The API answers every refusal here with the same conflict code, so the
		// hint names the likely causes and the API's own message follows.
		return errResult("Could not use dev keys. They work only on development projects in regions that offer them, and the project may already have a Google provider (check with skycloak_list_providers). For a production project, create an OAuth client in Google and pass its id and secret as client_id and client_secret. " + err.Error()), AddGoogleProviderOutput{}, nil
	}
	if err != nil {
		return platformToolError(err), AddGoogleProviderOutput{}, nil
	}
	text := fmt.Sprintf("Added the Google provider with dev keys (id %s). No redirect URI needs registering at Google. The Google button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. Dev keys are for trying things out: use your own keys for production.", p.ID)
	return brokerText(text), AddGoogleProviderOutput{Provider: p}, nil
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
		return "Broker enabled: true. The sign-in page asks for an email first and sends the person to the provider a rule names. A Google provider's button shows either way."
	}
	return "Broker enabled: false. The sign-in page is the password sign-in page. A Google provider's button shows either way."
}

func brokerText(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}
