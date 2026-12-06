package tools

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// BrokerAPI is the part of the Platform client the sign-in provider tools use.
type BrokerAPI interface {
	ListProviders(ctx context.Context, projectID string) ([]platform.Provider, error)
	AddProvider(ctx context.Context, projectID string, p platform.NewProvider) (platform.Provider, string, error)
	DeleteProvider(ctx context.Context, projectID, providerID string) error
	GetBrokerSetting(ctx context.Context, projectID string) (platform.BrokerSetting, error)
	SetBrokerSetting(ctx context.Context, projectID string, enabled bool) (platform.BrokerSetting, error)
}

func registerBrokerTools(s *mcp.Server, api BrokerAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_providers",
		Description: "List the sign-in providers of a project, such as Google. The client secret is never shown. To add one, call skycloak_add_provider.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List providers"},
	}, listProvidersHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_broker_setting",
		Description: "Read whether a project's broker is on (enabled). On, the sign-in page asks for an email first and sends the person to the provider a rule names; off, it is the password sign-in page. A Google provider's button shows either way.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get broker setting"},
	}, getBrokerSettingHandler(api))

	if allowWrites {
		addTool(s, &mcp.Tool{
			Name: "skycloak_add_provider",
			Description: "Add a sign-in provider to a project: use this one tool for any kind (oidc, google, microsoft or github), with kind set. To see what a project has, call skycloak_list_providers; to remove one, call skycloak_delete_provider. " +
				"Pass the OAuth client_id and client_secret created at the provider; kind oidc also needs a name and an issuer, an https address that serves an OIDC discovery document. The other kinds have a fixed issuer, so leave issuer out. " +
				"Or, for kind google or github on a development project, set use_dev_keys=true and leave out client_id and client_secret: dev keys let you try sign-in with no console step at the provider and no redirect URI to register. Use your own keys for production; a production project refuses dev keys, and so does a kind without them. " +
				"With your own keys, returns the callback address to register at the provider as an authorized redirect URI; the address is for the project's own sign-in address, and each custom domain serving sign-in needs its own https://<host>/broker/callback entry. With dev keys there is no callback address. A project holds at most one provider of each kind except oidc. " +
				"Once it exists its button shows on the project's sign-in page, whether the broker setting is on or off; no rule and no setting change is needed. The secret is stored sealed and is never shown again.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), Title: "Add provider"},
		}, addProviderHandler(api))
		addTool(s, &mcp.Tool{
			Name: "skycloak_add_google_provider",
			Description: "Deprecated: use skycloak_add_provider with kind google; this tool goes in the following release. It takes the same inputs as before and runs the same code. " +
				"Add Google sign-in to a project with the OAuth client ID and client secret created at Google, or set use_dev_keys=true and leave out client_id and client_secret to try it on a development project. With your own keys, returns the callback address to register at Google as an authorized redirect URI.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), Title: "Add Google provider (deprecated)"},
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

// providerKinds are the kinds of sign-in provider the API accepts, as its
// BrokerProviderType schema spells them. A test compares them with the spec.
var providerKinds = apiEnum{schema: "BrokerProviderType", values: []string{"oidc", "google", "microsoft", "github"}, closed: true}

// devKeyKinds are the kinds Skycloak dev keys exist for.
var devKeyKinds = []string{"google", "github"}

// providerLabels are how the text names a kind.
var providerLabels = map[string]string{"oidc": "OIDC", "google": "Google", "microsoft": "Microsoft", "github": "GitHub"}

// AddProviderInput is the input for skycloak_add_provider. The client secret is
// a plain field because the tool has to send it; it is never echoed back.
type AddProviderInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Kind         string `json:"kind" jsonschema:"the kind of provider: oidc, google, microsoft or github"`
	Name         string `json:"name,omitempty" jsonschema:"a name for the provider; required for oidc, and left out on the others, where it is the provider's own name"`
	Issuer       string `json:"issuer,omitempty" jsonschema:"the provider's issuer, an https address that serves an OIDC discovery document; required for oidc and left out on the other kinds"`
	ClientID     string `json:"client_id,omitempty" jsonschema:"the OAuth client ID created at the provider; required unless use_dev_keys is true, and then left out"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"the OAuth client secret created at the provider; required unless use_dev_keys is true, and then left out"`
	UseDevKeys   bool   `json:"use_dev_keys,omitempty" jsonschema:"true to use Skycloak dev keys instead of your own OAuth client; google and github on a development project only"`
}

// AddProviderOutput is the new provider and where to register it.
type AddProviderOutput struct {
	Provider    platform.Provider `json:"provider"`
	CallbackURL string            `json:"callback_url,omitempty" jsonschema:"the address to register at the provider as an authorized redirect URI; empty with dev keys, which need none"`
}

// AddGoogleProviderInput is the input for skycloak_add_google_provider, the
// deprecated form of skycloak_add_provider with kind google.
type AddGoogleProviderInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	ClientID     string `json:"client_id,omitempty" jsonschema:"the OAuth client ID created at Google; required unless use_dev_keys is true, and then left out"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"the OAuth client secret created at Google; required unless use_dev_keys is true, and then left out"`
	UseDevKeys   bool   `json:"use_dev_keys,omitempty" jsonschema:"true to use Skycloak dev keys instead of your own OAuth client; development projects only"`
}

// AddGoogleProviderOutput is the output of skycloak_add_google_provider; it has
// the same fields as before the tool became an alias.
type AddGoogleProviderOutput = AddProviderOutput

func addProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[AddProviderInput, AddProviderOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddProviderInput) (*mcp.CallToolResult, AddProviderOutput, error) {
		res, out := addProvider(ctx, api, in)
		return res, out, nil
	}
}

func addGoogleProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[AddGoogleProviderInput, AddGoogleProviderOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddGoogleProviderInput) (*mcp.CallToolResult, AddGoogleProviderOutput, error) {
		res, out := addProvider(ctx, api, AddProviderInput{
			ProjectID: in.ProjectID, Kind: "google",
			ClientID: in.ClientID, ClientSecret: in.ClientSecret, UseDevKeys: in.UseDevKeys,
		})
		return res, out, nil
	}
}

// addProvider checks the input for its kind, so a refusal never costs an API
// call, then adds the provider. The client secret is scrubbed from every error
// it returns.
func addProvider(ctx context.Context, api BrokerAPI, in AddProviderInput) (*mcp.CallToolResult, AddProviderOutput) {
	kind := providerKinds.canonical(in.Kind)
	if msg := checkAddProvider(in, kind); msg != "" {
		return errResult(msg), AddProviderOutput{}
	}
	label := providerLabels[kind]
	p, callback, err := api.AddProvider(ctx, in.ProjectID, platform.NewProvider{
		Kind: kind, Name: strings.TrimSpace(in.Name), Issuer: strings.TrimSpace(in.Issuer),
		OAuthID: in.ClientID, ClientSecret: in.ClientSecret, DevKeys: in.UseDevKeys,
	})
	if err != nil {
		var res *mcp.CallToolResult
		if apiErr, ok := platform.AsAPIError(err); ok && apiErr.StatusCode == 409 && in.UseDevKeys {
			// The API answers every dev keys refusal with the same conflict code, so
			// the hint names the likely causes and the API's own message follows.
			res = errResult("Could not use dev keys. They work only on development projects in regions that offer them, and the project may already have a " + label + " provider (check with skycloak_list_providers). For a production project, create an OAuth client at the provider and pass its id and secret as client_id and client_secret. " + err.Error())
		} else {
			res = platformToolError(err)
		}
		return redactSecret(res, in.ClientSecret), AddProviderOutput{}
	}
	if in.UseDevKeys {
		text := fmt.Sprintf("Added the %s provider with dev keys (id %s). No redirect URI needs registering at %s. The %s button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. Dev keys are for trying things out: use your own keys for production.", label, p.ID, label, label)
		return brokerText(text), AddProviderOutput{Provider: p}
	}
	target := "at " + label
	if kind == "oidc" {
		target = "at the provider"
	}
	text := fmt.Sprintf("Added the %s provider (id %s). Register this address %s as an authorized redirect URI:\n%s\nThe %s button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. If it does not show, call skycloak_list_providers to check that the %s provider is listed.\nIf the project is also served on a custom domain, register https://<host>%s %s as well for each such host, because each sign-in host needs its own redirect entry.", label, p.ID, target, callback, label, label, platform.CallbackPath, target)
	return brokerText(text), AddProviderOutput{Provider: p, CallbackURL: callback}
}

// checkAddProvider returns what is wrong with the input, or "" when the call
// can go to the API. Each message names the field to fix.
func checkAddProvider(in AddProviderInput, kind string) string {
	switch {
	case in.ProjectID == "":
		return "project_id is required"
	case kind == "":
		return "kind is required: one of " + strings.Join(providerKinds.values, ", ")
	case !slices.Contains(providerKinds.values, kind):
		return fmt.Sprintf("kind %q is not a provider kind: use one of %s", in.Kind, strings.Join(providerKinds.values, ", "))
	case in.UseDevKeys && !slices.Contains(devKeyKinds, kind):
		return fmt.Sprintf("use_dev_keys is only for kind %s; for kind %s, leave it out and pass client_id and client_secret.", strings.Join(devKeyKinds, " and "), kind)
	case in.UseDevKeys && (in.ClientID != "" || in.ClientSecret != ""):
		return "With use_dev_keys=true, leave out client_id and client_secret. To use your own keys, set use_dev_keys=false."
	case kind == "oidc" && strings.TrimSpace(in.Name) == "":
		return "name is required for kind oidc"
	case kind == "oidc" && strings.TrimSpace(in.Issuer) == "":
		return "issuer is required for kind oidc"
	case kind != "oidc" && strings.TrimSpace(in.Issuer) != "":
		return "issuer is only for kind oidc; the issuer of kind " + kind + " is fixed, so leave it out"
	case in.UseDevKeys:
		return ""
	case in.ClientID == "":
		return "client_id is required unless use_dev_keys is true"
	case in.ClientSecret == "":
		return "client_secret is required unless use_dev_keys is true"
	}
	return ""
}

// redactSecret takes the client secret out of an error result, in case the API
// or a transport error repeats the request.
func redactSecret(res *mcp.CallToolResult, secret string) *mcp.CallToolResult {
	if secret == "" {
		return res
	}
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			t.Text = strings.ReplaceAll(t.Text, secret, "[redacted]")
		}
	}
	return res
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
