package tools

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// BrokerAPI is the part of the Platform client the sign-in provider tools use.
type BrokerAPI interface {
	ListProviders(ctx context.Context, projectID string) ([]platform.Provider, error)
	AddProvider(ctx context.Context, projectID string, p platform.NewProvider) (platform.Provider, string, error)
	AddGithubProvider(ctx context.Context, projectID, clientID, clientSecret string) (platform.Provider, string, error)
	AddGithubDevKeysProvider(ctx context.Context, projectID string) (platform.Provider, error)
	DeleteProvider(ctx context.Context, projectID, providerID string) error
	GetBrokerSetting(ctx context.Context, projectID string) (platform.BrokerSetting, error)
	SetBrokerSetting(ctx context.Context, projectID string, enabled bool) (platform.BrokerSetting, error)
}

func registerBrokerTools(s *mcp.Server, api BrokerAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_providers",
		Description: "List the sign-in providers of a project, such as Google or GitHub. The client secret is never shown. To add one, call skycloak_add_provider.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List providers"},
	}, listProvidersHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_broker_setting",
		Description: "Read whether a project's broker is on (enabled). On, the sign-in page asks for an email first and sends the person to the provider a rule names; off, it is the password sign-in page. A provider's button shows either way.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get broker setting"},
	}, getBrokerSettingHandler(api))

	if allowWrites {
		addTool(s, &mcp.Tool{
			Name: "skycloak_add_provider",
			Description: "Add a sign-in provider to a project: use this one tool for any kind (oidc, google, microsoft or github), with kind set. To see what a project has, call skycloak_list_providers; to remove one, call skycloak_delete_provider. " +
				"Pass the OAuth client_id and client_secret created at the provider; kind oidc also needs a name and an issuer, an https address that serves an OIDC discovery document. The other kinds have a fixed issuer, so leave issuer out. " +
				"Or, for kind google or github on a development project, set use_dev_keys=true and leave out client_id and client_secret: dev keys let you try sign-in with no console step at the provider and no callback address to register. Use your own keys for production; a production project refuses dev keys, and so does a kind without them. " +
				"With your own keys, returns the callback address to register at the provider as an authorized redirect URI, or for kind github as the authorization callback URL of the OAuth app; the address is for the project's own sign-in address, and each custom domain serving sign-in needs its own https://<host>/broker/callback entry. With dev keys there is no callback address. " +
				"With kind microsoft, people of every organization may sign in unless you pass directory_id, the ID of the one directory whose people may. A project holds at most one provider of each kind except oidc. " +
				"Once it exists its button shows on the project's sign-in page, whether the broker setting is on or off; no rule and no setting change is needed. The secret is stored sealed and is never shown again.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), Title: "Add provider"},
		}, addProviderHandler(api))
		addTool(s, &mcp.Tool{
			Name: "skycloak_add_google_provider",
			Description: "Deprecated: use skycloak_add_provider with kind google; this tool goes in the following release. " +
				"Add Google sign-in to a project. By default it uses Skycloak dev keys: leave out client_id and client_secret and there is no Google console step and no redirect URI to register. Dev keys work on development projects only; use your own keys for production. " +
				"To use your own keys, give both client_id and client_secret, created at Google; giving only one is refused. With your own keys, returns the callback address to register at Google as an authorized redirect URI; the address is for the project's own sign-in address, and each custom domain serving sign-in needs its own https://<host>/broker/callback entry. A project holds at most one Google provider. " +
				"Once it exists the Google button shows on the project's sign-in page, whether the broker setting is on or off; no rule and no setting change is needed. The secret is stored sealed and is never shown again.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), Title: "Add Google provider (deprecated)"},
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

// providerKinds are the kinds of sign-in provider the API accepts, as its
// BrokerProviderType schema spells them. A test compares them with the spec.
var providerKinds = apiEnum{schema: "BrokerProviderType", values: []string{"oidc", "google", "microsoft", "github"}, closed: true}

// devKeyKinds are the kinds Skycloak dev keys exist for.
var devKeyKinds = []string{"google", "github"}

// providerLabels are how the text names a kind that has a name of its own. An
// oidc provider is not here: the text calls it by the name it was given.
var providerLabels = map[string]string{"google": "Google", "microsoft": "Microsoft", "github": "GitHub"}

// AddProviderInput is the input for skycloak_add_provider. The client secret is
// a plain field because the tool has to send it; it is never echoed back.
type AddProviderInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Kind         string `json:"kind" jsonschema:"the kind of provider: oidc, google, microsoft or github"`
	Name         string `json:"name,omitempty" jsonschema:"a name for the provider; required for oidc, and left out on the others, where it is the provider's own name"`
	Issuer       string `json:"issuer,omitempty" jsonschema:"the provider's issuer, an https address that serves an OIDC discovery document; required for oidc and left out on the other kinds"`
	DirectoryID  string `json:"directory_id,omitempty" jsonschema:"optional, for microsoft only: the ID of the one directory whose people may sign in; left out, people of every organization may"`
	ClientID     string `json:"client_id,omitempty" jsonschema:"the OAuth client ID created at the provider; required unless use_dev_keys is true, and then left out"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"the OAuth client secret created at the provider; required unless use_dev_keys is true, and then left out"`
	UseDevKeys   bool   `json:"use_dev_keys,omitempty" jsonschema:"true to use Skycloak dev keys instead of your own OAuth client; google and github on a development project only"`
}

// AddProviderOutput is the new provider and where to register it.
type AddProviderOutput struct {
	Provider    platform.Provider `json:"provider"`
	CallbackURL string            `json:"callback_url,omitempty" jsonschema:"the address to register at the provider as an authorized redirect URI, or at GitHub as the authorization callback URL; empty with dev keys, which need none"`
}

// AddGoogleProviderInput is the input for skycloak_add_google_provider, the
// deprecated form of skycloak_add_provider with kind google.
type AddGoogleProviderInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	ClientID     string `json:"client_id,omitempty" jsonschema:"optional: the OAuth client ID created at Google; give it together with client_secret to use your own keys, or leave both out to use Skycloak dev keys"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"optional: the OAuth client secret created at Google; give it together with client_id to use your own keys, or leave both out to use Skycloak dev keys"`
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

// AddGithubProviderInput is the input for skycloak_add_github_provider. The
// client secret is a plain field because the tool has to send it; it is never
// echoed back.
type AddGithubProviderInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	ClientID     string `json:"client_id,omitempty" jsonschema:"optional: the OAuth app client ID created at GitHub; give it together with client_secret to use your own keys, or leave both out to use Skycloak dev keys"`
	ClientSecret string `json:"client_secret,omitempty" jsonschema:"optional: the OAuth app client secret created at GitHub; give it together with client_id to use your own keys, or leave both out to use Skycloak dev keys"`
}

// AddGithubProviderOutput is the new provider and where to register it.
type AddGithubProviderOutput struct {
	Provider    platform.Provider `json:"provider"`
	CallbackURL string            `json:"callback_url,omitempty" jsonschema:"the address to register at GitHub as the authorization callback URL; empty with dev keys, which need none"`
}

// providerTerms are the words a provider's own console uses, so a person finds
// there what the text tells them to set.
type providerTerms struct {
	callbackKind string // what the provider calls the registered address, with its article
	callbackName string // the same term without an article
	entryName    string // what a registered address is called as an entry in the provider's list
	keyKind      string // what the provider calls the app that holds the keys
}

// githubTerms are GitHub's words, and commonTerms those of every other kind.
var (
	commonTerms = providerTerms{callbackKind: "an authorized redirect URI", callbackName: "redirect URI", entryName: "redirect entry", keyKind: "OAuth client"}
	githubTerms = providerTerms{callbackKind: "the authorization callback URL", callbackName: "authorization callback URL", entryName: "authorization callback URL entry", keyKind: "OAuth app"}
)

// socialProvider is how the GitHub tool names its provider and adds it.
type socialProvider struct {
	providerTerms
	name   string // as shown to people: GitHub
	addOwn func(ctx context.Context, projectID, clientID, clientSecret string) (platform.Provider, string, error)
	addDev func(ctx context.Context, projectID string) (platform.Provider, error)
}

func addGoogleProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[AddGoogleProviderInput, AddGoogleProviderOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddGoogleProviderInput) (*mcp.CallToolResult, AddGoogleProviderOutput, error) {
		clientID, clientSecret := strings.TrimSpace(in.ClientID), strings.TrimSpace(in.ClientSecret)
		if msg := oneKeyRefusal(clientID, clientSecret); in.ProjectID != "" && msg != "" {
			return errResult(msg), AddGoogleProviderOutput{}, nil
		}
		// This tool has no use_dev_keys input: leaving both keys out asks for them.
		res, out := addProvider(ctx, api, AddProviderInput{
			ProjectID: in.ProjectID, Kind: "google",
			ClientID: clientID, ClientSecret: clientSecret, UseDevKeys: clientID == "" && clientSecret == "",
		})
		return res, out, nil
	}
}

func addGithubProviderHandler(api BrokerAPI) mcp.ToolHandlerFor[AddGithubProviderInput, AddGithubProviderOutput] {
	sp := socialProvider{providerTerms: githubTerms, name: "GitHub", addOwn: api.AddGithubProvider, addDev: api.AddGithubDevKeysProvider}
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddGithubProviderInput) (*mcp.CallToolResult, AddGithubProviderOutput, error) {
		res, p, callback := addSocialProvider(ctx, sp, in.ProjectID, in.ClientID, in.ClientSecret)
		return res, AddGithubProviderOutput{Provider: p, CallbackURL: callback}, nil
	}
}

// oneKeyRefusal returns why only one of the two keys is refused, or "" when both
// or neither are given.
func oneKeyRefusal(clientID, clientSecret string) string {
	switch {
	case clientID == "" && clientSecret != "":
		return "client_secret was given without client_id. Give both to use your own keys, or leave both out to use Skycloak dev keys."
	case clientID != "" && clientSecret == "":
		return "client_id was given without client_secret. Give both to use your own keys, or leave both out to use Skycloak dev keys."
	}
	return ""
}

// addSocialProvider adds a GitHub provider: with dev keys when no key
// is given, with the given keys when both are, and refused when only one is.
// The secret is sent to the API and never appears in the result.
func addSocialProvider(ctx context.Context, sp socialProvider, projectID, clientID, clientSecret string) (*mcp.CallToolResult, platform.Provider, string) {
	clientID = strings.TrimSpace(clientID)
	clientSecret = strings.TrimSpace(clientSecret)
	if projectID == "" {
		return errResult("project_id is required"), platform.Provider{}, ""
	}
	if msg := oneKeyRefusal(clientID, clientSecret); msg != "" {
		return errResult(msg), platform.Provider{}, ""
	}
	if clientID == "" {
		return addSocialDevKeys(ctx, sp, projectID)
	}
	p, callback, err := sp.addOwn(ctx, projectID, clientID, clientSecret)
	if err != nil {
		return redactSecret(platformToolError(err), clientSecret), platform.Provider{}, ""
	}
	text := fmt.Sprintf("Added the %[1]s provider with your own keys (id %[2]s). Register this address at %[1]s as %[3]s:\n%[4]s\nThe %[1]s button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. If it does not show, call skycloak_list_providers to check that the %[1]s provider is listed.\nIf the project is also served on a custom domain, register https://<host>%[5]s at %[1]s as well for each such host, because each sign-in host needs its own %[6]s.", sp.name, p.ID, sp.callbackKind, callback, platform.CallbackPath, sp.entryName)
	return brokerText(text), p, callback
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

// addProvider checks the input for its kind, so a refusal never costs an API
// call, then adds the provider. The client secret is scrubbed from every error
// it returns.
func addProvider(ctx context.Context, api BrokerAPI, in AddProviderInput) (*mcp.CallToolResult, AddProviderOutput) {
	kind := providerKinds.canonical(in.Kind)
	in.ClientID, in.ClientSecret = strings.TrimSpace(in.ClientID), strings.TrimSpace(in.ClientSecret)
	if msg := checkAddProvider(in, kind); msg != "" {
		return errResult(msg), AddProviderOutput{}
	}
	label, target, terms := providerLabels[kind], "at "+providerLabels[kind], commonTerms
	switch kind {
	case "oidc":
		// A project may hold several oidc providers, so the kind would not say
		// which one was added or whose button to look for.
		label, target = strings.TrimSpace(in.Name), "at the provider"
	case "github":
		terms = githubTerms
	}
	p, callback, err := api.AddProvider(ctx, in.ProjectID, platform.NewProvider{
		Kind: kind, Name: strings.TrimSpace(in.Name), Issuer: strings.TrimSpace(in.Issuer), DirectoryID: strings.TrimSpace(in.DirectoryID),
		OAuthID: in.ClientID, ClientSecret: in.ClientSecret, DevKeys: in.UseDevKeys,
	})
	if err != nil {
		var res *mcp.CallToolResult
		if apiErr, ok := platform.AsAPIError(err); ok && apiErr.StatusCode == 409 && in.UseDevKeys {
			// The API answers every dev keys refusal with the same conflict code, so
			// the hint names the likely causes and the API's own message follows.
			res = errResult("Could not use dev keys. They work only on development projects in regions that offer them, and the project may already have a " + label + " provider (check with skycloak_list_providers). For a production project, create an " + terms.keyKind + " " + target + " and pass its id and secret as client_id and client_secret. " + err.Error())
		} else {
			res = platformToolError(err)
		}
		return redactSecret(res, in.ClientSecret), AddProviderOutput{}
	}
	if in.UseDevKeys {
		text := fmt.Sprintf("Added the %s provider with dev keys (id %s). No %s needs registering at %s. The %s button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. Dev keys are for trying things out: use your own keys for production.", label, p.ID, terms.callbackName, label, label)
		return brokerText(text), AddProviderOutput{Provider: p}
	}
	text := fmt.Sprintf("Added the %s provider with your own keys (id %s). Register this address %s as %s:\n%s\nThe %s button shows on the project's sign-in page whether the broker setting is on or off; open a sign-in from one of the project's apps to see it. If it does not show, call skycloak_list_providers to check that the %s provider is listed.\nIf the project is also served on a custom domain, register https://<host>%s %s as well for each such host, because each sign-in host needs its own %s.", label, p.ID, target, terms.callbackKind, callback, label, label, platform.CallbackPath, target, terms.entryName)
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
	case kind != "microsoft" && strings.TrimSpace(in.DirectoryID) != "":
		return "directory_id is only for kind microsoft; for kind " + kind + ", leave it out"
	case in.UseDevKeys:
		return ""
	case in.ClientID == "":
		return "client_id is required unless use_dev_keys is true"
	case in.ClientSecret == "":
		return "client_secret is required unless use_dev_keys is true"
	}
	return ""
}

// shortSecret is the length in bytes below which a client secret is redacted
// only where it stands alone. The API accepts a secret of one character, and
// replacing every "a" would leave an error nobody can read and give the secret
// away by the letters that are missing.
const shortSecret = 8

// redactSecret takes the client secret out of an error result, in case the API
// or a transport error repeats the request.
func redactSecret(res *mcp.CallToolResult, secret string) *mcp.CallToolResult {
	if secret == "" {
		return res
	}
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			t.Text = redactText(t.Text, secret)
		}
	}
	return res
}

// redactText replaces the secret in text: everywhere when it is long enough not
// to be part of a word by chance, and otherwise only where no letter, digit or
// underscore touches it, as in client_secret=abc or "abc".
func redactText(text, secret string) string {
	const mark = "[redacted]"
	if len(secret) >= shortSecret {
		return strings.ReplaceAll(text, secret, mark)
	}
	inWord := func(r rune) bool { return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r) }
	var b strings.Builder
	copied, from := 0, 0
	for {
		i := strings.Index(text[from:], secret)
		if i < 0 {
			b.WriteString(text[copied:])
			return b.String()
		}
		start, end := from+i, from+i+len(secret)
		before, _ := utf8.DecodeLastRuneInString(text[:start])
		after, _ := utf8.DecodeRuneInString(text[end:])
		if inWord(before) || inWord(after) {
			_, size := utf8.DecodeRuneInString(text[start:])
			from = start + size
			continue
		}
		b.WriteString(text[copied:start])
		b.WriteString(mark)
		copied, from = end, end
	}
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
