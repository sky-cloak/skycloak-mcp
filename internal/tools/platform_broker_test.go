package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// stubBroker records what the broker tools send and answers what the test set.
type stubBroker struct {
	providers []platform.Provider
	callback  string
	setting   platform.BrokerSetting
	err       error

	calls []string
}

func (s *stubBroker) ListProviders(_ context.Context, project string) ([]platform.Provider, error) {
	s.calls = append(s.calls, "list "+project)
	return s.providers, s.err
}

func (s *stubBroker) AddProvider(_ context.Context, project string, p platform.NewProvider) (platform.Provider, string, error) {
	call := fmt.Sprintf("add %s %s id=%s secret=%s name=%s issuer=%s dev=%t", project, p.Kind, p.OAuthID, p.ClientSecret, p.Name, p.Issuer, p.DevKeys)
	if p.DirectoryID != "" {
		call += " directory=" + p.DirectoryID
	}
	s.calls = append(s.calls, call)
	callback := s.callback
	if p.DevKeys {
		callback = ""
	}
	name := p.Name
	if name == "" {
		name = providerLabels[p.Kind]
	}
	return platform.Provider{ID: "prov-1", Name: name, Type: p.Kind, ClientID: p.OAuthID, DevKeys: p.DevKeys}, callback, s.err
}

func (s *stubBroker) AddGithubProvider(_ context.Context, project, id, secret string) (platform.Provider, string, error) {
	s.calls = append(s.calls, "add-github "+project+" "+id+" "+secret)
	return platform.Provider{ID: "prov-2", Name: "GitHub", Type: "github", ClientID: id}, s.callback, s.err
}

func (s *stubBroker) AddGithubDevKeysProvider(_ context.Context, project string) (platform.Provider, error) {
	s.calls = append(s.calls, "devkeys-github "+project)
	return platform.Provider{ID: "prov-2", Name: "GitHub", Type: "github", DevKeys: true}, s.err
}

func (s *stubBroker) DeleteProvider(_ context.Context, project, provider string) error {
	s.calls = append(s.calls, "delete "+project+" "+provider)
	return s.err
}

func (s *stubBroker) GetBrokerSetting(_ context.Context, project string) (platform.BrokerSetting, error) {
	s.calls = append(s.calls, "get "+project)
	return s.setting, s.err
}

func (s *stubBroker) SetBrokerSetting(_ context.Context, project string, enabled bool) (platform.BrokerSetting, error) {
	s.calls = append(s.calls, "set "+project)
	return platform.BrokerSetting{Enabled: enabled}, s.err
}

func TestAddGoogleProviderRegisteredTool(t *testing.T) {
	tool := advertisedTools(t)["skycloak_add_google_provider"]
	if tool == nil {
		t.Fatal("skycloak_add_google_provider is not registered")
	}
	if !strings.Contains(tool.Description, "By default it uses Skycloak dev keys") {
		t.Errorf("description does not say dev keys are the default: %q", tool.Description)
	}
	raw, err := json.Marshal(tool.InputSchema)
	if err != nil {
		t.Fatal(err)
	}
	var schema struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if err := json.Unmarshal(raw, &schema); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"client_id", "client_secret"} {
		if _, ok := schema.Properties[key]; !ok || slices.Contains(schema.Required, key) {
			t.Errorf("%s must be an optional property", key)
		}
	}
	if _, ok := schema.Properties["use_dev_keys"]; ok || slices.Contains(schema.Required, "use_dev_keys") {
		t.Error("schema includes use_dev_keys")
	}
}

func TestAddGoogleProviderReturnsCallback(t *testing.T) {
	b := &stubBroker{callback: "https://acme.example.test/broker/callback"}
	res, out, err := addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p1", ClientID: " cid\t", ClientSecret: "\ncsecret "})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if out.CallbackURL != b.callback || out.Provider.Type != "google" {
		t.Fatalf("out = %+v", out)
	}
	if !strings.Contains(resultText(res), b.callback) {
		t.Fatalf("text %q lacks the callback address", resultText(res))
	}
	if !strings.Contains(resultText(res), "custom domain") || !strings.Contains(resultText(res), "https://<host>/broker/callback") {
		t.Fatalf("text %q does not say each custom domain needs its own redirect entry", resultText(res))
	}
	// The button needs only the provider, so the text must not send the person to the broker setting.
	if txt := resultText(res); !strings.Contains(txt, "whether the broker setting is on or off") || !strings.Contains(txt, "skycloak_list_providers") {
		t.Fatalf("text %q does not say the button shows with the setting on or off and what to call if it does not", txt)
	}
	if !strings.Contains(resultText(res), "with your own keys") {
		t.Fatalf("text %q does not say own keys are in use", resultText(res))
	}
	if strings.Contains(resultText(res), "csecret") {
		t.Fatal("the client secret was echoed in the output")
	}
	if len(b.calls) != 1 || b.calls[0] != "add p1 google id=cid secret=csecret name= issuer= dev=false" {
		t.Fatalf("calls = %v", b.calls)
	}
}

func TestAddGoogleProviderNeedsProject(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   AddGoogleProviderInput
	}{
		{name: "dev keys"},
		{name: "own keys", in: AddGoogleProviderInput{ClientID: "c", ClientSecret: "s"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBroker{}
			res, _, err := addGoogleProviderHandler(b)(t.Context(), nil, tc.in)
			if err != nil || !res.IsError || len(b.calls) != 0 {
				t.Fatalf("res=%+v err=%v calls=%v", res, err, b.calls)
			}
			if txt := resultText(res); !strings.Contains(txt, "project_id is required") {
				t.Fatalf("text %q does not say project_id is required", txt)
			}
		})
	}
}

func TestAddGoogleProviderDevKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   AddGoogleProviderInput
	}{
		{name: "omitted keys", in: AddGoogleProviderInput{ProjectID: "p1"}},
		{name: "whitespace-only keys", in: AddGoogleProviderInput{ProjectID: "p1", ClientID: " \t", ClientSecret: "\n "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBroker{}
			res, out, err := addGoogleProviderHandler(b)(t.Context(), nil, tc.in)
			if err != nil || res.IsError {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if len(b.calls) != 1 || b.calls[0] != "add p1 google id= secret= name= issuer= dev=true" {
				t.Fatalf("calls = %v", b.calls)
			}
			if txt := resultText(res); !strings.Contains(txt, "with dev keys") {
				t.Fatalf("text %q does not say dev keys are in use", txt)
			}
			if !out.Provider.DevKeys || out.CallbackURL != "" {
				t.Fatalf("out = %+v", out)
			}
			if txt := resultText(res); !strings.Contains(txt, "No redirect URI needs registering") || strings.Contains(txt, "authorization callback") {
				t.Fatalf("text %q does not say no redirect URI needs registering", txt)
			}
		})
	}
}

func TestAddGoogleProviderOneKeyIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   AddGoogleProviderInput
		want string
	}{
		{name: "missing client secret", in: AddGoogleProviderInput{ProjectID: "p", ClientID: "c"}, want: "client_id was given without client_secret"},
		{name: "missing client id", in: AddGoogleProviderInput{ProjectID: "p", ClientSecret: "topsecret"}, want: "client_secret was given without client_id"},
		{name: "whitespace-only client secret", in: AddGoogleProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: " \n"}, want: "client_id was given without client_secret"},
		{name: "whitespace-only client id", in: AddGoogleProviderInput{ProjectID: "p", ClientID: " \t", ClientSecret: "topsecret"}, want: "client_secret was given without client_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBroker{}
			res, _, err := addGoogleProviderHandler(b)(t.Context(), nil, tc.in)
			if err != nil || !res.IsError || len(b.calls) != 0 {
				t.Fatalf("res=%+v err=%v calls=%v", res, err, b.calls)
			}
			txt := resultText(res)
			if !strings.Contains(txt, tc.want) || !strings.Contains(txt, "Give both") || strings.Contains(txt, "topsecret") {
				t.Fatalf("text %q should contain %q, ask for both keys and never show the secret", txt, tc.want)
			}
		})
	}
}

func TestAddGoogleProviderDevKeysConflict(t *testing.T) {
	for _, tc := range []struct {
		name    string
		message string
	}{
		{name: "development only", message: "Skycloak dev keys are for development projects only: use the project's own client ID and client secret."},
		{name: "provider already exists", message: "The project already has a provider of this type."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBroker{err: &platform.APIError{StatusCode: 409, Code: "conflict", Message: tc.message}}
			res, _, err := addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p"})
			if err != nil || !res.IsError {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			txt := resultText(res)
			for _, want := range []string{"Could not use dev keys", "development projects in regions that offer them", "already have a Google provider", "create an OAuth client at Google", "client_id and client_secret", "409", tc.message} {
				if !strings.Contains(txt, want) {
					t.Errorf("text %q lacks %q", txt, want)
				}
			}
		})
	}
}

func TestAddGoogleProviderDevKeysOtherError(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 404, Code: "not_found", Message: "No such project."}}
	res, _, _ := addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p"})
	if txt := resultText(res); !res.IsError || strings.Contains(txt, "dev keys") || !strings.Contains(txt, "No such project.") {
		t.Fatalf("text %q", txt)
	}
}

func TestListProvidersMarksDevKeys(t *testing.T) {
	b := &stubBroker{providers: []platform.Provider{{ID: "prov-1", Name: "Google", Type: "google", DevKeys: true}}}
	res, _, _ := listProvidersHandler(b)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if txt := resultText(res); !strings.Contains(txt, "Google (google, dev keys), id prov-1") {
		t.Fatalf("text %q", txt)
	}
}

func TestAddGoogleProviderRefusal(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 409, Code: "provider_exists", Message: "The project already has a google provider."}}
	res, _, err := addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: "secret-value"})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	txt := resultText(res)
	for _, want := range []string{"409", "provider_exists", "already has a google provider"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestListProvidersHandler(t *testing.T) {
	b := &stubBroker{providers: []platform.Provider{{ID: "prov-1", Name: "Google", Type: "google"}}}
	res, out, err := listProvidersHandler(b)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(out.Providers) != 1 || !strings.Contains(resultText(res), "Google (google), id prov-1") {
		t.Fatalf("out=%+v text=%q", out, resultText(res))
	}
	res, _, _ = listProvidersHandler(b)(t.Context(), nil, ProjectInput{})
	if !res.IsError {
		t.Fatal("no project_id was accepted")
	}
}

func TestDeleteProviderRequiresConfirm(t *testing.T) {
	b := &stubBroker{}
	res, _, err := deleteProviderHandler(b)(t.Context(), nil, DeleteProviderInput{ProjectID: "p", ProviderID: "x"})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "confirm=true") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(b.calls) != 0 {
		t.Fatalf("deleted without confirm: %v", b.calls)
	}
	res, _, err = deleteProviderHandler(b)(t.Context(), nil, DeleteProviderInput{ProjectID: "p", ProviderID: "x", Confirm: true})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(b.calls) != 1 || b.calls[0] != "delete p x" {
		t.Fatalf("calls = %v", b.calls)
	}
}

func TestDeleteProviderRefusal(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 409, Code: "provider_in_use", Message: "A rule names this provider."}}
	res, _, _ := deleteProviderHandler(b)(t.Context(), nil, DeleteProviderInput{ProjectID: "p", ProviderID: "x", Confirm: true})
	if !res.IsError || !strings.Contains(resultText(res), "A rule names this provider.") {
		t.Fatalf("res=%+v", res)
	}
}

func TestBrokerSettingReadAndSet(t *testing.T) {
	b := &stubBroker{setting: platform.BrokerSetting{Enabled: true}}
	res, out, err := getBrokerSettingHandler(b)(t.Context(), nil, ProjectInput{ProjectID: "p"})
	if err != nil || res.IsError || !out.Enabled {
		t.Fatalf("res=%+v out=%+v err=%v", res, out, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "asks for an email first") {
		t.Fatalf("on text %q does not say what the setting does", txt)
	}
	res, out, err = setBrokerSettingHandler(b)(t.Context(), nil, SetBrokerSettingInput{ProjectID: "p", Enabled: false})
	if err != nil || out.Enabled {
		t.Fatalf("out=%+v err=%v", out, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "password sign-in page") {
		t.Fatalf("off text %q does not say what the setting does", txt)
	}
	res, _, _ = setBrokerSettingHandler(b)(t.Context(), nil, SetBrokerSettingInput{Enabled: true})
	if !res.IsError {
		t.Fatal("no project_id was accepted")
	}
}

func TestBrokerSettingTransportFailure(t *testing.T) {
	b := &stubBroker{err: errors.New("dial tcp: refused")}
	res, _, err := getBrokerSettingHandler(b)(t.Context(), nil, ProjectInput{ProjectID: "p"})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "refused") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func addProviderCall(b *stubBroker, in AddProviderInput) (*mcp.CallToolResult, AddProviderOutput) {
	res, out, _ := addProviderHandler(b)(context.Background(), nil, in)
	return res, out
}

func TestAddProviderEachKind(t *testing.T) {
	cb := "https://acme.example.test/broker/callback"
	cases := []struct {
		in   AddProviderInput
		call string
		text string
		as   string // what the text calls the address to register
	}{
		{AddProviderInput{ProjectID: "p", Kind: "google", ClientID: "cid", ClientSecret: "csecret"}, "add p google id=cid secret=csecret name= issuer= dev=false", "Added the Google provider", "as an authorized redirect URI:"},
		{AddProviderInput{ProjectID: "p", Kind: "github", ClientID: "cid", ClientSecret: "csecret"}, "add p github id=cid secret=csecret name= issuer= dev=false", "Added the GitHub provider", "as the authorization callback URL:"},
		{AddProviderInput{ProjectID: "p", Kind: "microsoft", ClientID: "cid", ClientSecret: "csecret"}, "add p microsoft id=cid secret=csecret name= issuer= dev=false", "Added the Microsoft provider", "as an authorized redirect URI:"},
		{AddProviderInput{ProjectID: "p", Kind: "microsoft", DirectoryID: " 44444444-4444-4444-4444-444444444444\n", ClientID: "cid", ClientSecret: "csecret"}, "add p microsoft id=cid secret=csecret name= issuer= dev=false directory=44444444-4444-4444-4444-444444444444", "Added the Microsoft provider", "as an authorized redirect URI:"},
		{AddProviderInput{ProjectID: "p", Kind: "oidc", Name: "Corp", Issuer: "https://idp.example.test", ClientID: "cid", ClientSecret: "csecret"}, "add p oidc id=cid secret=csecret name=Corp issuer=https://idp.example.test dev=false", "Added the Corp provider", "as an authorized redirect URI:"},
		{AddProviderInput{ProjectID: "p", Kind: " GitHub ", ClientID: "cid", ClientSecret: "csecret"}, "add p github id=cid secret=csecret name= issuer= dev=false", "Added the GitHub provider", "as the authorization callback URL:"},
	}
	for _, tc := range cases {
		b := &stubBroker{callback: cb}
		res, out := addProviderCall(b, tc.in)
		txt := resultText(res)
		if res.IsError || out.CallbackURL != cb || len(b.calls) != 1 || b.calls[0] != tc.call {
			t.Fatalf("%s: res=%q out=%+v calls=%v", tc.in.Kind, txt, out, b.calls)
		}
		for _, want := range []string{tc.text, tc.as, cb, "custom domain", "https://<host>/broker/callback"} {
			if !strings.Contains(txt, want) {
				t.Errorf("%s: text %q lacks %q", tc.in.Kind, txt, want)
			}
		}
		if strings.Contains(txt, "csecret") {
			t.Errorf("%s: the secret is in the output", tc.in.Kind)
		}
	}
}

// A project can hold several oidc providers, so the text calls each by the name
// it was given, not by its kind.
func TestAddProviderOIDCIsCalledByItsName(t *testing.T) {
	b := &stubBroker{callback: "https://acme.example.test/broker/callback"}
	res, _ := addProviderCall(b, AddProviderInput{ProjectID: "p", Kind: "oidc", Name: " Corp ", Issuer: "https://idp.example.test", ClientID: "cid", ClientSecret: "csecret"})
	txt := resultText(res)
	for _, want := range []string{"Added the Corp provider", "The Corp button", "the Corp provider is listed", "Register this address at the provider"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
	if strings.Contains(txt, "OIDC") {
		t.Errorf("text %q names the kind instead of the provider", txt)
	}
}

func TestAddProviderDevKeysOnGoogleAndGitHub(t *testing.T) {
	for kind, unregistered := range map[string]string{
		"google": "No redirect URI needs registering at Google",
		"github": "No authorization callback URL needs registering at GitHub",
	} {
		b := &stubBroker{callback: "https://acme.example.test/broker/callback"}
		res, out := addProviderCall(b, AddProviderInput{ProjectID: "p", Kind: kind, UseDevKeys: true})
		txt := resultText(res)
		want := "add p " + kind + " id= secret= name= issuer= dev=true"
		if res.IsError || len(b.calls) != 1 || b.calls[0] != want {
			t.Fatalf("%s: res=%q calls=%v", kind, txt, b.calls)
		}
		if out.CallbackURL != "" || !out.Provider.DevKeys || strings.Contains(txt, "/broker/callback") {
			t.Errorf("%s: out=%+v text=%q", kind, out, txt)
		}
		if !strings.Contains(txt, unregistered) {
			t.Errorf("%s: text %q does not say nothing needs registering", kind, txt)
		}
	}
}

// GitHub's console asks for an authorization callback URL and keeps the keys in
// an OAuth app, so kind github uses those words, the same as the GitHub tool.
func TestAddProviderKindGithubReadsLikeTheGithubTool(t *testing.T) {
	refused := &platform.APIError{StatusCode: 409, Code: "conflict", Message: "Skycloak dev keys are for development projects only."}
	for _, tc := range []struct {
		name string
		key  string // the client ID and secret, or "" for dev keys
		err  error
		want string
	}{
		{"own keys", "own-key", nil, "its own authorization callback URL entry"},
		{"dev keys", "", nil, "No authorization callback URL needs registering"},
		{"dev keys refused", "", refused, "create an OAuth app at GitHub"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBroker{callback: "https://acme.example.test/broker/callback", err: tc.err}
			res, _ := addProviderCall(b, AddProviderInput{ProjectID: "p", Kind: "github", ClientID: tc.key, ClientSecret: tc.key, UseDevKeys: tc.key == ""})
			tool, _, _ := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p", ClientID: tc.key, ClientSecret: tc.key})
			txt := resultText(res)
			if !strings.Contains(txt, tc.want) || strings.Contains(txt, "redirect") || strings.Contains(txt, "OAuth client") {
				t.Errorf("text %q does not use GitHub's words, such as %q", txt, tc.want)
			}
			// The stub gives the two tools different provider IDs.
			if same := strings.ReplaceAll(resultText(tool), "prov-2", "prov-1"); txt != same {
				t.Errorf("kind github says %q, the GitHub tool says %q", txt, same)
			}
		})
	}
}

func TestAddProviderRefusedBeforeAnyCall(t *testing.T) {
	cases := []struct {
		in   AddProviderInput
		want string
	}{
		{AddProviderInput{Kind: "google", ClientID: "c", ClientSecret: "secret-value"}, "project_id"},
		{AddProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: "secret-value"}, "kind is required"},
		{AddProviderInput{ProjectID: "p", Kind: "apple", ClientID: "c", ClientSecret: "secret-value"}, "not a provider kind"},
		{AddProviderInput{ProjectID: "p", Kind: "google", ClientSecret: "secret-value"}, "client_id"},
		{AddProviderInput{ProjectID: "p", Kind: "github", ClientID: "c"}, "client_secret"},
		{AddProviderInput{ProjectID: "p", Kind: "oidc", Issuer: "https://i.example.test", ClientID: "c", ClientSecret: "secret-value"}, "name is required for kind oidc"},
		{AddProviderInput{ProjectID: "p", Kind: "oidc", Name: "Corp", ClientID: "c", ClientSecret: "secret-value"}, "issuer is required for kind oidc"},
		{AddProviderInput{ProjectID: "p", Kind: "google", Issuer: "https://i.example.test", ClientID: "c", ClientSecret: "secret-value"}, "issuer is only for kind oidc"},
		{AddProviderInput{ProjectID: "p", Kind: "google", DirectoryID: "d", ClientID: "c", ClientSecret: "secret-value"}, "directory_id is only for kind microsoft"},
		{AddProviderInput{ProjectID: "p", Kind: "github", DirectoryID: "d", UseDevKeys: true}, "directory_id is only for kind microsoft"},
		{AddProviderInput{ProjectID: "p", Kind: "oidc", Name: "Corp", Issuer: "https://i.example.test", DirectoryID: "d", ClientID: "c", ClientSecret: "secret-value"}, "directory_id is only for kind microsoft"},
		{AddProviderInput{ProjectID: "p", Kind: "oidc", Name: "Corp", UseDevKeys: true}, "use_dev_keys is only for kind google and github"},
		{AddProviderInput{ProjectID: "p", Kind: "microsoft", UseDevKeys: true}, "use_dev_keys is only for kind google and github"},
		{AddProviderInput{ProjectID: "p", Kind: "github", UseDevKeys: true, ClientID: "c"}, "leave out client_id and client_secret"},
		{AddProviderInput{ProjectID: "p", Kind: "google", UseDevKeys: true, ClientSecret: "secret-value"}, "leave out client_id and client_secret"},
	}
	for _, tc := range cases {
		b := &stubBroker{}
		res, _ := addProviderCall(b, tc.in)
		if !res.IsError || len(b.calls) != 0 || !strings.Contains(resultText(res), tc.want) {
			t.Errorf("%+v: res=%q calls=%v, want an error naming %q", tc.in, resultText(res), b.calls, tc.want)
		}
		if strings.Contains(resultText(res), "secret-value") {
			t.Error("the secret is in the error")
		}
	}
}

func TestAddProviderRefusalShowsStatusCodeAndMessage(t *testing.T) {
	for _, tc := range []struct {
		in   AddProviderInput
		code string
		msg  string
		echo string // what the API repeats of the request after msg
	}{
		{AddProviderInput{ProjectID: "p", Kind: "github", UseDevKeys: true}, "conflict", "Skycloak dev keys are for development projects only.", ""},
		{AddProviderInput{ProjectID: "p", Kind: "github", ClientID: "c", ClientSecret: "secret-value"}, "provider_exists", "The project already has a github provider.", " Sent: secret-value."},
	} {
		b := &stubBroker{err: &platform.APIError{StatusCode: 409, Code: tc.code, Message: tc.msg + tc.echo}}
		res, _ := addProviderCall(b, tc.in)
		txt := resultText(res)
		for _, want := range []string{"409", tc.code, tc.msg} {
			if !res.IsError || !strings.Contains(txt, want) {
				t.Errorf("text %q lacks %q", txt, want)
			}
		}
		if strings.Contains(txt, "secret-value") {
			t.Errorf("text %q shows the secret", txt)
		}
	}
}

func TestAddProviderNeverShowsTheSecret(t *testing.T) {
	b := &stubBroker{err: errors.New("request failed: client_secret=secret-value was refused")}
	res, _ := addProviderCall(b, AddProviderInput{ProjectID: "p", Kind: "google", ClientID: "c", ClientSecret: "secret-value"})
	if txt := resultText(res); !res.IsError || strings.Contains(txt, "secret-value") {
		t.Fatalf("text %q", txt)
	}
	res, _, _ = addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: "secret-value"})
	if txt := resultText(res); !res.IsError || strings.Contains(txt, "secret-value") {
		t.Fatalf("google alias: text %q", txt)
	}
	res, _, _ = addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: "secret-value"})
	if txt := resultText(res); !res.IsError || strings.Contains(txt, "secret-value") {
		t.Fatalf("github tool: text %q", txt)
	}
}

// A short secret is part of many words by chance, so only a copy of it that
// stands alone is redacted and the rest of the error stays readable.
func TestRedactText(t *testing.T) {
	for _, tc := range []struct {
		name, text, secret, want string
	}{
		{"long secret", "client_secret=secret-value was refused", "secret-value", "client_secret=[redacted] was refused"},
		{"long secret inside a word", "xsecret-valuex", "secret-value", "x[redacted]x"},
		{"short secret after an equals sign", "client_secret=abc was refused", "abc", "client_secret=[redacted] was refused"},
		{"short secret in JSON", `{"clientSecret":"abc"}`, "abc", `{"clientSecret":"[redacted]"}`},
		{"short secret at both ends", "abc abc,abc", "abc", "[redacted] [redacted],[redacted]"},
		{"one letter inside words", "bad request: a=e", "e", "bad request: a=[redacted]"},
		{"part of a field name", "client_id is required", "id", "client_id is required"},
		{"next to letters outside ASCII", "\u00e9ab\u00e9 ab", "ab", "\u00e9ab\u00e9 [redacted]"},
		{"overlapping copies", "xaaa aa", "aa", "xaaa [redacted]"},
		{"not there", "No such project.", "abc", "No such project."},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := redactText(tc.text, tc.secret); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAddProviderToolDescriptions(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	registerBrokerTools(s, &stubBroker{}, true)
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(t.Context(), st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]*mcp.Tool{}
	for _, tool := range list.Tools {
		byName[tool.Name] = tool
	}
	add := byName["skycloak_add_provider"]
	if add == nil {
		t.Fatal("skycloak_add_provider is not listed")
	}
	for _, want := range []string{"any kind", "skycloak_list_providers", "skycloak_delete_provider", "for kind github as the authorization callback URL of the OAuth app", "people of every organization may sign in unless you pass directory_id"} {
		if !strings.Contains(add.Description, want) {
			t.Errorf("description lacks %q", want)
		}
	}
	if raw, _ := json.Marshal(add.InputSchema); !strings.Contains(string(raw), `"required":["project_id","kind"]`) {
		t.Errorf("input schema %s does not require project_id and kind", raw)
	}
	// Each text that lists the kinds names every one the tool accepts.
	last := len(providerKinds.values) - 1
	kinds := strings.Join(providerKinds.values[:last], ", ") + " or " + providerKinds.values[last]
	for what, text := range map[string]any{"description": add.Description, "input schema": add.InputSchema, "output schema": add.OutputSchema} {
		if raw, _ := json.Marshal(text); !strings.Contains(string(raw), kinds) {
			t.Errorf("%s does not list the kinds as %q", what, kinds)
		}
	}
	old := byName["skycloak_add_google_provider"]
	if old == nil {
		t.Fatal("skycloak_add_google_provider is not listed")
	}
	for _, want := range []string{"Deprecated", "skycloak_add_provider", "following release"} {
		if !strings.Contains(old.Description, want) {
			t.Errorf("alias description lacks %q", want)
		}
	}
}

func TestAliasMatchesKindGoogle(t *testing.T) {
	cb := "https://acme.example.test/broker/callback"
	refused := &platform.APIError{StatusCode: 409, Code: "conflict", Message: "The project already has a provider of this type."}
	for _, tc := range []struct {
		dev bool
		err error
	}{{false, nil}, {true, nil}, {false, refused}, {true, refused}} {
		dev := tc.dev
		a, b := &stubBroker{callback: cb, err: tc.err}, &stubBroker{callback: cb, err: tc.err}
		in := AddGoogleProviderInput{ProjectID: "p"}
		kin := AddProviderInput{ProjectID: "p", Kind: "google", UseDevKeys: dev}
		if !dev {
			in.ClientID, in.ClientSecret = " cid\t", "\ncsecret "
			kin.ClientID, kin.ClientSecret = " cid\t", "\ncsecret "
		}
		ares, aout, _ := addGoogleProviderHandler(a)(t.Context(), nil, in)
		kres, kout := addProviderCall(b, kin)
		if resultText(ares) != resultText(kres) || aout != kout || !slices.Equal(a.calls, b.calls) {
			t.Errorf("dev=%t err=%v: alias %q %+v and kind google %q %+v differ", dev, tc.err, resultText(ares), aout, resultText(kres), kout)
		}
	}
}

// The provider kinds the tool accepts must be the ones the Platform API lists
// in its committed spec, so a kind the API adds or drops fails here instead of
// reaching a person as an API error.
func TestProviderKindsMatchTheSpec(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "platformclient", "openapi.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	want := slices.Clone(specEnum(t, doc, providerKinds.schema))
	got := slices.Clone(providerKinds.values)
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Fatalf("the tool accepts %v, the spec lists %v", got, want)
	}
	for _, k := range devKeyKinds {
		if !slices.Contains(got, k) {
			t.Errorf("dev keys kind %q is not a provider kind", k)
		}
	}
}

func TestAddGithubProviderDevKeysByDefault(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   AddGithubProviderInput
	}{
		{name: "omitted keys", in: AddGithubProviderInput{ProjectID: "p1"}},
		{name: "whitespace-only keys", in: AddGithubProviderInput{ProjectID: "p1", ClientID: " \t", ClientSecret: "\n "}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBroker{}
			res, out, err := addGithubProviderHandler(b)(t.Context(), nil, tc.in)
			if err != nil || res.IsError {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if len(b.calls) != 1 || b.calls[0] != "devkeys-github p1" {
				t.Fatalf("calls = %v", b.calls)
			}
			txt := resultText(res)
			for _, want := range []string{"GitHub provider with dev keys", "No authorization callback URL needs registering"} {
				if !strings.Contains(txt, want) {
					t.Fatalf("text %q lacks %q", txt, want)
				}
			}
			if !out.Provider.DevKeys || out.Provider.Type != "github" || out.CallbackURL != "" {
				t.Fatalf("out = %+v", out)
			}
		})
	}
}

func TestAddGithubProviderOwnKeys(t *testing.T) {
	b := &stubBroker{callback: "https://acme.example.test/broker/callback"}
	res, out, err := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p1", ClientID: " cid\t", ClientSecret: "\ntopsecret "})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(b.calls) != 1 || b.calls[0] != "add-github p1 cid topsecret" {
		t.Fatalf("calls = %v", b.calls)
	}
	txt := resultText(res)
	if !strings.Contains(txt, "with your own keys") || !strings.Contains(txt, b.callback) || !strings.Contains(txt, "authorization callback URL") || !strings.Contains(txt, "its own authorization callback URL entry") {
		t.Fatalf("text = %q", txt)
	}
	if strings.Contains(txt, "topsecret") {
		t.Fatalf("the secret appears in the result: %q", txt)
	}
	if out.CallbackURL != b.callback || out.Provider.Type != "github" || out.Provider.ClientID != "cid" {
		t.Fatalf("out = %+v", out)
	}
}

func TestAddGithubProviderOneKeyIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		in   AddGithubProviderInput
		want string
	}{
		{name: "missing client secret", in: AddGithubProviderInput{ProjectID: "p", ClientID: "c"}, want: "client_id was given without client_secret"},
		{name: "missing client id", in: AddGithubProviderInput{ProjectID: "p", ClientSecret: "topsecret"}, want: "client_secret was given without client_id"},
		{name: "whitespace-only client secret", in: AddGithubProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: " \n"}, want: "client_id was given without client_secret"},
		{name: "whitespace-only client id", in: AddGithubProviderInput{ProjectID: "p", ClientID: " \t", ClientSecret: "topsecret"}, want: "client_secret was given without client_id"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := &stubBroker{}
			res, _, err := addGithubProviderHandler(b)(t.Context(), nil, tc.in)
			if err != nil || !res.IsError || len(b.calls) != 0 {
				t.Fatalf("res=%+v err=%v calls=%v", res, err, b.calls)
			}
			txt := resultText(res)
			if !strings.Contains(txt, tc.want) || !strings.Contains(txt, "Give both") || strings.Contains(txt, "topsecret") {
				t.Fatalf("text %q should contain %q, ask for both keys and never show the secret", txt, tc.want)
			}
		})
	}
}

func TestAddGithubProviderNeedsProject(t *testing.T) {
	b := &stubBroker{}
	res, _, err := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{})
	if err != nil || !res.IsError || len(b.calls) != 0 {
		t.Fatalf("res=%+v err=%v calls=%v", res, err, b.calls)
	}
	if txt := resultText(res); !strings.Contains(txt, "project_id is required") {
		t.Fatalf("text %q does not say project_id is required", txt)
	}
}

func TestAddGithubProviderDevKeysConflict(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 409, Code: "conflict", Message: "Skycloak dev keys are for development projects only."}}
	res, _, _ := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p"})
	txt := resultText(res)
	if !res.IsError {
		t.Fatal("a conflict should be an error result")
	}
	for _, want := range []string{"Could not use dev keys", "already have a GitHub provider", "client_id and client_secret", "development projects only", "create an OAuth app at GitHub"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestAddGithubProviderOwnKeysRefusal(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 409, Code: "provider_exists", Message: "The project already has a github provider."}}
	res, _, err := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: "topsecret"})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	txt := resultText(res)
	for _, want := range []string{"409", "provider_exists", "already has a github provider"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
	if strings.Contains(txt, "topsecret") {
		t.Fatalf("the secret appears in the error: %q", txt)
	}
}

func TestAddGithubProviderDevKeysOtherError(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 404, Code: "not_found", Message: "No such project."}}
	res, _, _ := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p"})
	if txt := resultText(res); !res.IsError || strings.Contains(txt, "dev keys") || !strings.Contains(txt, "No such project.") {
		t.Fatalf("text %q", txt)
	}
}
