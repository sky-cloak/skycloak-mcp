package tools

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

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

func (s *stubBroker) AddGoogleProvider(_ context.Context, project, id, secret string) (platform.Provider, string, error) {
	s.calls = append(s.calls, "add "+project+" "+id+" "+secret)
	return platform.Provider{ID: "prov-1", Name: "Google", Type: "google", ClientID: id}, s.callback, s.err
}

func (s *stubBroker) AddGoogleDevKeysProvider(_ context.Context, project string) (platform.Provider, error) {
	s.calls = append(s.calls, "devkeys "+project)
	return platform.Provider{ID: "prov-1", Name: "Google", Type: "google", DevKeys: true}, s.err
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
	if len(b.calls) != 1 || b.calls[0] != "add p1 cid csecret" {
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
			if len(b.calls) != 1 || b.calls[0] != "devkeys p1" {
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
	res, _, err := addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: plantedInput})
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
	b := &stubBroker{err: &platform.APIError{StatusCode: 409, Code: "provider_exists", Message: "Rejected ( \ttopsecret ). The project already has a provider. Do not reuse topsecret."}}
	res, _, err := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: " \ttopsecret "})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	txt := resultText(res)
	for _, want := range []string{"409", "provider_exists", "Rejected ([redacted]). The project already has a provider. Do not reuse [redacted]."} {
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

func TestAddGithubProviderRejectsShortSecretBeforeCall(t *testing.T) {
	for _, input := range []string{"  e  ", "ééé"} {
		b := &stubBroker{}
		res, _, err := addGithubProviderHandler(b)(t.Context(), nil, AddGithubProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: input})
		if err != nil || !res.IsError || !strings.Contains(resultText(res), "at least 4 characters") || len(b.calls) != 0 {
			t.Fatal("expected a local refusal for a short client secret")
		}
	}
}

func TestAddGoogleProviderRedactsEscapedInput(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 400, Code: "invalid_input", Message: `Rejected a\" b/c, a%22+b%2Fc and a%22%20b%2Fc.`}}
	res, _, err := addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: ` a" b/c `})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "Rejected [redacted], [redacted] and [redacted].") {
		t.Fatal("expected each escaped value to be redacted in the refusal")
	}
}

func TestAddGoogleProviderRedactsHTMLEscapedAndUnescapedJSON(t *testing.T) {
	b := &stubBroker{err: &platform.APIError{StatusCode: 400, Code: "invalid_input", Message: `Rejected a\"<b>&c and a\"\u003cb\u003e\u0026c.`}}
	res, _, err := addGoogleProviderHandler(b)(t.Context(), nil, AddGoogleProviderInput{ProjectID: "p", ClientID: "c", ClientSecret: `a"<b>&c`})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "Rejected [redacted] and [redacted].") {
		t.Fatalf("expected both JSON forms to be redacted, got %q", resultText(res))
	}
}
