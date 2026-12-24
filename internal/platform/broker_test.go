package platform

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

const provID = "33333333-3333-3333-3333-333333333333"

// marshalledKeys is v as a tool result puts it on the wire, so a wrong JSON
// tag fails a test that the Go struct fields alone would pass.
func marshalledKeys(t *testing.T, v any) map[string]any {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func brokerHandler(onCreate func(body string)) http.HandlerFunc {
	base := "/v1/workspaces/" + wsID + "/projects/" + projID
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "GET " + base:
			writeJSON(w, 200, `{"id":"`+projID+`","displayName":"Acme","region":"us","address":"acme.example.test"}`)
		case "POST " + base + "/broker/providers":
			b, _ := io.ReadAll(r.Body)
			onCreate(string(b))
			writeJSON(w, 201, `{"id":"`+provID+`","name":"Google","type":"google","clientId":"cid","issuer":"https://accounts.example.test"}`)
		case "GET " + base + "/broker/providers":
			writeJSON(w, 200, `{"items":[{"id":"`+provID+`","name":"Google","type":"google","clientId":"cid"}]}`)
		case "DELETE " + base + "/broker/providers/" + provID:
			w.WriteHeader(204)
		case "GET " + base + "/broker/setting":
			writeJSON(w, 200, `{"enabled":false}`)
		case "PUT " + base + "/broker/setting", "PATCH " + base + "/broker/setting", "POST " + base + "/broker/setting":
			b, _ := io.ReadAll(r.Body)
			writeJSON(w, 200, string(b))
		default:
			http.NotFound(w, r)
		}
	}
}

func TestAddProviderGoogle(t *testing.T) {
	var sent string
	c := newTestClient(t, brokerHandler(func(b string) { sent = b }))
	p, callback, err := c.AddProvider(context.Background(), projID, NewProvider{Kind: "google", OAuthID: "cid", ClientSecret: "csecret"})
	if err != nil {
		t.Fatal(err)
	}
	if callback != "https://acme.example.test/broker/callback" {
		t.Fatalf("callback = %q", callback)
	}
	if p.ID != provID || p.Type != "google" || p.ClientID != "cid" {
		t.Fatalf("provider = %+v", p)
	}
	keys := marshalledKeys(t, p)
	if keys["client_id"] != "cid" {
		t.Errorf("tool output = %v, want client_id %q", keys, "cid")
	}
	if _, ok := keys["oauth_id"]; ok {
		t.Errorf("tool output still carries oauth_id: %v", keys)
	}
	for _, want := range []string{`"type":"google"`, `"clientId":"cid"`, `"clientSecret":"csecret"`} {
		if !strings.Contains(sent, want) {
			t.Errorf("request %s lacks %s", sent, want)
		}
	}
	if strings.Contains(sent, "issuer") || strings.Contains(sent, `"name"`) {
		t.Errorf("a google provider sends only the ID and secret: %s", sent)
	}
}

func TestAddProviderDevKeys(t *testing.T) {
	var sent string
	c := newTestClient(t, brokerHandler(func(b string) { sent = b }))
	_, callback, err := c.AddProvider(context.Background(), projID, NewProvider{Kind: "google", DevKeys: true})
	if err != nil || callback != "" {
		t.Fatalf("callback=%q err=%v", callback, err)
	}
	for _, want := range []string{`"type":"google"`, `"devKeys":true`} {
		if !strings.Contains(sent, want) {
			t.Errorf("request %s lacks %s", sent, want)
		}
	}
	if strings.Contains(sent, "clientId") || strings.Contains(sent, "clientSecret") {
		t.Errorf("dev keys send no ID and no secret: %s", sent)
	}
}

func TestAddGithubProvider(t *testing.T) {
	var sent string
	c := newTestClient(t, brokerHandler(func(b string) { sent = b }))
	_, callback, err := c.AddGithubProvider(context.Background(), projID, "cid", "csecret")
	if err != nil {
		t.Fatal(err)
	}
	if callback != "https://acme.example.test/broker/callback" {
		t.Fatalf("callback = %q", callback)
	}
	for _, want := range []string{`"type":"github"`, `"clientId":"cid"`, `"clientSecret":"csecret"`} {
		if !strings.Contains(sent, want) {
			t.Errorf("request %s lacks %s", sent, want)
		}
	}
}

func TestAddGithubDevKeysProvider(t *testing.T) {
	var sent string
	c := newTestClient(t, brokerHandler(func(b string) { sent = b }))
	if _, err := c.AddGithubDevKeysProvider(context.Background(), projID); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"type":"github"`, `"devKeys":true`} {
		if !strings.Contains(sent, want) {
			t.Errorf("request %s lacks %s", sent, want)
		}
	}
	if strings.Contains(sent, "clientId") || strings.Contains(sent, "clientSecret") {
		t.Errorf("dev keys send no ID and no secret: %s", sent)
	}
}

func TestAddProviderDevKeysConflict(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 409, `{"code":"conflict","message":"Skycloak dev keys are for development projects only."}`)
	})
	_, _, err := c.AddProvider(context.Background(), projID, NewProvider{Kind: "github", DevKeys: true})
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 409 || apiErr.Code != "conflict" || !strings.Contains(apiErr.Message, "development projects only") {
		t.Fatalf("err = %v", err)
	}
}

func TestProviderShowsDevKeys(t *testing.T) {
	yes := true
	if p := providerFromAPI(&platformclient.BrokerProvider{DevKeys: &yes}); !p.DevKeys {
		t.Fatalf("provider = %+v", p)
	}
}

func TestProviderShowsItsDirectory(t *testing.T) {
	dir := "44444444-4444-4444-4444-444444444444"
	if keys := marshalledKeys(t, providerFromAPI(&platformclient.BrokerProvider{DirectoryId: &dir})); keys["directory_id"] != dir {
		t.Errorf("tool output = %v, want directory_id %q", keys, dir)
	}
	keys := marshalledKeys(t, providerFromAPI(&platformclient.BrokerProvider{}))
	if _, ok := keys["directory_id"]; ok {
		t.Errorf("tool output = %v, want no directory_id for a provider without one", keys)
	}
}

func TestAddProviderRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case r.Method == "GET":
			writeJSON(w, 200, `{"displayName":"Acme","region":"us","address":"acme.example.test"}`)
		default:
			writeProblem(w, 409, `{"code":"provider_exists","message":"The project already has a google provider."}`)
		}
	})
	_, _, err := c.AddProvider(context.Background(), projID, NewProvider{Kind: "google", OAuthID: "cid", ClientSecret: "csecret"})
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 409 || apiErr.Code != "provider_exists" {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "csecret") {
		t.Fatal("the error contains the secret")
	}
}

func TestListAndDeleteProviders(t *testing.T) {
	c := newTestClient(t, brokerHandler(func(string) {}))
	got, err := c.ListProviders(context.Background(), projID)
	if err != nil || len(got) != 1 || got[0].ID != provID {
		t.Fatalf("got=%+v err=%v", got, err)
	}
	if err := c.DeleteProvider(context.Background(), projID, provID); err != nil {
		t.Fatal(err)
	}
	if err := c.DeleteProvider(context.Background(), projID, "not-an-id"); err == nil {
		t.Fatal("a bad provider ID was accepted")
	}
}

func TestBrokerSetting(t *testing.T) {
	c := newTestClient(t, brokerHandler(func(string) {}))
	st, err := c.GetBrokerSetting(context.Background(), projID)
	if err != nil || st.Enabled {
		t.Fatalf("st=%+v err=%v", st, err)
	}
	st, err = c.SetBrokerSetting(context.Background(), projID, true)
	if err != nil || !st.Enabled {
		t.Fatalf("st=%+v err=%v", st, err)
	}
}

func TestCallbackURL(t *testing.T) {
	for _, in := range []string{"a.example.test", "a.example.test/", "https://a.example.test", "https://a.example.test/x/?q=1", " a.example.test "} {
		if got := CallbackURL(in); got != "https://a.example.test/broker/callback" {
			t.Fatalf("%q: %s", in, got)
		}
	}
}

func TestAddProviderSendsEachKind(t *testing.T) {
	cases := []struct {
		in   NewProvider
		want []string
		not  []string
	}{
		{NewProvider{Kind: "github", OAuthID: "cid", ClientSecret: "csecret"}, []string{`"type":"github"`, `"clientId":"cid"`, `"clientSecret":"csecret"`}, []string{"issuer", "devKeys", "directoryId"}},
		{NewProvider{Kind: "microsoft", OAuthID: "cid", ClientSecret: "csecret"}, []string{`"type":"microsoft"`}, []string{"issuer", "devKeys", "directoryId"}},
		{NewProvider{Kind: "microsoft", DirectoryID: "44444444-4444-4444-4444-444444444444", OAuthID: "cid", ClientSecret: "csecret"}, []string{`"type":"microsoft"`, `"directoryId":"44444444-4444-4444-4444-444444444444"`}, []string{"issuer", "devKeys"}},
		{NewProvider{Kind: "oidc", Name: "Corp", Issuer: "https://idp.example.test", OAuthID: "cid", ClientSecret: "csecret"}, []string{`"type":"oidc"`, `"name":"Corp"`, `"issuer":"https://idp.example.test"`}, []string{"devKeys", "directoryId"}},
	}
	for _, tc := range cases {
		var sent string
		c := newTestClient(t, brokerHandler(func(b string) { sent = b }))
		_, callback, err := c.AddProvider(context.Background(), projID, tc.in)
		if err != nil || callback != "https://acme.example.test/broker/callback" {
			t.Fatalf("%s: callback=%q err=%v", tc.in.Kind, callback, err)
		}
		for _, w := range tc.want {
			if !strings.Contains(sent, w) {
				t.Errorf("%s: request %s lacks %s", tc.in.Kind, sent, w)
			}
		}
		for _, n := range tc.not {
			if strings.Contains(sent, n) {
				t.Errorf("%s: request %s has %s", tc.in.Kind, sent, n)
			}
		}
	}
}
