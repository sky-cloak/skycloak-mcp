package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const (
	testKey = "sk_plt_test_secret_value"
	wsID    = "11111111-1111-1111-1111-111111111111"
	projID  = "22222222-2222-2222-2222-222222222222"
)

func env(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func TestConfigFromEnv(t *testing.T) {
	cases := []struct {
		name    string
		vars    map[string]string
		enabled bool
		wantErr string
	}{
		{name: "neither set", vars: nil},
		{name: "both set", vars: map[string]string{EnvEndpoint: "https://api.example.test", EnvAPIKey: testKey}, enabled: true},
		{name: "only endpoint", vars: map[string]string{EnvEndpoint: "https://api.example.test"}, wantErr: EnvAPIKey},
		{name: "only key", vars: map[string]string{EnvAPIKey: testKey}, wantErr: EnvEndpoint},
		{name: "wrong key kind", vars: map[string]string{EnvEndpoint: "https://api.example.test", EnvAPIKey: "sk_sc_live_abc"}, wantErr: "sk_plt_"},
		{name: "bad endpoint", vars: map[string]string{EnvEndpoint: "not a url", EnvAPIKey: testKey}, wantErr: EnvEndpoint},
		{name: "plain http elsewhere", vars: map[string]string{EnvEndpoint: "http://api.example.test", EnvAPIKey: testKey}, wantErr: "https"},
		{name: "plain http on a lookalike host", vars: map[string]string{EnvEndpoint: "http://localhost.example.test", EnvAPIKey: testKey}, wantErr: "https"},
		{name: "plain http on localhost", vars: map[string]string{EnvEndpoint: "http://localhost:8080", EnvAPIKey: testKey}, enabled: true},
		{name: "plain http on loopback", vars: map[string]string{EnvEndpoint: "http://127.0.0.1:8080", EnvAPIKey: testKey}, enabled: true},
		{name: "plain http to an in-cluster service", vars: map[string]string{EnvEndpoint: "http://api.ns.svc.cluster.local:8080", EnvAPIKey: testKey}, enabled: true},
		{name: "plain http on a lookalike cluster host", vars: map[string]string{EnvEndpoint: "http://svc.cluster.local.example.test", EnvAPIKey: testKey}, wantErr: "https"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, enabled, err := ConfigFromEnv(env(tc.vars))
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one naming %q", err, tc.wantErr)
				}
				if enabled {
					t.Fatal("enabled despite an error")
				}
				return
			}
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if enabled != tc.enabled {
				t.Fatalf("enabled = %v, want %v", enabled, tc.enabled)
			}
			if enabled && (cfg.Endpoint != tc.vars[EnvEndpoint] || cfg.APIKey != testKey) {
				t.Fatalf("cfg = %+v", cfg)
			}
		})
	}
}

func TestConfigNeverPrintsTheKey(t *testing.T) {
	_, _, err := ConfigFromEnv(env(map[string]string{EnvEndpoint: "https://api.example.test", EnvAPIKey: "sk_sc_leak_me"}))
	if err == nil || strings.Contains(err.Error(), "leak_me") {
		t.Fatalf("refusal must not echo the key: %v", err)
	}
	cfg := Config{Endpoint: "https://api.example.test", APIKey: testKey}
	for _, s := range []string{fmt.Sprint(cfg), fmt.Sprintf("%+v", cfg), fmt.Sprintf("%#v", cfg), fmt.Sprintf("%v", &cfg)} {
		if strings.Contains(s, "secret_value") {
			t.Fatalf("formatted config shows the key: %s", s)
		}
	}
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func writeProblem(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func newTestClient(t *testing.T, h http.HandlerFunc) *Client {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c, err := New(Config{Endpoint: srv.URL, APIKey: testKey}, WithUserAgent("skycloak-mcp/test"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestListProjects(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+testKey {
			t.Errorf("Authorization = %q", got)
		}
		if got := r.Header.Get("User-Agent"); got != "skycloak-mcp/test" {
			t.Errorf("User-Agent = %q", got)
		}
		switch r.URL.Path {
		case "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`","name":"Acme"}]}`)
		case "/v1/workspaces/" + wsID + "/projects":
			if r.URL.Query().Get("cursor") == "" {
				writeJSON(w, 200, `{"items":[{"id":"`+projID+`","name":"acme-prod","displayName":"Production","region":"us","environment":"production","state":"active","address":"acme-prod.us.example.test","issuer":"https://acme-prod.us.example.test"}],"nextCursor":"p2"}`)
				return
			}
			writeJSON(w, 200, `{"items":[{"name":"acme-dev","displayName":"Dev","region":"eu"}]}`)
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.ListProjects(context.Background())
	if err != nil {
		t.Fatalf("ListProjects: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d projects, want 2 (both pages): %+v", len(got), got)
	}
	want := Project{ID: projID, Name: "acme-prod", DisplayName: "Production", Region: "us", Environment: "production", State: "active", Address: "acme-prod.us.example.test", Issuer: "https://acme-prod.us.example.test"}
	if got[0] != want {
		t.Fatalf("got[0] = %+v\nwant    %+v", got[0], want)
	}
	if got[1].Name != "acme-dev" || got[1].Region != "eu" {
		t.Fatalf("got[1] = %+v", got[1])
	}
}

func TestWorkspaceIsLookedUpOnce(t *testing.T) {
	lookups := 0
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			lookups++
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`","name":"Acme"}]}`)
			return
		}
		writeJSON(w, 200, `{"items":[]}`)
	})
	for range 2 {
		if _, err := c.ListProjects(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if lookups != 1 {
		t.Fatalf("workspace looked up %d times, want 1", lookups)
	}
}

func TestRefusalCarriesStatusAndMessage(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`","name":"Acme"}]}`)
			return
		}
		writeProblem(w, 403, `{"type":"about:blank","title":"Forbidden","status":403,"code":"workspace_suspended","message":"The workspace is suspended.","detail":"The workspace is suspended."}`)
	})
	_, err := c.ListProjects(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) {
		t.Fatalf("err = %v, want *APIError", err)
	}
	if apiErr.StatusCode != 403 || apiErr.Code != "workspace_suspended" || apiErr.Message != "The workspace is suspended." {
		t.Fatalf("apiErr = %+v", apiErr)
	}
	if msg := err.Error(); !strings.Contains(msg, "403") || !strings.Contains(msg, "The workspace is suspended.") {
		t.Fatalf("Error() = %q, want status and message", msg)
	}
	if strings.Contains(err.Error(), testKey) {
		t.Fatal("error carries the key")
	}
}

func TestRefusalWithoutProblemBodyStillCarriesStatus(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream gone", http.StatusBadGateway)
	})
	_, err := c.ListProjects(context.Background())
	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 502 {
		t.Fatalf("err = %v, want a 502 *APIError", err)
	}
	if !strings.Contains(err.Error(), "502") {
		t.Fatalf("Error() = %q", err.Error())
	}
}

func TestKeySeesNoSingleWorkspace(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 200, `{"items":[]}`)
	})
	if _, err := c.ListProjects(context.Background()); err == nil || !strings.Contains(err.Error(), "workspace") {
		t.Fatalf("err = %v, want one about the workspace", err)
	}
}

func TestCreateProject(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`","name":"Acme"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == "/v1/workspaces/"+wsID+"/projects":
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("body: %v", err)
			}
			if body["displayName"] != "Acme" || body["region"] != "eu" {
				t.Errorf("body = %v", body)
			}
			writeJSON(w, 201, `{"id":"`+projID+`","name":"acme-x1","displayName":"Acme","region":"eu","state":"active","address":"acme-x1.eu.example.test","issuer":"https://acme-x1.eu.example.test"}`)
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.CreateProject(context.Background(), "Acme", "eu")
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	if got.ID != projID || got.Issuer != "https://acme-x1.eu.example.test" || got.Region != "eu" {
		t.Fatalf("got %+v", got)
	}
}

func TestCreateProjectRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 409, `{"code":"project_limit_reached","message":"The plan allows no more projects.","status":409}`)
	})
	_, err := c.CreateProject(context.Background(), "Acme", "us")
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 409 || apiErr.Code != "project_limit_reached" {
		t.Fatalf("err = %v", err)
	}
}

func TestGetProject(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "/v1/workspaces/" + wsID + "/projects/" + projID:
			writeJSON(w, 200, `{"id":"`+projID+`","name":"acme-x1","displayName":"Acme","region":"us","address":"acme-x1.us.example.test","issuer":"https://acme-x1.us.example.test"}`)
		default:
			writeProblem(w, 404, `{"code":"not_found","message":"No such project.","status":404}`)
		}
	})
	got, err := c.GetProject(context.Background(), projID)
	if err != nil || got.Address != "acme-x1.us.example.test" || got.Issuer != "https://acme-x1.us.example.test" {
		t.Fatalf("got %+v err %v", got, err)
	}
	_, err = c.GetProject(context.Background(), "0b0b0b0b-0000-4000-8000-000000000000")
	if apiErr, ok := AsAPIError(err); !ok || apiErr.StatusCode != 404 {
		t.Fatalf("err = %v", err)
	}
	if _, err = c.GetProject(context.Background(), "not-an-id"); err == nil {
		t.Fatal("a malformed project ID was accepted")
	}
}

const appPath = "/v1/workspaces/" + wsID + "/projects/" + projID + "/apps"

func TestListApps(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case appPath:
			if r.URL.Query().Get("cursor") == "" {
				writeJSON(w, 200, `{"items":[{"id":"`+projID+`","name":"Web","clientId":"client-1","clientType":"confidential","grantTypes":["authorization_code"],"redirectUris":["https://a.example.test/cb"],"protocol":"oidc"}],"nextCursor":"p2"}`)
				return
			}
			writeJSON(w, 200, `{"items":[{"name":"Mobile","clientId":"client-2","clientType":"public","grantTypes":[],"redirectUris":["app://cb"]}]}`)
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.ListApps(context.Background(), projID)
	if err != nil {
		t.Fatalf("ListApps: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d apps, want 2 (both pages): %+v", len(got), got)
	}
	if got[0].ID != projID || got[0].ClientID != "client-1" || got[0].Type != "confidential" || got[0].Protocol != "oidc" || got[0].RedirectURIs[0] != "https://a.example.test/cb" {
		t.Fatalf("got[0] = %+v", got[0])
	}
	if got[1].Name != "Mobile" || got[1].Type != "public" {
		t.Fatalf("got[1] = %+v", got[1])
	}
	if _, err := c.ListApps(context.Background(), "not-an-id"); err == nil {
		t.Fatal("a malformed project ID was accepted")
	}
}

func TestCreateApp(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == appPath:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("body: %v", err)
			}
			if got := r.URL.Query().Get("secretDelivery"); got != "link" {
				t.Errorf("secretDelivery = %q, want link", got)
			}
			if body["name"] != "Web" || body["clientType"] != "confidential" {
				t.Errorf("body = %v", body)
			}
			if g := fmt.Sprint(body["grantTypes"]); g != "[authorization_code refresh_token]" {
				t.Errorf("grantTypes = %s", g)
			}
			if u := fmt.Sprint(body["redirectUris"]); u != "[https://a.example.test/cb]" {
				t.Errorf("redirectUris = %s", u)
			}
			if u := fmt.Sprint(body["postLogoutRedirectUris"]); u != "[http://localhost:3000]" {
				t.Errorf("postLogoutRedirectUris = %s", u)
			}
			writeJSON(w, 201, `{"id":"`+projID+`","name":"Web","clientId":"client-1","clientType":"confidential","grantTypes":["authorization_code","refresh_token"],"redirectUris":["https://a.example.test/cb"],"postLogoutRedirectUris":["http://localhost:3000"],"clientSecret":"s3cret-value","revealLink":"https://console.example.test/reveal/r1","revealExpiresAt":"2026-12-15T10:10:00Z"}`)
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.CreateApp(context.Background(), projID, "Web", "confidential", []string{"https://a.example.test/cb"}, []string{"http://localhost:3000"})
	if err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
	if got.ClientID != "client-1" || got.RevealLink != "https://console.example.test/reveal/r1" || got.RevealExpiresAt != "2026-12-15T10:10:00Z" || got.Type != "confidential" {
		t.Fatalf("got %+v", got)
	}
}

func TestCreateAppRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 400, `{"code":"invalid_request","field":"redirectUris","message":"Redirect URIs must be https.","status":400}`)
	})
	_, err := c.CreateApp(context.Background(), projID, "Web", "public", []string{"ftp://x"}, nil)
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 400 || apiErr.Field != "redirectUris" {
		t.Fatalf("err = %v", err)
	}
	if _, err := c.CreateApp(context.Background(), "not-an-id", "Web", "public", nil, nil); err == nil {
		t.Fatal("a malformed project ID was accepted")
	}
}

func TestCreateAppLeavesOutPostLogoutURIsWhenNoneGiven(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case r.Method == http.MethodPost && r.URL.Path == appPath:
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				t.Errorf("body: %v", err)
			}
			if _, ok := body["postLogoutRedirectUris"]; ok {
				t.Errorf("postLogoutRedirectUris sent without a value: %v", body)
			}
			writeJSON(w, 201, `{"name":"Web","clientId":"client-1","clientType":"public","grantTypes":[],"redirectUris":["https://a.example.test/cb"]}`)
		default:
			http.NotFound(w, r)
		}
	})
	if _, err := c.CreateApp(context.Background(), projID, "Web", "public", []string{"https://a.example.test/cb"}, nil); err != nil {
		t.Fatalf("CreateApp: %v", err)
	}
}

func TestCreateAppWithoutRevealLinks(t *testing.T) {
	const created = `{"name":"Web","clientId":"client-1","clientType":"confidential","redirectUris":["https://a.example.test/cb"],"clientSecret":"s3cret-value"}`
	for name, tc := range map[string]struct {
		refuseLink bool
		want       string
	}{
		"the link is refused": {refuseLink: true, want: `["link" ""]`},
		"the link is ignored": {want: `["link"]`},
	} {
		t.Run(name, func(t *testing.T) {
			var asked []string
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/workspaces" {
					writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
					return
				}
				delivery := r.URL.Query().Get("secretDelivery")
				asked = append(asked, delivery)
				if tc.refuseLink && delivery == "link" {
					writeProblem(w, 503, `{"code":"not_available_yet","message":"Reveal links are unavailable.","status":503}`)
					return
				}
				writeJSON(w, 201, created)
			})
			got, err := c.CreateApp(context.Background(), projID, "Web", "confidential", []string{"https://a.example.test/cb"}, nil)
			if err != nil {
				t.Fatalf("CreateApp: %v", err)
			}
			if s := fmt.Sprintf("%q", asked); s != tc.want {
				t.Errorf("secretDelivery of each request = %s, want %s", s, tc.want)
			}
			if got.ClientID != "client-1" || got.RevealLink != "" || strings.Contains(fmt.Sprintf("%+v", got), "s3cret-value") {
				t.Errorf("got %+v", got)
			}
		})
	}
}

func TestCreateAppDoesNotResendAfterAnotherRefusal(t *testing.T) {
	var creates int
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		creates++
		writeProblem(w, 503, `{"code":"unavailable","message":"Try again later.","status":503}`)
	})
	_, err := c.CreateApp(context.Background(), projID, "Web", "confidential", []string{"https://a.example.test/cb"}, nil)
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 503 || apiErr.Code != "unavailable" {
		t.Fatalf("err = %v", err)
	}
	if creates != 1 {
		t.Errorf("creates = %d, want 1", creates)
	}
}

func TestCreateAppPostLogoutRefusalNamesTheField(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 400, `{"code":"invalid_request","field":"postLogoutRedirectUris","message":"Post-logout addresses must be absolute.","status":400}`)
	})
	_, err := c.CreateApp(context.Background(), projID, "Web", "public", []string{"https://a.example.test/cb"}, []string{"/out"})
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.Field != "postLogoutRedirectUris" || apiErr.Message != "Post-logout addresses must be absolute." {
		t.Fatalf("err = %v", err)
	}
}

const appID = "33333333-3333-3333-3333-333333333333"

// updateAppServer answers a PATCH of one app and hands back the body it got.
func updateAppServer(t *testing.T, body *map[string]any) *Client {
	t.Helper()
	return newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case r.Method == http.MethodPatch && r.URL.Path == appPath+"/"+appID:
			if ct := r.Header.Get("Content-Type"); ct != "application/merge-patch+json" {
				t.Errorf("Content-Type = %q", ct)
			}
			if err := json.NewDecoder(r.Body).Decode(body); err != nil {
				t.Errorf("body: %v", err)
			}
			writeJSON(w, 200, `{"id":"`+appID+`","name":"Web","clientId":"client-1","clientType":"public","protocol":"oidc","grantTypes":["authorization_code"],"redirectUris":["https://a.example.test/cb"],"postLogoutRedirectUris":["https://a.example.test/"]}`)
		default:
			http.NotFound(w, r)
		}
	})
}

func TestUpdateAppSendsOnlyTheListsGiven(t *testing.T) {
	for _, tc := range []struct {
		name               string
		redirect, logout   []string
		wantKeys           []string
		wantRedirect, want string
	}{
		{"post-logout only", nil, []string{"https://a.example.test/"}, []string{"postLogoutRedirectUris"}, "", "[https://a.example.test/]"},
		{"redirect only", []string{"https://a.example.test/cb"}, nil, []string{"redirectUris"}, "[https://a.example.test/cb]", ""},
		{"both", []string{"https://a.example.test/cb"}, []string{"https://a.example.test/"}, []string{"postLogoutRedirectUris", "redirectUris"}, "[https://a.example.test/cb]", "[https://a.example.test/]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var body map[string]any
			c := updateAppServer(t, &body)
			got, err := c.UpdateApp(context.Background(), projID, appID, tc.redirect, tc.logout)
			if err != nil {
				t.Fatalf("UpdateApp: %v", err)
			}
			keys := slices.Sorted(maps.Keys(body))
			if !slices.Equal(keys, tc.wantKeys) {
				t.Fatalf("sent fields %v, want %v (other fields must stay unchanged)", keys, tc.wantKeys)
			}
			if tc.wantRedirect != "" && fmt.Sprint(body["redirectUris"]) != tc.wantRedirect {
				t.Errorf("redirectUris = %v", body["redirectUris"])
			}
			if tc.want != "" && fmt.Sprint(body["postLogoutRedirectUris"]) != tc.want {
				t.Errorf("postLogoutRedirectUris = %v", body["postLogoutRedirectUris"])
			}
			if got.ID != appID || got.ClientID != "client-1" || !slices.Equal(got.PostLogoutRedirectURIs, []string{"https://a.example.test/"}) {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestUpdateAppRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 400, `{"code":"invalid_request","field":"postLogoutRedirectUris","message":"Post-logout addresses must be absolute.","status":400}`)
	})
	_, err := c.UpdateApp(context.Background(), projID, appID, nil, []string{"/out"})
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 400 || apiErr.Field != "postLogoutRedirectUris" {
		t.Fatalf("err = %v", err)
	}
	if _, err := c.UpdateApp(context.Background(), projID, "not-an-id", nil, []string{"https://a.example.test/"}); err == nil || !strings.Contains(err.Error(), "app_id") {
		t.Fatalf("a malformed app ID: err = %v", err)
	}
	if _, err := c.UpdateApp(context.Background(), "not-an-id", appID, nil, []string{"https://a.example.test/"}); err == nil {
		t.Fatal("a malformed project ID was accepted")
	}
}

func TestCreateAppReadsTheClientIDFromEitherName(t *testing.T) {
	for name, field := range map[string]string{"clientId": `"clientId":"client-1"`, "oauthId": `"oauthId":"client-1"`} {
		t.Run(name, func(t *testing.T) {
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/v1/workspaces":
					writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
				case r.Method == http.MethodPost && r.URL.Path == appPath:
					writeJSON(w, 201, `{"name":"Web",`+field+`,"clientType":"confidential","redirectUris":["https://a.example.test/cb"],"revealLink":"https://console.example.test/reveal/r1"}`)
				default:
					http.NotFound(w, r)
				}
			})
			got, err := c.CreateApp(context.Background(), projID, "Web", "confidential", []string{"https://a.example.test/cb"}, nil)
			if err != nil {
				t.Fatalf("CreateApp: %v", err)
			}
			if got.ClientID != "client-1" {
				t.Errorf("ClientID = %q, want client-1", got.ClientID)
			}
		})
	}
}

func TestListRegions(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/regions" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, 200, `{"items":[{"code":"us","name":"United States","dataCountry":"United States"},{"code":"eu","name":"Europe","dataCountry":"Germany"}]}`)
	})
	got, err := c.ListRegions(context.Background())
	if err != nil {
		t.Fatalf("ListRegions: %v", err)
	}
	want := []Region{{Code: "us", Name: "United States", DataCountry: "United States"}, {Code: "eu", Name: "Europe", DataCountry: "Germany"}}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestListRegionsRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 401, `{"status":401,"code":"unauthorized","message":"The API key is invalid."}`)
	})
	if _, err := c.ListRegions(context.Background()); err == nil {
		t.Fatal("want an error")
	}
}
