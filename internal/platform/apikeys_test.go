package platform

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// keysHandler answers a create with the given extra fields of the new key.
func keysHandler(extra string, onCreate func(body map[string]any)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "POST /v1/workspaces/" + wsID + "/api-keys":
			b, _ := io.ReadAll(r.Body)
			var got map[string]any
			_ = json.Unmarshal(b, &got)
			onCreate(got)
			writeJSON(w, 201, `{"id":"`+projID+`","workspaceId":"`+wsID+`","name":"CI","prefix":"sk_plt_ab","scopes":["apps:read"],"createdAt":"2026-12-01T00:00:00Z","secret":"sk_plt_secret"`+extra+`}`)
		default:
			http.NotFound(w, r)
		}
	}
}

func TestCreateAPIKeySendsItsScopesOnly(t *testing.T) {
	var sent map[string]any
	c := newTestClient(t, keysHandler("", func(b map[string]any) { sent = b }))
	k, err := c.CreateAPIKey(context.Background(), NewAPIKey{Name: "CI", Scopes: []string{"apps:read", " users:read "}})
	if err != nil {
		t.Fatal(err)
	}
	if sent["name"] != "CI" || !reflect.DeepEqual(sent["scopes"], []any{"apps:read", "users:read"}) {
		t.Fatalf("sent = %v", sent)
	}
	for _, field := range []string{"projectId", "expiresAt"} {
		if _, has := sent[field]; has {
			t.Fatalf("%s was not asked for: %v", field, sent)
		}
	}
	if k.Secret != "sk_plt_secret" || k.Prefix != "sk_plt_ab" || k.ID != projID || k.ProjectID != "" || k.ExpiresAt != "" {
		t.Fatalf("key = %+v", k)
	}
}

func TestCreateAPIKeySendsItsProjectAndExpiry(t *testing.T) {
	var sent map[string]any
	c := newTestClient(t, keysHandler(`,"projectId":"`+projID+`","expiresAt":"2027-01-02T03:04:05Z"`, func(b map[string]any) { sent = b }))
	expires := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	k, err := c.CreateAPIKey(context.Background(), NewAPIKey{Name: "CI", Scopes: []string{"apps:read"}, ProjectID: projID, ExpiresAt: &expires})
	if err != nil {
		t.Fatal(err)
	}
	if sent["projectId"] != projID || sent["expiresAt"] != "2027-01-02T03:04:05Z" {
		t.Fatalf("sent = %v", sent)
	}
	if k.ProjectID != projID || k.ExpiresAt != "2027-01-02T03:04:05Z" {
		t.Fatalf("key = %+v", k)
	}
}

func TestCreateAPIKeyChecksItsInput(t *testing.T) {
	c := newTestClient(t, keysHandler("", func(map[string]any) { t.Error("nothing may be created") }))
	for name, in := range map[string]NewAPIKey{
		"no scopes":   {Name: "CI"},
		"bad project": {Name: "CI", Scopes: []string{"apps:read"}, ProjectID: "nope"},
	} {
		if _, err := c.CreateAPIKey(context.Background(), in); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestCreateAPIKeyKeepsTheAPIRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		default:
			writeProblem(w, 403, `{"code":"forbidden","message":"Only an Owner grants api_keys:write."}`)
		}
	})
	_, err := c.CreateAPIKey(context.Background(), NewAPIKey{Name: "CI", Scopes: []string{"api_keys:write"}})
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 403 || apiErr.Message != "Only an Owner grants api_keys:write." {
		t.Fatalf("err = %v", err)
	}
}

func TestKeyScopesMatchTheAPIDescription(t *testing.T) {
	raw, err := os.ReadFile("../platformclient/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Components struct {
			Schemas struct {
				Scope struct {
					Enum []string `yaml:"enum"`
				} `yaml:"Scope"`
			} `yaml:"schemas"`
		} `yaml:"components"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	if want := spec.Components.Schemas.Scope.Enum; len(want) == 0 || !slices.Equal(KeyScopes(), want) {
		t.Fatalf("KeyScopes() = %v, want %v", KeyScopes(), want)
	}
}

func TestKeyTemplatesAreReadFromTheAPI(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "/v1/workspaces/" + wsID + "/api-key-scopes":
			writeJSON(w, 200, `{"items":[],"templates":[{"id":"read_only","name":"Read only","description":"Change nothing.","scopes":["apps:read","roles:read"]}]}`)
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.KeyTemplates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	want := []KeyTemplate{{ID: "read_only", Name: "Read only", Description: "Change nothing.", Scopes: []string{"apps:read", "roles:read"}}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("templates = %+v", got)
	}
}

func TestKeyTemplatesKeepTheAPIRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 403, `{"code":"forbidden","message":"The API key's scopes do not allow this."}`)
	})
	_, err := c.KeyTemplates(context.Background())
	if apiErr, ok := AsAPIError(err); !ok || apiErr.StatusCode != 403 {
		t.Fatalf("err = %v", err)
	}
}
