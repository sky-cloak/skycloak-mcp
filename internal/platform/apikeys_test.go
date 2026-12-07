package platform

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"testing"
)

const keyScopesJSON = `{"items":[],"templates":[
{"id":"read_only","name":"Read only","description":"Reads everything.","scopes":["projects:read","apps:read"]},
{"id":"manage_apps","name":"Manage apps and sign-in","description":"Changes apps.","scopes":["apps:read","apps:write","settings:write"]}]}`

func keysHandler(onCreate func(body map[string]any)) http.HandlerFunc {
	base := "/v1/workspaces/" + wsID
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "GET " + base + "/api-key-scopes":
			writeJSON(w, 200, keyScopesJSON)
		case "POST " + base + "/api-keys":
			b, _ := io.ReadAll(r.Body)
			var got map[string]any
			_ = json.Unmarshal(b, &got)
			onCreate(got)
			writeJSON(w, 201, `{"id":"`+projID+`","workspaceId":"`+wsID+`","name":"CI","prefix":"sk_plt_ab","scopes":["apps:read"],"createdAt":"2026-12-01T00:00:00Z","secret":"sk_plt_secret"}`)
		default:
			http.NotFound(w, r)
		}
	}
}

func TestListKeyTemplates(t *testing.T) {
	c := newTestClient(t, keysHandler(func(map[string]any) { t.Error("a list must not create") }))
	got, err := c.ListKeyTemplates(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].ID != "read_only" || got[1].Name != "Manage apps and sign-in" {
		t.Fatalf("templates = %+v", got)
	}
	if want := []string{"apps:read", "apps:write", "settings:write"}; !reflect.DeepEqual(got[1].Scopes, want) {
		t.Fatalf("scopes = %v", got[1].Scopes)
	}
}

func TestCreateAPIKeyFromTemplateSendsItsScopes(t *testing.T) {
	var sent map[string]any
	c := newTestClient(t, keysHandler(func(b map[string]any) { sent = b }))
	// The name matches without regard to case, and the ID works too.
	for _, tmpl := range []string{"manage apps and sign-in", "manage_apps"} {
		sent = nil
		k, err := c.CreateAPIKey(context.Background(), "CI", tmpl, nil)
		if err != nil {
			t.Fatal(err)
		}
		if sent["name"] != "CI" || !reflect.DeepEqual(sent["scopes"], []any{"apps:read", "apps:write", "settings:write"}) {
			t.Fatalf("sent = %v", sent)
		}
		if _, has := sent["template"]; has {
			t.Fatalf("a template is not an API field: %v", sent)
		}
		if k.Secret != "sk_plt_secret" || k.Prefix != "sk_plt_ab" || k.ID != projID {
			t.Fatalf("key = %+v", k)
		}
	}
}

func TestCreateAPIKeyFromScopes(t *testing.T) {
	var sent map[string]any
	c := newTestClient(t, keysHandler(func(b map[string]any) { sent = b }))
	if _, err := c.CreateAPIKey(context.Background(), "CI", "", []string{"apps:read", " users:read "}); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(sent["scopes"], []any{"apps:read", "users:read"}) {
		t.Fatalf("sent = %v", sent)
	}
}

func TestCreateAPIKeyNeedsExactlyOneOfTemplateAndScopes(t *testing.T) {
	c := newTestClient(t, keysHandler(func(map[string]any) { t.Error("nothing may be created") }))
	for _, tc := range []struct {
		template string
		scopes   []string
	}{{"", nil}, {"read_only", []string{"apps:read"}}} {
		if _, err := c.CreateAPIKey(context.Background(), "CI", tc.template, tc.scopes); err == nil {
			t.Fatalf("template %q scopes %v: want an error", tc.template, tc.scopes)
		}
	}
}

func TestCreateAPIKeyUnknownTemplateNamesTheOnesThatExist(t *testing.T) {
	c := newTestClient(t, keysHandler(func(map[string]any) { t.Error("nothing may be created") }))
	_, err := c.CreateAPIKey(context.Background(), "CI", "everything", nil)
	if err == nil || !strings.Contains(err.Error(), "read_only, manage_apps") {
		t.Fatalf("err = %v", err)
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
	_, err := c.CreateAPIKey(context.Background(), "CI", "", []string{"api_keys:write"})
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 403 || !strings.Contains(apiErr.Message, "Owner") {
		t.Fatalf("err = %v", err)
	}
}

func TestFindKeyTemplateTakesAnIDBeforeAName(t *testing.T) {
	templates := []KeyTemplate{
		{ID: "first", Name: "second"},
		{ID: "second", Name: "other"},
	}
	got, ok := findKeyTemplate(templates, "second")
	if !ok || got.ID != "second" {
		t.Fatalf("got %+v, %v", got, ok)
	}
	if got, ok = findKeyTemplate(templates, "OTHER"); !ok || got.ID != "second" {
		t.Fatalf("by name: got %+v, %v", got, ok)
	}
}
