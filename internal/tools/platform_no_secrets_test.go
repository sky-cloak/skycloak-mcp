package tools

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"image"
	"image/png"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// Values the fake API plants in its answers, and the one a caller passes in as
// a secret. None may reach a tool result, in its text or its structured content.
const (
	plantedClientSecret = "planted-client-secret-6f1d"
	plantedAPIKey       = "planted-api-key-2b7c"
	plantedToken        = "planted-token-91ae"
	plantedPassword     = "planted-password-4d08"
	plantedInput        = "planted-input-secret-c35e"
)

var plantedSecrets = []string{plantedClientSecret, plantedAPIKey, plantedToken, plantedPassword, plantedInput}

const (
	fakeProjectID  = "22222222-2222-4222-8222-222222222222"
	fakeAppID      = "33333333-3333-4333-8333-333333333333"
	fakeRevealLink = "https://console.example.test/reveal/r1"
)

// fakePlatformAPI answers every route with one object that carries each field
// any answer might hold, secrets included, as a server that leaks would.
// calling holds the name of the tool that makes the requests.
func fakePlatformAPI(t *testing.T, refuse bool, calling *atomic.Value) *platform.Client {
	t.Helper()
	item := map[string]any{
		"id": fakeAppID, "projectId": fakeProjectID, "name": "acme", "displayName": "Acme", "region": "eu",
		"oauthId": "client-1", "clientType": "confidential", "protocol": "oidc",
		"grantTypes": []string{"authorization_code"}, "redirectUris": []string{"https://app.example.test/cb"},
		"createdAt": "2026-12-15T10:00:00Z", "state": "active", "type": "google",
		"clientSecret": plantedClientSecret, "secret": plantedClientSecret, "apiKey": plantedAPIKey,
		"token": plantedToken, "password": plantedPassword,
		"address": "https://acme.example.test", "issuer": "https://acme.example.test",
		// As a region, the one toolArgs creates a project in.
		"code": "eu", "dataCountry": "Germany",
		"revealLink": fakeRevealLink, "revealExpiresAt": "2026-12-15T10:10:00Z",
	}
	body := map[string]any{"items": []any{item}}
	for k, v := range item {
		body[k] = v
	}
	routes := specSuccessRoutes(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Let provider creation read its project, and project creation the
		// regions, before refusing the request that carries the caller's values.
		// skycloak_list_regions makes the same read and is refused.
		preflight := r.Method == http.MethodGet && (strings.HasSuffix(r.URL.Path, "/projects/"+fakeProjectID) ||
			r.URL.Path == "/v1/regions" && calling.Load() == "skycloak_create_project")
		if refuse && r.URL.Path != "/v1/workspaces" && !preflight {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(http.StatusServiceUnavailable)
			problem := maps.Clone(item)
			delete(problem, "code") // the region's, not an error's
			problem["detail"] = "Service unavailable."
			switch {
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/apps"):
				problem["type"] = "about:blank"
				problem["title"] = http.StatusText(http.StatusServiceUnavailable)
				problem["status"] = http.StatusServiceUnavailable
				problem["code"] = "not_available_yet"
				problem["detail"] = "Reveal links are unavailable."
				problem["message"] = problem["detail"]
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/projects"):
				problem["detail"] = "The project was not created."
			case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/broker/providers"):
				problem["detail"] = "Invalid client secret: " + plantedInput
			}
			_ = json.NewEncoder(w).Encode(problem)
			return
		}
		status := http.StatusOK
		for _, rt := range routes {
			if rt.method == r.Method && rt.path.MatchString(r.URL.Path) {
				status = rt.status
				break
			}
		}
		if strings.HasSuffix(r.URL.Path, "/background-image") && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "image/png")
			_ = png.Encode(w, image.NewRGBA(image.Rect(0, 0, 2, 2)))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusNoContent {
			_ = json.NewEncoder(w).Encode(body)
		}
	}))
	t.Cleanup(srv.Close)
	c, err := platform.New(platform.Config{Endpoint: srv.URL, APIKey: "sk_plt_test_key"})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// sampleArgs builds arguments for a tool from its input schema: every required
// field, and any field that looks like a secret, so a tool that echoes a secret
// input is caught.
func sampleArgs(schema map[string]any) map[string]any {
	props, _ := schema["properties"].(map[string]any)
	required, _ := schema["required"].([]any)
	args := map[string]any{}
	for name, p := range props {
		prop, _ := p.(map[string]any)
		secretish := false
		for _, w := range []string{"secret", "token", "password", "key"} {
			if strings.Contains(name, w) {
				secretish = true
			}
		}
		// A provider tool refuses a secret given without its client ID, so the
		// partner field is filled too and the call reaches the API.
		partner := name == "client_id"
		if !secretish && !partner && !slices.Contains(required, any(name)) {
			continue
		}
		args[name] = sampleValue(name, prop, secretish)
	}
	return args
}

func sampleValue(name string, prop map[string]any, secretish bool) any {
	if enum, ok := prop["enum"].([]any); ok && len(enum) > 0 {
		return enum[0]
	}
	typ := prop["type"]
	if types, ok := typ.([]any); ok {
		// A nullable field lists null beside its type.
		for _, t := range types {
			if t != "null" {
				typ = t
			}
		}
	}
	switch typ {
	case "boolean":
		return false
	case "integer", "number":
		return 1
	case "array":
		item, _ := prop["items"].(map[string]any)
		return []any{sampleValue(name, item, secretish)}
	case "object":
		return map[string]any{}
	}
	switch {
	case secretish:
		return plantedInput
	case strings.HasSuffix(name, "_id"):
		return fakeProjectID
	case strings.Contains(name, "uri") || strings.Contains(name, "url"):
		return "https://app.example.test/cb"
	}
	return "x"
}

// Every registered Platform tool, run against an API that plants secrets, must
// answer none of them: a new tool that returns or echoes a secret fails here.
func TestNoPlatformToolResultHoldsASecret(t *testing.T) {
	t.Run("success", func(t *testing.T) { checkPlatformResults(t, false) })
	t.Run("refusal", func(t *testing.T) { checkPlatformResults(t, true) })
}

func checkPlatformResults(t *testing.T, refuse bool) {
	var calling atomic.Value
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, fakePlatformAPI(t, refuse, &calling), true)
	want := len(platformWriteTools)
	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(t.Context(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	var checked int
	for tool, err := range cs.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(tool.InputSchema)
		if err != nil {
			t.Fatal(err)
		}
		var schema map[string]any
		if err := json.Unmarshal(raw, &schema); err != nil {
			t.Fatal(err)
		}
		args := sampleArgs(schema)
		maps.Copy(args, toolArgs[tool.Name])
		calling.Store(tool.Name)
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tool.Name, Arguments: args})
		if err != nil {
			// A refused call carries no result, only the protocol error: it is
			// checked for a secret, but the tool is not counted as checked.
			for _, secret := range plantedSecrets {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("%s: the error holds %q", tool.Name, secret)
				}
			}
			t.Errorf("%s: refused before any API call: %v", tool.Name, err)
			continue
		}
		if res.IsError != refuse {
			t.Errorf("%s: IsError = %t, want %t", tool.Name, res.IsError, refuse)
			continue
		}
		if refuse && !strings.Contains(resultText(res), "503") {
			t.Errorf("%s: missing API refusal", tool.Name)
		}
		if refuse && tool.Name == "skycloak_create_app" && !strings.Contains(resultText(res), "503 (not_available_yet): Reveal links are unavailable.") {
			t.Error("create_app did not report the reveal link refusal")
		}
		if refuse && tool.Name == "skycloak_create_project" && !strings.Contains(resultText(res), "The project was not created.") {
			t.Error("create_project did not report the refusal of its own request")
		}
		structured, err := json.Marshal(res.StructuredContent)
		if err != nil {
			t.Fatal(err)
		}
		whole, err := json.Marshal(res)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range plantedSecrets {
			for where, got := range map[string]string{"text": resultText(res), "structured content": string(structured), "result": string(whole)} {
				if strings.Contains(got, secret) {
					t.Errorf("%s: the %s holds the planted secret %q", tool.Name, where, secret)
				}
			}
		}
		checked++
	}
	if checked != want {
		t.Errorf("checked %d tools, want every one of the %d registered", checked, want)
	}
}

// Creating an app answers the reveal link and none of the secret the API planted.
func TestCreateAppAnswersTheRevealLinkOnly(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, fakePlatformAPI(t, false, new(atomic.Value)), true)
	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(t.Context(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "skycloak_create_app", Arguments: map[string]any{
		"project_id": fakeProjectID, "name": "Web", "type": "confidential", "redirect_uris": []string{"https://app.example.test/cb"},
	}})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	structured, _ := json.Marshal(res.StructuredContent)
	for where, got := range map[string]string{"text": resultText(res), "structured content": string(structured)} {
		if !strings.Contains(got, fakeRevealLink) {
			t.Errorf("the %s lacks the reveal link: %s", where, got)
		}
		if strings.Contains(got, plantedClientSecret) {
			t.Errorf("the %s holds the client secret: %s", where, got)
		}
	}
}

// skycloak_list_project_workspaces is registered apart, in a session that has no
// project tools until a workspace is picked. It lists what the refused exchange named.
func TestTheWorkspaceListHoldsNoSecret(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": "several workspaces", "api_key": plantedAPIKey,
			"workspaces": []any{map[string]any{
				"id": fakeProjectID, "name": "Acme",
				"clientSecret": plantedClientSecret, "apiKey": plantedAPIKey, "token": plantedToken, "password": plantedPassword,
			}},
		})
	}))
	t.Cleanup(srv.Close)
	_, err := platform.NewExchanger(srv.URL, srv.Client()).Session(t.Context(), plantedInput, "person-1", "")
	var refusal *platform.ExchangeError
	if !errors.As(err, &refusal) || len(refusal.Workspaces) != 1 {
		t.Fatalf("err = %v, want the one workspace to pick", err)
	}

	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatformWorkspaces(s, PlatformWorkspace{Choices: []Workspace{{ID: refusal.Workspaces[0].ID, Name: refusal.Workspaces[0].Name}}})
	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(t.Context(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "skycloak_list_project_workspaces"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	whole, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(whole), fakeProjectID) {
		t.Errorf("the result lacks the workspace: %s", whole)
	}
	for _, secret := range plantedSecrets {
		if strings.Contains(string(whole), secret) {
			t.Errorf("the result holds the planted secret %q", secret)
		}
	}
}

type specRoute struct {
	method string
	path   *regexp.Regexp
	status int
}

// specSuccessRoutes reads the committed API spec and returns each route with
// the success status it declares, so the fake answers 201 to a create and 204
// to a delete as the real API does, and a tool never passes on a status the
// API would not send. Routes with a fixed segment come before those with a
// parameter, so a literal path wins.
func specSuccessRoutes(t *testing.T) []specRoute {
	t.Helper()
	raw, err := os.ReadFile("../platformclient/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]struct {
			Responses map[string]any `yaml:"responses"`
		} `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &spec); err != nil {
		t.Fatal(err)
	}
	param := regexp.MustCompile(`\\\{[^/]*\\\}`)
	var routes []specRoute
	for path, ops := range spec.Paths {
		for method, op := range ops {
			status := 0
			for code := range op.Responses {
				if n, err := strconv.Atoi(code); err == nil && n >= 200 && n < 300 && (status == 0 || n < status) {
					status = n
				}
			}
			if status == 0 {
				continue
			}
			re := "^" + param.ReplaceAllString(regexp.QuoteMeta(path), `[^/]+`) + "$"
			routes = append(routes, specRoute{strings.ToUpper(method), regexp.MustCompile(re), status})
		}
	}
	sort.Slice(routes, func(i, j int) bool {
		return strings.Count(routes[i].path.String(), "[^/]+") < strings.Count(routes[j].path.String(), "[^/]+")
	})
	return routes
}

// toolArgs sets the values a tool checks before it calls the API, such as a
// fixed set of names or an agreement to confirm, so the call goes through to
// the answer that is checked.
var toolArgs = map[string]map[string]any{
	"skycloak_apply_look_preset":            {"preset_id": "classic"},
	"skycloak_create_app":                   {"type": "confidential", "redirect_uris": []any{"https://app.example.test/cb"}},
	"skycloak_create_project":               {"region": "eu"},
	"skycloak_delete_provider":              {"confirm": true},
	"skycloak_end_user_session":             {"confirm": true},
	"skycloak_get_project":                  {"project_id": "44444444-4444-4444-8444-444444444444"}, // distinct from the provider preflight
	"skycloak_publish_look":                 {"confirm": true},
	"skycloak_remove_look_image":            {"image": "logo", "confirm": true},
	"skycloak_remove_project_logo":          {"confirm": true},
	"skycloak_restore_previous_look":        {"confirm": true},
	"skycloak_revert_look_field":            {"field": "primaryColor"},
	"skycloak_save_look_draft":              {"primary_color": "#112233"},
	"skycloak_set_look_image":               {"image": "logo", "image_base64": tinyPNG(), "confirm": true},
	"skycloak_sign_out_user_everywhere":     {"confirm": true},
	"skycloak_update_app":                   {"redirect_uris": []any{"https://app.example.test/cb"}},
	"skycloak_upload_look_background_image": {"image_base64": tinyPNG()},
}

// tinyPNG is a valid image, base64 encoded, for the upload tool.
func tinyPNG() string {
	var b bytes.Buffer
	_ = png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 2, 2)))
	return base64.StdEncoding.EncodeToString(b.Bytes())
}
