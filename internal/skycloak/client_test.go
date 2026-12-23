package skycloak

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const cuid = "11111111-1111-1111-1111-111111111111"

func newTestClient(url string) *Client {
	return New(url, "sk_sc_test_aaa_bbb", "2026-03-01")
}

func writeJSON(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func TestListClusters(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("API-Key"); got != "sk_sc_test_aaa_bbb" {
			t.Errorf("API-Key header = %q", got)
		}
		if r.URL.Path != "/clusters" {
			t.Errorf("path = %q", r.URL.Path)
		}
		writeJSON(w, 200, `[{"id":"`+cuid+`","name":"prod","status":"available"}]`)
	}))
	defer srv.Close()

	clusters, err := newTestClient(srv.URL).ListClusters(context.Background(), ListClustersParams{Limit: 10})
	if err != nil {
		t.Fatalf("ListClusters: %v", err)
	}
	if len(clusters) != 1 || clusters[0].Name != "prod" {
		t.Fatalf("unexpected clusters: %+v", clusters)
	}
}

func TestCreateRealm(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/clusters/"+cuid+"/realms" {
			writeJSON(w, http.StatusCreated, `{"name":"acme","display_name":"Acme","enabled":true}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	realm, err := newTestClient(srv.URL).CreateRealm(context.Background(), cuid, Realm{Name: "acme", DisplayName: "Acme"})
	if err != nil || realm.Name != "acme" || !realm.Enabled {
		t.Fatalf("CreateRealm: %+v, %v", realm, err)
	}
}

func TestProblemError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"title":"Forbidden","status":403,"detail":"missing scope clusters:read"}`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).ListClusters(context.Background(), ListClustersParams{})
	apiErr, ok := AsAPIError(err)
	if !ok {
		t.Fatalf("want *APIError, got %T (%v)", err, err)
	}
	if apiErr.StatusCode != 403 || apiErr.Problem.Detail == "" {
		t.Fatalf("unexpected APIError: %+v", apiErr)
	}
}

// New must not install its retry transport onto a client the caller owns: that
// would leak retry behavior into every other request they make with it.
func TestWithHTTPClientLeavesCallersClientUntouched(t *testing.T) {
	caller := &http.Client{}
	_ = New("https://example.invalid", "k", "v", WithHTTPClient(caller))
	if caller.Transport != nil {
		t.Fatalf("New mutated the caller's client: Transport = %T", caller.Transport)
	}
}

// A server started with no credential registers its tools so that a directory
// can introspect it, which means a Client can exist with no key. Calling one
// has to fail before the request goes out, with an error that says how to fix
// it, rather than sending an empty API-Key header for a bare 401.
func TestCallWithoutAPIKeyExplainsHowToSupplyOne(t *testing.T) {
	reached := false
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer srv.Close()

	_, err := New(srv.URL, "", "2026-03-01").ListClusters(context.Background(), ListClustersParams{})
	if !errors.Is(err, ErrNoAPIKey) {
		t.Fatalf("err = %v, want ErrNoAPIKey", err)
	}
	if !strings.Contains(err.Error(), "SKYCLOAK_API_KEY") {
		t.Errorf("error %q does not name the environment variable that fixes it", err)
	}
	if reached {
		t.Error("an uncredentialed call reached the API; it must fail locally")
	}
}

func TestFieldProblemEchoIsBoundedAndSkipsSecrets(t *testing.T) {
	long := strings.Repeat("a", 500)
	for _, tc := range []struct {
		name string
		f    FieldProblem
		want string
		not  string
	}{
		{"short value", FieldProblem{Field: "deny", Value: "192.0.2.1", Detail: "bad"}, "deny 192.0.2.1: bad", ""},
		{"long value capped", FieldProblem{Field: "deny", Value: long}, "...", long},
		{"secret field", FieldProblem{Field: "client_secret", Value: "hunter2", Detail: "bad"}, "client_secret: bad", "hunter2"},
		{"password field", FieldProblem{Field: "password", Value: "hunter2"}, "password", "hunter2"},
		{"object value", FieldProblem{Field: "body", Value: map[string]any{"a": "b"}, Detail: "bad"}, "body: bad", "map"},
	} {
		got := tc.f.String()
		if !strings.Contains(got, tc.want) || (tc.not != "" && strings.Contains(got, tc.not)) {
			t.Errorf("%s: got %q", tc.name, got)
		}
	}
}

func TestFieldProblemStringMissingParts(t *testing.T) {
	for _, tc := range []struct {
		f    FieldProblem
		want string
	}{
		{FieldProblem{Value: "bad"}, "bad"},
		{FieldProblem{Detail: "invalid address"}, "invalid address"},
		{FieldProblem{Value: "bad", Detail: "invalid address"}, "bad: invalid address"},
		{FieldProblem{Field: "address", Value: "", Detail: "required"}, "address: required"},
		{FieldProblem{}, ""},
	} {
		if got := tc.f.String(); got != tc.want {
			t.Errorf("String() = %q, want %q", got, tc.want)
		}
	}
}

func TestFieldProblemSecretHints(t *testing.T) {
	for _, field := range []string{
		"apiKey", "apikey", "privateKey", "key_id", "api_key", "password", "client_secret",
		"accessToken", "userCredentials", "keycloak_version_extra", "other_keycloak_version", "apiKey.value",
	} {
		f := FieldProblem{Field: field, Value: "example", Detail: "invalid"}
		if f.String() != field+": invalid" {
			t.Errorf("expected only field and detail for %s", field)
		}
	}
	for _, field := range []string{"keycloak_version", "realms[0].keycloak_version", "realms[0].KEYCLOAK_VERSION"} {
		f := FieldProblem{Field: field, Value: "26.0"}
		if got := f.String(); got != field+" 26.0" {
			t.Errorf("missing version in %q", got)
		}
	}
}

func TestAPIErrorJoinsFieldProblems(t *testing.T) {
	err := &APIError{StatusCode: http.StatusUnprocessableEntity, Problem: Problem{
		Title: "Validation failed",
		Errors: []FieldProblem{
			{Field: "deny_ips_or_cidrs[0]", Value: "192.0.2.999", Detail: "invalid address"},
			{Field: "deny_ips_or_cidrs[1]", Value: "203.0.113.0/2", Detail: "range too wide"},
		},
	}}
	want := "skycloak api 422: Validation failed; deny_ips_or_cidrs[0] 192.0.2.999: invalid address; deny_ips_or_cidrs[1] 203.0.113.0/2: range too wide"
	if got := err.Error(); got != want {
		t.Fatalf("Error() = %q, want %q", got, want)
	}
}
