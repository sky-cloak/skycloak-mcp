package main

import (
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestClassifyCredentialPlatformKey(t *testing.T) {
	for _, tt := range []struct {
		name, header, value string
		want                credentialKind
	}{
		{"bearer platform key", "Authorization", "Bearer sk_plt_abc", credentialPlatformKey},
		{"api-key platform key", "API-Key", "sk_plt_abc", credentialPlatformKey},
		{"bearer managed key", "Authorization", "Bearer sk_sc_abc", credentialAPIKey},
		{"api-key managed key", "API-Key", "sk_sc_abc", credentialAPIKey},
		{"api-key unknown", "API-Key", "whatever", credentialAPIKey},
		{"bearer token", "Authorization", "Bearer eyJhbGciOi.e30.sig", credentialToken},
		{"bearer unknown", "Authorization", "Bearer whatever", credentialToken},
		{"platform prefix only inside", "Authorization", "Bearer xsk_plt_abc", credentialToken},
	} {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("POST", "/mcp", nil)
			req.Header.Set(tt.header, tt.value)
			if _, got := classifyCredential(req); got != tt.want {
				t.Fatalf("kind = %d, want %d", got, tt.want)
			}
		})
	}
}

// headerTransport adds one credential header to every request.
type headerTransport struct{ name, value string }

func (h headerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set(h.name, h.value)
	return http.DefaultTransport.RoundTrip(r)
}

// hostedToolNames connects to a hosted handler with one credential and lists
// what it is shown.
func hostedToolNames(t *testing.T, cfg httpConfig, header, value string) ([]string, *mcp.ClientSession) {
	t.Helper()
	ts := httptest.NewServer(newHTTPHandler(cfg))
	t.Cleanup(ts.Close)
	ctx := context.Background()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "1.0.0"}, nil).Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           &http.Client{Transport: headerTransport{header, value}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	t.Cleanup(func() { _ = session.Close() })
	var names []string
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		names = append(names, tool.Name)
	}
	return names, session
}

func TestHostedSurfaceFollowsCredential(t *testing.T) {
	cfg := httpConfig{allowWrites: true}
	platformTools := []string{"skycloak_list_projects", "skycloak_create_project", "skycloak_list_project_apps", "skycloak_add_google_provider"}

	for _, tt := range []struct{ name, header, value string }{
		{"managed key", "API-Key", "sk_sc_test_aaa_bbb"},
		{"managed bearer", "Authorization", "Bearer sk_sc_test_aaa_bbb"},
		{"unknown bearer", "Authorization", "Bearer something-else"},
		{"unknown api key", "API-Key", "something-else"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names, _ := hostedToolNames(t, cfg, tt.header, tt.value)
			if !slices.Contains(names, "skycloak_list_clusters") {
				t.Fatalf("Managed Keycloak tools missing: %v", names)
			}
			for _, p := range platformTools {
				if slices.Contains(names, p) {
					t.Fatalf("Managed Keycloak caller was shown %s", p)
				}
			}
		})
	}

	for _, tt := range []struct{ name, header, value string }{
		{"platform bearer", "Authorization", "Bearer sk_plt_test_key"},
		{"platform api key", "API-Key", "sk_plt_test_key"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			names, _ := hostedToolNames(t, cfg, tt.header, tt.value)
			for _, p := range platformTools {
				if !slices.Contains(names, p) {
					t.Fatalf("Platform caller is missing %s: %v", p, names)
				}
			}
			if slices.Contains(names, "skycloak_list_clusters") {
				t.Fatalf("Platform caller was shown a Managed Keycloak tool: %v", names)
			}
		})
	}
}

func TestHostedPlatformWritesFollowAllowWrites(t *testing.T) {
	names, _ := hostedToolNames(t, httpConfig{allowWrites: false}, "API-Key", "sk_plt_test_key")
	if !slices.Contains(names, "skycloak_list_projects") {
		t.Fatalf("read tool missing: %v", names)
	}
	for _, w := range []string{"skycloak_create_project", "skycloak_create_app", "skycloak_add_google_provider", "skycloak_delete_provider", "skycloak_set_broker_setting"} {
		if slices.Contains(names, w) {
			t.Fatalf("write tool %s listed without allow-writes", w)
		}
	}
	// The per-session readonly switch narrows a write-capable server the same way.
	ts := httptest.NewServer(newHTTPHandler(httpConfig{allowWrites: true}))
	defer ts.Close()
	session, err := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "1.0.0"}, nil).Connect(context.Background(), &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp?readonly=true",
		HTTPClient:           &http.Client{Transport: headerTransport{"API-Key", "sk_plt_test_key"}},
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	defer func() { _ = session.Close() }()
	for tool, err := range session.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if tool.Name == "skycloak_create_project" {
			t.Fatal("write tool listed in a readonly session")
		}
	}
}

// The Platform is called at the configured endpoint with the caller's own key,
// never one from the environment.
func TestHostedPlatformCallUsesCallerKey(t *testing.T) {
	t.Setenv("SKYCLOAK_PLATFORM_API_KEY", "sk_plt_from_environment")
	var mu sync.Mutex
	var auth []string
	var paths []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auth = append(auth, r.Header.Get("Authorization"))
		paths = append(paths, r.URL.Path)
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"code":"unauthorized","message":"no"}`))
	}))
	defer upstream.Close()

	_, session := hostedToolNames(t, httpConfig{platformEndpoint: upstream.URL}, "Authorization", "Bearer sk_plt_caller_key")
	res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "skycloak_list_projects"})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !res.IsError {
		t.Fatal("expected the refusal to reach the model as a tool error")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(auth) == 0 {
		t.Fatal("the Platform endpoint was not called")
	}
	for i, a := range auth {
		if a != "Bearer sk_plt_caller_key" {
			t.Fatalf("request %d carried %q, want the caller's key", i, a)
		}
		if !strings.HasPrefix(paths[i], "/v1/") {
			t.Fatalf("request %d went to %q, want a /v1 path", i, paths[i])
		}
	}
}

func TestPlatformEndpointDefaultAndValidation(t *testing.T) {
	if got := (httpConfig{}).platformConfig("k").Endpoint; got != "https://api.skycloak.io" {
		t.Fatalf("default endpoint = %q", got)
	}
	if got := (httpConfig{platformEndpoint: "https://api.example.test"}).platformConfig("k").Endpoint; got != "https://api.example.test" {
		t.Fatalf("configured endpoint = %q", got)
	}
	if err := (httpConfig{platformEndpoint: "http://api.example.test"}).validate(); err == nil {
		t.Fatal("plain http to a remote host was accepted")
	}
	if err := (httpConfig{platformEndpoint: "https://api.example.test"}).validate(); err != nil {
		t.Fatalf("valid endpoint refused: %v", err)
	}
}

func TestStartupLogNamesPlatformEndpointWithoutKey(t *testing.T) {
	var buf safeBuffer
	t.Setenv("SKYCLOAK_PLATFORM_API_KEY", "sk_plt_must_not_appear")
	logStartupConfig(httpConfig{logger: log.New(&buf, "", 0)})
	got := buf.String()
	if !strings.Contains(got, "platform_endpoint=https://api.skycloak.io") {
		t.Fatalf("default endpoint not logged: %s", got)
	}
	if strings.Contains(got, "sk_plt_") {
		t.Fatalf("startup line shows a key: %s", got)
	}
}
