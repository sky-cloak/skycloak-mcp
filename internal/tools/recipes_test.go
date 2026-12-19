package tools

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

func (s stubAPI) RevertRecipe(context.Context, string, string, string, bool) (*skycloak.RevertRecipeResult, error) {
	panic("unexpected recipe revert")
}

func TestRevertRecipe(t *testing.T) {
	const cluster = "9a1f0f0e-1b2c-4d3e-8f5a-6b7c8d9e0f11"
	const changes = `[{"key":"flow","label":"Browser flow","previous":"custom","proposed":"browser"},{"key":"policy","label":"Policy","previous":{"enabled":true},"proposed":null}]`
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		recipe, body := "passkeys", "{}"
		if n == 2 {
			body = `{"force":true}`
		}
		if n == 3 {
			recipe = "mfa"
		}
		got, _ := io.ReadAll(r.Body)
		if r.Header.Get(skycloak.HeaderMCPTool) != "skycloak_revert_recipe" || r.URL.RawQuery != "" {
			t.Error("expected the recipe tool header and no query parameters")
		}
		if r.Method != "POST" || r.URL.Path != "/clusters/"+cluster+"/realms/example/recipes/"+recipe+"/revert" || strings.TrimSpace(string(got)) != body {
			t.Errorf("unexpected request %s %s %s", r.Method, r.URL.Path, got)
		}
		w.Header().Set("Content-Type", "application/problem+json")
		switch n {
		case 1:
			w.WriteHeader(409)
			_, _ = io.WriteString(w, `{"code":"revert_would_overwrite","using_defaults":true,"changes":`+changes+`}`)
		case 2:
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"using_defaults":true,"changes":`+changes+`,"branding_reapplied":true}`)
		case 3:
			w.Header().Set("Retry-After", "15")
			w.WriteHeader(409)
			_, _ = io.WriteString(w, `{"code":"cluster_updating","detail":"Cluster is updating"}`)
		default:
			t.Error("unexpected retry")
			w.WriteHeader(400)
		}
	}))
	defer srv.Close()
	cs := liveSession(t, srv)
	args := map[string]any{"cluster_id": cluster, "realm": "example", "recipe": "Passkeys", "confirm": true}
	res := callTool(t, cs, "skycloak_revert_recipe", args)
	var out skycloak.RevertRecipeResult
	b, err := json.Marshal(res.StructuredContent)
	if err != nil || json.Unmarshal(b, &out) != nil || !res.IsError || out.Reverted || !out.UsingDefaults || len(out.Changes) != 2 || calls.Load() != 1 {
		t.Fatalf("unexpected refusal %s %s", b, resultText(res))
	}
	for _, want := range []string{"defaults", "force=true", "Browser flow", "custom", "browser", `"enabled":true`, `"proposed":null`} {
		if !strings.Contains(resultText(res), want) {
			t.Errorf("missing %q in %s", want, resultText(res))
		}
	}
	args["force"] = true
	res = callTool(t, cs, "skycloak_revert_recipe", args)
	b, err = json.Marshal(res.StructuredContent)
	if err != nil || json.Unmarshal(b, &out) != nil || res.IsError || !out.Reverted || !out.BrandingReapplied {
		t.Fatalf("unexpected forced result %s %s", b, resultText(res))
	}
	args["recipe"] = "MFA"
	args["force"] = false
	res = callTool(t, cs, "skycloak_revert_recipe", args)
	if !res.IsError || !strings.Contains(resultText(res), "15 seconds") || strings.Contains(resultText(res), "force=true") || calls.Load() != 3 {
		t.Fatalf("unexpected update conflict %s", resultText(res))
	}
}

func TestRevertRecipeGuards(t *testing.T) {
	for _, in := range []RevertRecipeInput{
		{ClusterID: "c", Realm: "r", Recipe: "passkeys", Force: true},
		{ClusterID: "c", Realm: "r", Recipe: "mfa"},
		{ClusterID: "c", Realm: "r", Recipe: "pkce", Confirm: true},
		{ClusterID: "c", Recipe: "mfa", Confirm: true},
	} {
		res, _, err := revertRecipeHandler(stubAPI{})(t.Context(), nil, in)
		if err != nil || !res.IsError {
			t.Errorf("accepted %+v", in)
		}
	}
	const name = "skycloak_revert_recipe"
	scopes := Scopes{"realms:write": true}
	if !slices.Contains(registeredTools(t, true, scopes), name) || slices.Contains(registeredTools(t, false, scopes), name) || slices.Contains(registeredTools(t, true, Scopes{"realms:read": true}), name) {
		t.Error("revert requires writes and realms:write")
	}
}
