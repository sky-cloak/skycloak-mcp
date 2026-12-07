package tools

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

const (
	signInProject = "0b8a4d52-6d1e-4a58-9d57-3f2c7c1d9a10"
	signInIssuer  = "https://acme.example.test/"
	signInClient  = "client-abc123"
)

func signInStub(app platform.App) stubPlatform {
	return stubPlatform{
		projects: []platform.Project{{ID: signInProject, Name: "acme", Issuer: signInIssuer}},
		apps:     []platform.App{app},
	}
}

func signInApp() platform.App {
	return platform.App{
		ID: "app-1", Name: "Web", ClientID: signInClient, Type: "public", Protocol: "oidc",
		RedirectURIs: []string{"http://localhost:3100/auth/callback", "https://app.example.test/auth/callback"},
	}
}

func signInPrompt(t *testing.T, api PlatformAPI, args map[string]string) (string, error) {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, api, false)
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
	res, err := cs.GetPrompt(t.Context(), &mcp.GetPromptParams{Name: "sign_in_code", Arguments: args})
	if err != nil {
		return "", err
	}
	return res.Messages[0].Content.(*mcp.TextContent).Text, nil
}

func TestSignInCodeIsOfferedWithTheProjectTools(t *testing.T) {
	for _, writes := range []bool{false, true} {
		s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
		RegisterPlatform(s, stubPlatform{}, writes)
		ct, st := mcp.NewInMemoryTransports()
		ss, err := s.Connect(t.Context(), st, nil)
		if err != nil {
			t.Fatal(err)
		}
		cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for p, err := range cs.Prompts(t.Context(), nil) {
			if err != nil {
				t.Fatal(err)
			}
			names = append(names, p.Name)
			if strings.Contains(strings.ToLower(p.Description), "tenant") {
				t.Errorf("prompt %s says tenant", p.Name)
			}
		}
		_ = cs.Close()
		_ = ss.Close()
		if len(names) != 1 || names[0] != "sign_in_code" {
			t.Errorf("allowWrites=%v: prompts = %v, want [sign_in_code]", writes, names)
		}
	}

}

func TestSignInCodeFillsEveryValue(t *testing.T) {
	for _, framework := range []string{"nextjs", "express", "Next.js App Router"} {
		t.Run(framework, func(t *testing.T) {
			text, err := signInPrompt(t, signInStub(signInApp()), map[string]string{
				"framework": framework, "project_id": signInProject, "app_id": "app-1",
			})
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`"` + signInIssuer + `"`, `"` + signInClient + `"`, `"http://localhost:3100/auth/callback"`, "port 3100"} {
				if !strings.Contains(text, want) {
					t.Errorf("text lacks %s", want)
				}
			}
			if m := markerRE.FindString(text); m != "" {
				t.Errorf("a value is left unfilled: %s", m)
			}
			if strings.Contains(text, "<") && regexp.MustCompile(`<(client|issuer|your)`).MatchString(strings.ToLower(text)) {
				t.Error("text holds a placeholder")
			}
			if strings.Contains(strings.ToLower(text), "tenant") {
				t.Error("text says tenant")
			}
			if !strings.Contains(text, "public") || strings.Contains(text, "client secret, tell") {
				t.Error("a public app should be told it needs no secret")
			}
		})
	}
}

func TestSignInCodeFilePaths(t *testing.T) {
	args := map[string]string{"framework": "nextjs", "project_id": signInProject, "app_id": signInClient}
	text, err := signInPrompt(t, signInStub(signInApp()), args)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"lib/oidc.ts", "app/login/route.ts", "app/auth/callback/route.ts", "app/api/me/route.ts"} {
		if !strings.Contains(text, "\n"+p+"\n") {
			t.Errorf("no file %s", p)
		}
	}
	args["framework"] = "express"
	args["redirect_uri"] = "https://app.example.test/auth/callback"
	text, err = signInPrompt(t, signInStub(signInApp()), args)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "\nserver.mjs\n") || !strings.Contains(text, "PORT=3000 node server.mjs") {
		t.Error("express file or start command missing")
	}
}

func TestSignInCodeConfidentialAppNeverGetsASecretInTheText(t *testing.T) {
	app := signInApp()
	app.Type = "confidential"
	text, err := signInPrompt(t, signInStub(app), map[string]string{"framework": "express", "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, "OIDC_CLIENT_SECRET") || !strings.Contains(text, "confidential") {
		t.Error("a confidential app should be told where its secret goes")
	}
}

func TestSignInCodeEscapesValues(t *testing.T) {
	app := signInApp()
	app.ClientID = `a"b\n</script>`
	text, err := signInPrompt(t, signInStub(app), map[string]string{"framework": "express", "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, `"a\"b\\n\u003c/script\u003e"`) {
		t.Errorf("client ID is not a safe string literal:\n%s", text)
	}
}

func TestSignInCodeRefusals(t *testing.T) {
	base := map[string]string{"framework": "express", "project_id": signInProject, "app_id": "app-1"}
	with := func(k, v string) map[string]string {
		m := map[string]string{}
		for a, b := range base {
			m[a] = b
		}
		m[k] = v
		return m
	}
	for _, tc := range []struct {
		name string
		api  stubPlatform
		args map[string]string
		want string
	}{
		{"unknown framework", signInStub(signInApp()), with("framework", "rails"), "framework must be"},
		{"unknown app", signInStub(signInApp()), with("app_id", "nope"), "not found"},
		{"redirect not on the app", signInStub(signInApp()), with("redirect_uri", "http://localhost:1/x"), "not one of the app's redirect URIs"},
		{"no issuer", stubPlatform{projects: []platform.Project{{ID: signInProject}}, apps: []platform.App{signInApp()}}, base, "no issuer"},
		{"project unreadable", stubPlatform{apps: []platform.App{signInApp()}}, base, "could not read the project"},
		{"saml app", func() stubPlatform { a := signInApp(); a.Protocol = "saml"; return signInStub(a) }(), base, "OIDC apps"},
		{"no redirect", func() stubPlatform { a := signInApp(); a.RedirectURIs = nil; return signInStub(a) }(), base, "no redirect URI"},
		{"app scheme", func() stubPlatform {
			a := signInApp()
			a.RedirectURIs = []string{"myapp://cb"}
			return signInStub(a)
		}(), base, "http or https"},
		{"root callback", func() stubPlatform {
			a := signInApp()
			a.RedirectURIs = []string{"http://localhost:3000/"}
			return signInStub(a)
		}(), base, "plain path"},
		{"odd callback", func() stubPlatform {
			a := signInApp()
			a.RedirectURIs = []string{"http://localhost:3000/a/*"}
			return signInStub(a)
		}(), base, "plain path"},
		{"underscore for next", func() stubPlatform {
			a := signInApp()
			a.RedirectURIs = []string{"http://localhost:3000/_auth/cb"}
			return signInStub(a)
		}(), with("framework", "nextjs"), "underscore"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := signInPrompt(t, tc.api, tc.args)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to hold %q", err, tc.want)
			}
		})
	}
	if _, err := signInPrompt(t, signInStub(signInApp()), map[string]string{"framework": "express"}); err == nil {
		t.Error("a missing project_id was accepted")
	}
}

// TestSignInCodeTemplatesParse checks the filled code is valid JavaScript, so
// a template cannot ship with a syntax error. It needs node and is skipped
// where node is missing.
func TestSignInCodeTemplatesParse(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	text, err := signInPrompt(t, signInStub(signInApp()), map[string]string{"framework": "express", "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile("(?s)````js\n(.*?)````").FindStringSubmatch(text)
	if m == nil {
		t.Fatal("no code block")
	}
	file := filepath.Join(t.TempDir(), "server.mjs")
	if err := os.WriteFile(file, []byte(m[1]), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(node, "--check", file).CombinedOutput(); err != nil {
		t.Fatalf("node --check: %v\n%s", err, out)
	}
}
