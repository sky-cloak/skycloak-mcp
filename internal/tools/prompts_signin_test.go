package tools

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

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

// secretValueRE finds a client secret name (client_secret, clientSecret or
// OIDC_CLIENT_SECRET) followed by a colon or equals sign, or by a comma when
// the name is quoted, and the start of its value, which is a quoted string or
// a bare word. The value is captured.
var secretValueRE = regexp.MustCompile("(?i)(?:client_secret|clientsecret|oidc_client_secret)(?:[\"'`]?\\s*[:=]|[\"'`]\\s*,)\\s*([\"'`][^\"'`\\s]|[^\\s\"'`,;&)}\\]]+)")

// secretReferenceRE matches a value read from the environment, which is how the
// generated code is meant to get its secret, or from the config that holds it.
var secretReferenceRE = regexp.MustCompile(`(?i)^(?:process\.env|import\.meta\.env|os\.environ|env\b|config\.clientSecret$)`)

// secretFallbackRE matches a reference that falls back to a literal.
var secretFallbackRE = regexp.MustCompile("(?i)^[\\w.]+(?:\\[[^\\]]*\\])?\\s*(?:\\?\\?|\\|\\|)\\s*[\"'`][^\"'`]")

// holdsSecretLiteral reports whether text writes a literal client secret:
// quoted with double quotes, single quotes or backticks, bare, as a form
// parameter value, or as the fallback of a reference. A value read from the
// environment or the config is not a literal.
func holdsSecretLiteral(text string) bool {
	for _, m := range secretValueRE.FindAllStringSubmatchIndex(text, -1) {
		if !secretReferenceRE.MatchString(text[m[2]:m[3]]) || secretFallbackRE.MatchString(text[m[2]:]) {
			return true
		}
	}
	return false
}

func TestSecretCheckFlagsEveryFormOfALiteralSecret(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		flagged    bool
	}{
		{"double quotes", `const client_secret = "s3cr3t"`, true},
		{"single quotes", `client_secret: 's3cr3t'`, true},
		{"backticks", "clientSecret = `s3cr3t`", true},
		{"no quotes", `client_secret = s3cr3t`, true},
		{"no quotes with a colon", `clientSecret: s3cr3t`, true},
		{"quoted name", `{"client_secret": "s3cr3t"}`, true},
		{"environment name quoted", `OIDC_CLIENT_SECRET="s3cr3t"`, true},
		{"environment name bare", `OIDC_CLIENT_SECRET=s3cr3t node server.mjs`, true},
		{"form parameter", `body = "grant_type=authorization_code&client_secret=s3cr3t&code=" + code`, true},
		{"form parameter object", `new URLSearchParams({ clientSecret: "s3cr3t" })`, true},
		{"form set", `form.set("client_secret", "s3cr3t")`, true},
		{"fallback after the environment", `const clientSecret = process.env.OIDC_CLIENT_SECRET ?? "s3cr3t"`, true},
		{"fallback after a bracket read", `clientSecret: process.env["OIDC_CLIENT_SECRET"] || 's3cr3t',`, true},
		{"form set from the config", `form.set("client_secret", config.clientSecret)`, false},
		{"read from the environment", `const clientSecret = process.env.OIDC_CLIENT_SECRET`, false},
		{"property from the environment", `client_secret: process.env.OIDC_CLIENT_SECRET,`, false},
		{"form parameter from the environment", `params.set("client_secret", process.env.OIDC_CLIENT_SECRET)`, false},
		{"name only", `Set OIDC_CLIENT_SECRET in the environment.`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := holdsSecretLiteral(tc.text); got != tc.flagged {
				t.Errorf("holdsSecretLiteral(%q) = %v, want %v", tc.text, got, tc.flagged)
			}
		})
	}
}

// The prompt reads only platform.App and platform.Project, which carry no
// secret, so no secret can reach the text. A field with "secret" in its Go or
// JSON name fails here.
func TestSignInCodeReadsATypeWithoutASecret(t *testing.T) {
	var walk func(rt reflect.Type, path string)
	walk = func(rt reflect.Type, path string) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct {
			return
		}
		for i := range rt.NumField() {
			f := rt.Field(i)
			at := path + "." + f.Name
			jsonName, _, _ := strings.Cut(f.Tag.Get("json"), ",")
			if strings.Contains(strings.ToLower(f.Name+" "+jsonName), "secret") {
				t.Errorf("%s carries a secret", at)
			}
			walk(f.Type, at)
		}
	}
	walk(reflect.TypeOf(platform.App{}), "App")
	walk(reflect.TypeOf(platform.Project{}), "Project")
}

func TestSignInCodeNeverCreatesAnApp(t *testing.T) {
	for _, appType := range []string{"public", "confidential"} {
		app := signInApp()
		app.Type = appType
		api := signInStub(app)
		api.gotApp = &appCall{}
		for _, framework := range []string{"nextjs", "express"} {
			if _, err := signInPrompt(t, api, map[string]string{"framework": framework, "project_id": signInProject, "app_id": "app-1"}); err != nil {
				t.Fatal(err)
			}
		}
		if got := api.gotApp; got.projectID != "" || got.name != "" || got.clientType != "" {
			t.Errorf("building the prompt for a %s app called CreateApp with %+v", appType, *got)
		}
	}
}

func TestSignInCodeConfidentialAppPointsToTheEnvironmentForItsSecret(t *testing.T) {
	app := signInApp()
	app.Type = "confidential"
	for _, framework := range []string{"nextjs", "express"} {
		t.Run(framework, func(t *testing.T) {
			text, err := signInPrompt(t, signInStub(app), map[string]string{"framework": framework, "project_id": signInProject, "app_id": "app-1"})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "OIDC_CLIENT_SECRET") || !strings.Contains(text, "confidential") {
				t.Error("a confidential app should be told where its secret goes")
			}
			if holdsSecretLiteral(text) {
				t.Error("text holds a client secret value")
			}
		})
	}
}

func TestSignInCodeTrimsTheProjectID(t *testing.T) {
	text, err := signInPrompt(t, signInStub(signInApp()), map[string]string{"framework": "express", "project_id": "  " + signInProject + " \n", "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(text, signInIssuer) {
		t.Error("text lacks the issuer")
	}
}

func TestSignInCodeWithoutAPortSaysWhereTheAddressIsServed(t *testing.T) {
	for scheme, port := range map[string]string{"https": "443", "http": "80"} {
		app := signInApp()
		app.RedirectURIs = []string{scheme + "://app.example.test/auth/callback"}
		text, err := signInPrompt(t, signInStub(app), map[string]string{"framework": "express", "project_id": signInProject, "app_id": "app-1"})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(text, "served on port "+port) || !strings.Contains(text, "behind the host or proxy") {
			t.Errorf("%s: step 4 does not explain the missing port:\n%s", scheme, text)
		}
		if strings.Contains(text, "which the redirect URI uses") {
			t.Errorf("%s: text claims the redirect URI uses port 3000", scheme)
		}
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
		{"unknown framework", signInStub(signInApp()), with("framework", "rails"), "framework must be nextjs or express"},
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
		{"login path", func() stubPlatform {
			a := signInApp()
			a.RedirectURIs = []string{"http://localhost:3000/login"}
			return signInStub(a)
		}(), base, "serves itself"},
		{"me path for next", func() stubPlatform {
			a := signInApp()
			a.RedirectURIs = []string{"http://localhost:3000/api/me"}
			return signInStub(a)
		}(), with("framework", "nextjs"), "serves itself"},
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
	if _, err := signInPrompt(t, stubPlatform{err: platform.ErrConnectAgain}, base); err == nil || !strings.Contains(err.Error(), platform.ErrConnectAgain.Error()) {
		t.Errorf("a sign-in failure lost its hint: %v", err)
	}
	if _, err := signInPrompt(t, signInStub(signInApp()), map[string]string{"framework": "express"}); err == nil {
		t.Error("a missing project_id was accepted")
	}
}

// codeBlocks returns the file path and code of every file in a prompt text.
func codeBlocks(t *testing.T, text string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, m := range regexp.MustCompile("(?s)\n([^\n]+)\n````(?:js|ts)\n(.*?)````").FindAllStringSubmatch(text, -1) {
		out[m[1]] = m[2]
	}
	if len(out) == 0 {
		t.Fatal("no code block")
	}
	return out
}

// nodeWithTypeStripping skips the test where node has no way to strip TypeScript
// types (older than 22.13) and returns the node binary otherwise.
func nodeWithTypeStripping(t *testing.T) string {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	if err := exec.Command(node, "-e", `if (typeof require("module").stripTypeScriptTypes !== "function") process.exit(1)`).Run(); err != nil {
		t.Skip("node has no module.stripTypeScriptTypes (needs node 22.13 or newer)")
	}
	return node
}

// stripTypesScript prints the file named by its first argument with the
// TypeScript types removed.
const stripTypesScript = `process.stdout.write(require("module").stripTypeScriptTypes(require("fs").readFileSync(process.argv[1], "utf8")))`

// TestSignInCodeTemplatesParse checks the filled code of both templates has
// no value left unfilled and is valid JavaScript or TypeScript syntax. It
// needs node 22.13 or newer and is skipped, with a message, where it is not.
func TestSignInCodeTemplatesParse(t *testing.T) {
	node := nodeWithTypeStripping(t)
	for _, framework := range []string{"express", "nextjs"} {
		text, err := signInPrompt(t, signInStub(signInApp()), map[string]string{"framework": framework, "project_id": signInProject, "app_id": "app-1"})
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		for name, code := range codeBlocks(t, text) {
			if m := markerRE.FindString(code); m != "" {
				t.Errorf("%s: value left unfilled: %s", name, m)
			}
			file := filepath.Join(dir, strings.ReplaceAll(name, "/", "_"))
			if err := os.WriteFile(file, []byte(code), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"--check", file}
			if strings.HasSuffix(name, ".ts") {
				// node --check does not strip types, so strip them first and
				// check the result as a module.
				stripped, err := exec.Command(node, "-e", stripTypesScript, file).Output()
				if err != nil {
					t.Errorf("%s: strip types: %v", name, err)
					continue
				}
				file += ".mjs"
				if err := os.WriteFile(file, stripped, 0o600); err != nil {
					t.Fatal(err)
				}
				args = []string{"--check", file}
			}
			if out, err := exec.Command(node, args...).CombinedOutput(); err != nil {
				t.Errorf("%s: node --check: %v\n%s", name, err, out)
			}
		}
	}
}

// TestExpressTemplateRefusesATransactionCookieAsASession runs the filled
// Express code against a stand-in issuer: the cookie /login sets for a
// sign-in in progress must not work as a signed-in session.
func TestExpressTemplateRefusesATransactionCookieAsASession(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	var issuer string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/authorize",
			"token_endpoint":         issuer + "/token",
			"userinfo_endpoint":      issuer + "/userinfo",
		})
	}))
	defer idp.Close()
	issuer = idp.URL

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()

	app := signInApp()
	app.RedirectURIs = []string{fmt.Sprintf("http://127.0.0.1:%d/auth/callback", port)}
	api := signInStub(app)
	api.projects[0].Issuer = issuer
	text, err := signInPrompt(t, api, map[string]string{"framework": "express", "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "server.mjs"), []byte(codeBlocks(t, text)["server.mjs"]), 0o600); err != nil {
		t.Fatal(err)
	}
	// express resolves from the folder of the file, so a stand-in module stands
	// in for it with the few calls the template makes.
	stub := filepath.Join(dir, "node_modules", "express")
	if err := os.MkdirAll(stub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stub, "package.json"), []byte(`{"name":"express","main":"index.js"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stub, "index.js"), []byte(expressStub), 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.CommandContext(t.Context(), node, filepath.Join(dir, "server.mjs"))
	cmd.Env = append(os.Environ(), fmt.Sprintf("PORT=%d", port))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()

	base := fmt.Sprintf("http://127.0.0.1:%d", port)
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	var login *http.Response
	for range 50 {
		if login, err = client.Get(base + "/login"); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatal(err)
	}
	_ = login.Body.Close()
	var tx string
	for _, c := range login.Cookies() {
		if c.Name == "oidc_tx" {
			tx = c.Value
		}
	}
	if tx == "" {
		t.Fatal("/login set no oidc_tx cookie")
	}
	req, _ := http.NewRequest(http.MethodGet, base+"/me", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: tx})
	res, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("/me with a transaction value as the session = %d, want 401", res.StatusCode)
	}

	// A callback with no state, against a transaction that has none, is refused.
	req, _ = http.NewRequest(http.MethodGet, base+"/auth/callback?code=x", nil)
	req.AddCookie(&http.Cookie{Name: "oidc_tx", Value: tx})
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("callback with no state = %d, want 400", res.StatusCode)
	}

	// With the right state, a token response without an access token is a 502
	// and userinfo is never asked (the stand-in answers every path with the
	// metadata, which holds no access_token).
	loc, err := url.Parse(login.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodGet, base+"/auth/callback?code=x&state="+url.QueryEscape(loc.Query().Get("state")), nil)
	req.AddCookie(&http.Cookie{Name: "oidc_tx", Value: tx})
	res, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadGateway {
		t.Errorf("callback with no access token = %d, want 502", res.StatusCode)
	}
}

// sealRoundTripScript imports the filled oidc.ts, as plain JavaScript, and
// prints what seal and unseal do with two purposes and with an expired value.
const sealRoundTripScript = `
const m = await import(process.argv[2]);
const tx = m.seal("oidc_tx", { state: "s", verifier: "v" }, 600);
const session = m.seal("session", { sub: "u" }, 600);
const expired = m.seal("session", { sub: "u" }, -1);
console.log(JSON.stringify({
  sameBack: m.unseal("oidc_tx", tx),
  txAsSession: m.unseal("session", tx),
  sessionAsTx: m.unseal("oidc_tx", session),
  session: m.unseal("session", session),
  expired: m.unseal("session", expired),
}));
`

// TestNextTemplateRefusesATransactionCookieAsASession runs the seal and
// unseal of the filled Next.js code: a value made for one purpose is refused
// for another, and an expired value is refused.
func TestNextTemplateRefusesATransactionCookieAsASession(t *testing.T) {
	node := nodeWithTypeStripping(t)
	text, err := signInPrompt(t, signInStub(signInApp()), map[string]string{"framework": "nextjs", "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "oidc.ts")
	if err := os.WriteFile(src, []byte(codeBlocks(t, text)["lib/oidc.ts"]), 0o600); err != nil {
		t.Fatal(err)
	}
	stripped, err := exec.Command(node, "-e", stripTypesScript, src).Output()
	if err != nil {
		t.Fatal(err)
	}
	mod := filepath.Join(dir, "oidc.mjs")
	if err := os.WriteFile(mod, stripped, 0o600); err != nil {
		t.Fatal(err)
	}
	runner := filepath.Join(dir, "run.mjs")
	if err := os.WriteFile(runner, []byte(sealRoundTripScript), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(node, runner, mod).Output()
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("output %q: %v", out, err)
	}
	if got["sameBack"] == nil || got["session"] == nil {
		t.Errorf("a sealed value did not come back for its own purpose: %s", out)
	}
	for _, k := range []string{"txAsSession", "sessionAsTx", "expired"} {
		if got[k] != nil {
			t.Errorf("%s was accepted: %s", k, out)
		}
	}
}

func TestNextTemplateRefusesATokenResponseWithoutAnAccessToken(t *testing.T) {
	node := nodeWithTypeStripping(t)
	text, err := signInPrompt(t, signInStub(signInApp()), map[string]string{"framework": "nextjs", "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	blocks := codeBlocks(t, text)
	// Run the callback with the filled OIDC module and the standard Response
	// implementation of the JSON response used by the refusal path.
	callback := strings.NewReplacer(
		`import { NextRequest, NextResponse } from "next/server";`, `const NextResponse = Response;`,
		`from "@/lib/oidc"`, `from "./oidc.mjs"`,
	).Replace(blocks["app/auth/callback/route.ts"])
	dir := t.TempDir()
	for name, code := range map[string]string{"oidc": blocks["lib/oidc.ts"], "callback": callback} {
		src := filepath.Join(dir, name+".ts")
		if err := os.WriteFile(src, []byte(code), 0o600); err != nil {
			t.Fatal(err)
		}
		stripped, err := exec.Command(node, "-e", stripTypesScript, src).Output()
		if err != nil {
			t.Fatalf("%s: strip types: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name+".mjs"), stripped, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.CommandContext(t.Context(), node, "--input-type=module", "-e", nextMissingAccessTokenScript)
	cmd.Dir = dir
	cmd.Env = []string{}
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("run callback: %v\n%s", err, out)
	}
}

const nextMissingAccessTokenScript = `
import assert from "node:assert/strict";
import { GET } from "./callback.mjs";
import { config, seal } from "./oidc.mjs";

const discovery = new URL(".well-known/openid-configuration", config.issuer).href;
const token = new URL("token", config.issuer).href;
const userinfo = new URL("userinfo", config.issuer).href;
const calls = [];
globalThis.fetch = async (url) => {
  calls.push(url);
  if (url === discovery) {
    return Response.json({ issuer: config.issuer, token_endpoint: token, userinfo_endpoint: userinfo });
  }
  if (url === token) return Response.json({});
  assert.fail("unexpected fetch: " + url);
};

const nextUrl = new URL(config.redirectUri);
nextUrl.search = "code=x&state=s";
const tx = seal("oidc_tx", { state: "s", verifier: "v" }, 600);
const result = await GET({ nextUrl, cookies: new Map([["oidc_tx", { value: tx }]]) });
assert.equal(result.status, 502);
assert.deepEqual(await result.json(), { error: "the token response had no access token" });
assert.deepEqual(calls, [discovery, token]);
`

// expressStub is the part of express the template uses, over node's http.
const expressStub = `
const http = require("node:http");
module.exports = function () {
  const routes = [];
  const app = { get: (path, fn) => routes.push([path, fn]),
    listen: (port, cb) => { http.createServer((rq, rs) => {
      const u = new URL(rq.url, "http://x");
      rq.query = Object.fromEntries(u.searchParams);
      const set = [];
      rs.status = (c) => { rs.statusCode = c; return rs; };
      rs.json = (o) => { rs.setHeader("content-type", "application/json"); rs.end(JSON.stringify(o)); return rs; };
      rs.type = () => rs;
      rs.send = (s) => { rs.end(s); return rs; };
      rs.cookie = (n, v) => { set.push(n + "=" + encodeURIComponent(v) + "; Path=/"); rs.setHeader("set-cookie", set); };
      rs.clearCookie = () => {};
      rs.redirect = (l) => { rs.statusCode = 302; rs.setHeader("location", l); rs.end(); };
      const r = routes.find(([p]) => p === u.pathname);
      if (!r) { rs.statusCode = 404; return rs.end(); }
      Promise.resolve(r[1](rq, rs, (e) => { rs.statusCode = 500; rs.end(String(e)); }));
    }).listen(port, cb); } };
  return app;
};
`
