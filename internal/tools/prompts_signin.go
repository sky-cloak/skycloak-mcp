package tools

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
	"github.com/sky-cloak/skycloak-mcp/templates"
)

// signInFile is one file of a sign-in template: where it goes in the user's
// project and which embedded file holds its code. A path may hold {{CALLBACK}},
// the address path of the redirect URI.
type signInFile struct {
	path   string
	source string
}

// signInFramework is one template the sign_in_code prompt can return.
type signInFramework struct {
	name  string
	label string
	files []signInFile
	// run is the command that starts the app on a port.
	run func(port string) string
	// reserved are the paths the template serves itself, which a callback
	// path cannot use.
	reserved []string
	// setup is an extra step for the framework, or empty.
	setup string
}

var signInFrameworks = []signInFramework{
	{
		name:  "nextjs",
		label: "Next.js App Router",
		files: []signInFile{
			{"lib/oidc.ts", "nextjs/oidc.ts"},
			{"app/login/route.ts", "nextjs/login.ts"},
			{"app{{CALLBACK}}/route.ts", "nextjs/callback.ts"},
			{"app/api/me/route.ts", "nextjs/me.ts"},
		},
		run:      func(port string) string { return "npx next dev -p " + port },
		reserved: []string{"/login", "/api/me"},
		setup:    "If the app keeps its code in a src directory, put every file below under src/ (src/lib/oidc.ts, src/app/login/route.ts and so on), so the @/lib/oidc import resolves and there is only one app folder.",
	},
	{
		name:     "express",
		label:    "Express",
		files:    []signInFile{{"server.mjs", "express/server.mjs"}},
		run:      func(port string) string { return "PORT=" + port + " node server.mjs" },
		reserved: []string{"/login", "/me"},
		setup:    "The code imports express: if it is not a dependency of the app yet, install it with npm install express. It also needs to run as an ES module, which the .mjs name does.",
	},
}

// markerRE finds a template value that was not filled in.
var markerRE = regexp.MustCompile(`\{\{[A-Z_]+\}\}`)

// callbackPathRE is the address path a template can serve its callback on:
// plain segments only, so the path is safe as a file path and as an Express
// route.
var callbackPathRE = regexp.MustCompile(`^(/[A-Za-z0-9._-]+)+$`)

func registerSignInPrompt(s *mcp.Server, api PlatformAPI) {
	names := make([]string, len(signInFrameworks))
	for i, f := range signInFrameworks {
		names[i] = f.name
	}
	s.AddPrompt(&mcp.Prompt{
		Name:        "sign_in_code",
		Title:       "Add sign-in code to an app",
		Description: "Return working sign-in code for an app made with skycloak_create_app, as a Next.js App Router or an Express template, with its client ID, issuer and redirect URI filled in.",
		Arguments: []*mcp.PromptArgument{
			{Name: "framework", Description: "The framework of the app: " + strings.Join(names, " or ") + ".", Required: true},
			{Name: "project_id", Description: "The project ID the app belongs to.", Required: true},
			{Name: "app_id", Description: "The app ID or the client ID, as skycloak_list_project_apps shows them.", Required: true},
			{Name: "redirect_uri", Description: "Which of the app's redirect URIs the code should use. Leave empty to use the first."},
		},
	}, func(ctx context.Context, req *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		var args map[string]string
		if req.Params != nil {
			args = req.Params.Arguments
		}
		text, err := signInCodeText(ctx, api, args)
		if err != nil {
			return nil, err
		}
		return &mcp.GetPromptResult{
			Description: "Sign-in code for the app",
			Messages:    []*mcp.PromptMessage{{Role: "user", Content: &mcp.TextContent{Text: text}}},
		}, nil
	})
}

// signInCodeText reads the app and its project, and fills the chosen template
// with their real values. It fails rather than return a template with a value
// missing.
func signInCodeText(ctx context.Context, api PlatformAPI, args map[string]string) (string, error) {
	fw, ok := findSignInFramework(args["framework"])
	if !ok {
		names := make([]string, len(signInFrameworks))
		for i, f := range signInFrameworks {
			names[i] = f.name
		}
		return "", fmt.Errorf("framework must be %s, got %q", strings.Join(names, " or "), args["framework"])
	}
	for _, name := range []string{"project_id", "app_id"} {
		if strings.TrimSpace(args[name]) == "" {
			return "", fmt.Errorf("missing required argument %q", name)
		}
	}

	projectID := strings.TrimSpace(args["project_id"])
	apps, err := api.ListApps(ctx, projectID)
	if err != nil {
		return "", errors.New(promptErrorText("could not read the project's apps", err))
	}
	want := strings.TrimSpace(args["app_id"])
	i := slices.IndexFunc(apps, func(a platform.App) bool { return a.ID == want || a.ClientID == want })
	if i < 0 {
		return "", fmt.Errorf("app %q not found in the project, list the apps with skycloak_list_project_apps", want)
	}
	app := apps[i]
	if app.Protocol != "" && app.Protocol != "oidc" {
		return "", fmt.Errorf("app %q signs in with %s, the templates are for OIDC apps", app.Name, app.Protocol)
	}
	if app.ClientID == "" {
		return "", fmt.Errorf("app %q has no client ID", app.Name)
	}

	project, err := projectByID(ctx, api, projectID)
	if err != nil {
		return "", errors.New(promptErrorText("could not read the project", err))
	}
	if project.Issuer == "" {
		return "", fmt.Errorf("the project has no issuer yet, get it with skycloak_list_projects once it has one")
	}
	if u, err := url.Parse(project.Issuer); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", fmt.Errorf("the project's issuer %q is not an http or https address", project.Issuer)
	}

	redirect := strings.TrimSpace(args["redirect_uri"])
	if redirect == "" && len(app.RedirectURIs) > 0 {
		redirect = app.RedirectURIs[0]
	}
	if redirect == "" {
		return "", fmt.Errorf("app %q has no redirect URI, add one with skycloak_update_app", app.Name)
	}
	if !slices.Contains(app.RedirectURIs, redirect) {
		return "", fmt.Errorf("redirect_uri %q is not one of the app's redirect URIs: %s", redirect, strings.Join(app.RedirectURIs, " "))
	}
	ru, err := url.Parse(redirect)
	if err != nil || (ru.Scheme != "https" && ru.Scheme != "http") || ru.Host == "" {
		return "", fmt.Errorf("redirect URI %q is not an http or https address, the templates are for web apps", redirect)
	}
	cb := ru.Path
	if !callbackPathRE.MatchString(cb) || path.Clean(cb) != cb || slices.Contains(strings.Split(cb, "/"), "..") || slices.Contains(strings.Split(cb, "/"), ".") {
		return "", fmt.Errorf("redirect URI %q needs a plain path such as /auth/callback, change it with skycloak_update_app", redirect)
	}
	if slices.Contains(fw.reserved, cb) {
		return "", fmt.Errorf("redirect URI %q uses a path the template serves itself (%s), change it with skycloak_update_app", redirect, strings.Join(fw.reserved, " "))
	}
	if fw.name == "nextjs" {
		for _, seg := range strings.Split(cb, "/") {
			if strings.HasPrefix(seg, "_") {
				return "", fmt.Errorf("redirect URI %q has a path segment starting with an underscore, which Next.js does not route; change it with skycloak_update_app", redirect)
			}
		}
	}
	port := ru.Port()
	portless := port == ""
	if portless {
		port = "3000"
	}

	values := strings.NewReplacer(
		"{{ISSUER}}", jsString(project.Issuer),
		"{{CLIENT_ID}}", jsString(app.ClientID),
		"{{REDIRECT_URI}}", jsString(redirect),
		"{{CALLBACK_PATH}}", jsString(cb),
		"{{PORT}}", port,
	)

	var b strings.Builder
	fmt.Fprintf(&b, "Add sign-in to the user's %s app with the files below. They use plain OpenID Connect with PKCE and need no sign-in library. The values of the app %q are already in them.\n\n", fw.label, app.Name)
	fmt.Fprintf(&b, "- issuer: %s\n- client ID: %s\n- redirect URI: %s\n\n", project.Issuer, app.ClientID, redirect)
	b.WriteString("Steps:\n")
	b.WriteString("1. Create each file at the path given, in the user's project, with the contents as they are. If a file is already there, merge the code in and tell the user.\n")
	if app.Type == "confidential" {
		b.WriteString("2. This app is confidential, so sign-in also needs its client secret. It is not in the files: it is read from the OIDC_CLIENT_SECRET environment variable. Tell the user to put the secret in an untracked env file themselves, and never print it or write it into a file that is committed.\n")
	} else {
		b.WriteString("2. This app is public, so it has no client secret and none is needed.\n")
	}
	if fw.setup != "" {
		b.WriteString("   " + fw.setup + "\n")
	}
	b.WriteString("3. For more than a quick local try, set SESSION_SECRET to a long random value, so sessions survive a restart.\n")
	if portless {
		fmt.Fprintf(&b, "4. The redirect URI has no port, so its address is served on port %s. Start the app on port %s here, and put it behind the host or proxy that serves %s: %s\n", defaultPort(ru.Scheme), port, ru.Scheme+"://"+ru.Host, fw.run(port))
	} else {
		fmt.Fprintf(&b, "4. Start the app on port %s, which the redirect URI uses: %s\n", port, fw.run(port))
	}
	fmt.Fprintf(&b, "5. Check it: open %s/login, sign in, and you are sent back to the app. The signed-in user is the JSON at %s.\n", ru.Scheme+"://"+ru.Host, meAddress(fw, ru))

	for _, f := range fw.files {
		src, err := templates.FS.ReadFile(f.source)
		if err != nil {
			return "", fmt.Errorf("template %s: %w", f.source, err)
		}
		code := values.Replace(string(src))
		if m := markerRE.FindString(code); m != "" {
			return "", fmt.Errorf("template %s has a value left unfilled: %s", f.source, m)
		}
		fmt.Fprintf(&b, "\n%s\n````%s\n%s````\n", strings.ReplaceAll(f.path, "{{CALLBACK}}", cb), codeLanguage(f.source), code)
	}
	return b.String(), nil
}

// defaultPort is the port an address of the scheme uses when it names none.
func defaultPort(scheme string) string {
	if scheme == "https" {
		return "443"
	}
	return "80"
}

// promptErrorText words an API failure with the same hints the tools give.
func promptErrorText(what string, err error) string {
	res := platformToolError(err)
	text := err.Error()
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			text = tc.Text
		}
	}
	return what + ": " + text
}

func meAddress(fw signInFramework, ru *url.URL) string {
	p := "/me"
	if fw.name == "nextjs" {
		p = "/api/me"
	}
	return ru.Scheme + "://" + ru.Host + p
}

func findSignInFramework(name string) (signInFramework, bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	n = strings.NewReplacer(" ", "", "-", "", ".", "", "_", "").Replace(n)
	switch n {
	case "next", "nextjs", "nextjsapprouter", "approuter":
		n = "nextjs"
	}
	for _, f := range signInFrameworks {
		if f.name == n {
			return f, true
		}
	}
	return signInFramework{}, false
}

// jsString is s as a JavaScript string literal. JSON escaping is enough: it
// keeps quotes, backslashes, line breaks and the characters HTML cares about
// from ending the literal.
func jsString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// codeLanguage names the language of a template file for its code fence.
func codeLanguage(file string) string {
	if path.Ext(file) == ".ts" {
		return "ts"
	}
	return "js"
}
