package tools

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sky-cloak/skycloak-mcp/test/signinapp"
)

// Settings that name a real sign-in engine for the template test: a project's
// issuer, an app of it with its client ID and one redirect URI on this machine,
// and a user of the project. The test signs in against that engine as well
// when the password is set, and then needs all five.
const (
	envSignInTestIssuer   = "SIGN_IN_TEST_ISSUER"
	envSignInTestClientID = "SIGN_IN_TEST_CLIENT_ID"
	envSignInTestRedirect = "SIGN_IN_TEST_REDIRECT_URI"
	envSignInTestUsername = "SIGN_IN_TEST_USERNAME"
	envSignInTestPassword = "SIGN_IN_TEST_PASSWORD"
)

// signInEngine is what a template signs in against: the stand-in, or a real
// engine named by the settings.
type signInEngine struct {
	issuer, clientID   string
	username, password string
	// redirect is the app's one redirect URI. Empty for the stand-in, which
	// takes any port of this machine.
	redirect string
	// standIn is set when the engine is the stand-in.
	standIn *signinapp.StandIn
}

// realSignInEngine reads the settings. ok is false when no password is set.
func realSignInEngine(getenv func(string) string) (e signInEngine, ok bool, err error) {
	e = signInEngine{
		issuer: getenv(envSignInTestIssuer), clientID: getenv(envSignInTestClientID), redirect: getenv(envSignInTestRedirect),
		username: getenv(envSignInTestUsername), password: getenv(envSignInTestPassword),
	}
	if e.password == "" {
		return signInEngine{}, false, nil
	}
	var missing []string
	for name, v := range map[string]string{envSignInTestIssuer: e.issuer, envSignInTestClientID: e.clientID, envSignInTestRedirect: e.redirect, envSignInTestUsername: e.username} {
		if v == "" {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		return signInEngine{}, false, fmt.Errorf("%s is set, so these must be set too: %s", envSignInTestPassword, strings.Join(missing, ", "))
	}
	if _, err := portOf(e.redirect); err != nil {
		return signInEngine{}, false, fmt.Errorf("%s: %w", envSignInTestRedirect, err)
	}
	return e, true, nil
}

// portOf is the port a redirect URI on this machine names.
func portOf(redirect string) (int, error) {
	u, err := url.Parse(redirect)
	if err != nil || u.Scheme != "http" || (u.Hostname() != "localhost" && u.Hostname() != "127.0.0.1") {
		return 0, fmt.Errorf("must be an http address on localhost or 127.0.0.1 with a port")
	}
	port, err := strconv.Atoi(u.Port())
	if err != nil {
		return 0, fmt.Errorf("must be an http address on localhost or 127.0.0.1 with a port")
	}
	return port, nil
}

func TestRealSignInEngineSettings(t *testing.T) {
	all := map[string]string{
		envSignInTestIssuer: "https://acme.example.test", envSignInTestClientID: "c1", envSignInTestRedirect: "http://localhost:3100/auth/callback",
		envSignInTestUsername: "u@example.test", envSignInTestPassword: "a-password-that-must-not-be-printed",
	}
	without := func(name string) func(string) string {
		return func(k string) string {
			if k == name {
				return ""
			}
			return all[k]
		}
	}
	if e, ok, err := realSignInEngine(without("")); err != nil || !ok || e.redirect != all[envSignInTestRedirect] || e.clientID != "c1" {
		t.Errorf("all set = %+v, %v, %v", e.clientID, ok, err)
	}
	// Without the password the stand-in alone is used, whatever else is set.
	if _, ok, err := realSignInEngine(without(envSignInTestPassword)); ok || err != nil {
		t.Errorf("no password = %v, %v, want off with no error", ok, err)
	}
	_, ok, err := realSignInEngine(without(envSignInTestIssuer))
	if ok || err == nil || !strings.Contains(err.Error(), envSignInTestIssuer) || strings.Contains(err.Error(), all[envSignInTestPassword]) {
		t.Errorf("no issuer = %v, %v, want an error naming it and not the password", ok, err)
	}
	all[envSignInTestRedirect] = "https://app.example.test/auth/callback"
	if _, ok, err := realSignInEngine(without("")); ok || err == nil {
		t.Errorf("a redirect URI on another machine = %v, %v, want an error", ok, err)
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

// TestSignInTemplatesSignInWithPKCE scaffolds an app from each template as the
// prompt returns it, installs its dependencies, starts it, and signs in with
// the authorization code flow and PKCE. It ends by reading the signed-in user
// from the app. It always signs in against a stand-in for the engine, which
// has the engine's endpoints and its sign-in page, and also against a real
// engine when the SIGN_IN_TEST settings name one. It needs node and npm and
// the npm registry, and is skipped where node or npm is missing, except in CI,
// where it fails.
func TestSignInTemplatesSignInWithPKCE(t *testing.T) {
	if bin := signinapp.MissingTool(); bin != "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is not installed, and CI must run the template tests", bin)
		}
		t.Skipf("%s is not installed", bin)
	}
	if testing.Short() {
		t.Skip("installs dependencies, skipped in short mode")
	}
	engine, named, err := realSignInEngine(os.Getenv)
	if err != nil {
		t.Fatal(err)
	}
	for _, sc := range signinapp.Scaffolds {
		t.Run(sc.Framework, func(t *testing.T) {
			standIn := signinapp.NewStandIn(signInClient)
			t.Cleanup(standIn.Close)
			signInWithTemplate(t, sc, signInEngine{
				issuer: standIn.URL, clientID: standIn.ClientID, username: standIn.Username, password: standIn.Password, standIn: standIn,
			})
		})
		if named {
			t.Run("engine/"+sc.Framework, func(t *testing.T) { signInWithTemplate(t, sc, engine) })
		}
	}
}

// signInTemplateFiles fills the template for one redirect URI of the engine's
// app, through the prompt, and returns its files.
func signInTemplateFiles(t *testing.T, sc signinapp.Scaffold, engine signInEngine, redirect string) map[string]string {
	t.Helper()
	app := signInApp()
	app.ClientID = engine.clientID
	app.RedirectURIs = []string{redirect}
	api := signInStub(app)
	api.projects[0].Issuer = engine.issuer
	text, err := signInPrompt(t, api, map[string]string{"framework": sc.Framework, "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}
	return signinapp.Files(text)
}

func signInWithTemplate(t *testing.T, sc signinapp.Scaffold, engine signInEngine) {
	var (
		redirect string
		app      *signinapp.App
		res      *http.Response
	)
	dir := t.TempDir()
	browser := signinapp.NewBrowser()
	// With the stand-in the port is free when it is picked and another process
	// can take it before the app binds, so an app that cannot bind is started
	// again on another port. The app is installed once: only the template
	// files are filled again, for the new port.
	const attempts = 3
	for attempt := 1; ; attempt++ {
		redirect = engine.redirect
		if engine.standIn != nil {
			redirect = fmt.Sprintf("http://127.0.0.1:%d/auth/callback", freePort(t))
			engine.standIn.SetRedirect(redirect)
		}
		port, err := portOf(redirect)
		if err != nil {
			t.Fatal(err)
		}
		files := signInTemplateFiles(t, sc, engine, redirect)
		if attempt == 1 {
			if err := sc.Write(dir, files); err != nil {
				t.Fatal(err)
			}
			if err := signinapp.Install(t.Context(), dir); err != nil {
				t.Fatal(err)
			}
		} else if err := signinapp.WriteFiles(dir, files); err != nil {
			t.Fatal(err)
		}
		if app, err = sc.Start(dir, port); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(app.Stop)

		// Before sign-in nobody is signed in. The first request also waits
		// for the app to listen (and Next.js to compile the route).
		if res, err = app.Await(browser.Client, originOf(redirect)+sc.Me, 2*time.Minute); err == nil {
			break
		}
		if engine.standIn != nil && attempt < attempts && app.PortTaken() {
			app.Stop()
			continue
		}
		t.Fatalf("app did not start: %v\n%s", err, app.Logs())
	}
	base := originOf(redirect)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Fatalf("%s before sign-in = %d, want 401", sc.Me, res.StatusCode)
	}

	// /login sends the browser to the engine, which shows its sign-in page.
	// The user signs in there and is sent back to the callback with a code,
	// and the app finishes the sign-in. The browser follows every step with
	// its cookies.
	signedIn, err := browser.SignIn(base+"/login", engine.username, engine.password)
	if err != nil {
		t.Fatalf("sign-in: %v\n%s", err, app.Logs())
	}
	if signedIn.Status != http.StatusOK {
		t.Fatalf("sign-in ended with %d at %s\n%s", signedIn.Status, signedIn.Path, app.Logs())
	}
	if engine.standIn != nil {
		if n := engine.standIn.Exchanged(); n != 1 {
			t.Fatalf("the engine traded %d codes, want 1\n%s", n, app.Logs())
		}
	}
	// A session a page script could read could be stolen by one.
	if c, ok := browser.CookieSet("session"); !ok || !c.HttpOnly {
		t.Errorf("the session cookie was set without HttpOnly (set: %v)", ok)
	}

	res, err = browser.Client.Get(base + sc.Me)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	var user map[string]any
	if res.StatusCode != http.StatusOK || json.Unmarshal(body, &user) != nil || user["sub"] == nil || user["sub"] == "" {
		t.Fatalf("%s after sign-in = %d, want the signed-in user\n%s", sc.Me, res.StatusCode, app.Logs())
	}
	if engine.standIn != nil && (user["sub"] != "user-1" || user["email"] != engine.username) {
		t.Fatalf("%s after sign-in = %s, want the stand-in's user", sc.Me, body)
	}

	// A callback with a wrong state and a wrong code is refused, even
	// when it carries the cookies of a sign-in that is in progress.
	plainJar, _ := cookiejar.New(nil)
	plain := &http.Client{Jar: plainJar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err = plain.Get(base + "/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode < 300 || res.StatusCode > 399 {
		t.Fatalf("/login = %d, want a redirect to the engine", res.StatusCode)
	}
	callback, _ := url.Parse(redirect)
	res, err = plain.Get(base + callback.Path + "?code=forged&state=forged")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("forged callback = %d, want 400", res.StatusCode)
	}
}

// originOf is the scheme and host of an address.
func originOf(address string) string {
	u, err := url.Parse(address)
	if err != nil {
		return ""
	}
	return u.Scheme + "://" + u.Host
}
