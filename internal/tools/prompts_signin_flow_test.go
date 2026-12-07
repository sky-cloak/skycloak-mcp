package tools

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// flowIssuer is a stand-in for the sign-in engine with the four endpoints a
// template uses: discovery, authorize, token and userinfo. It signs a user in
// at once on authorize, and holds the token endpoint to the PKCE rules: the
// challenge must be S256, the verifier must hash to it, and a code works once.
type flowIssuer struct {
	t        *testing.T
	server   *httptest.Server
	clientID string
	redirect string

	mu     sync.Mutex
	codes  map[string]flowCode
	tokens map[string]bool
	// exchanged counts the codes that were traded for a token.
	exchanged int
}

type flowCode struct{ challenge string }

func newFlowIssuer(t *testing.T, clientID, redirect string) *flowIssuer {
	t.Helper()
	f := &flowIssuer{t: t, clientID: clientID, redirect: redirect, codes: map[string]flowCode{}, tokens: map[string]bool{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", f.discovery)
	mux.HandleFunc("/authorize", f.authorize)
	mux.HandleFunc("/token", f.token)
	mux.HandleFunc("/userinfo", f.userinfo)
	f.server = httptest.NewServer(mux)
	t.Cleanup(f.server.Close)
	return f
}

func (f *flowIssuer) discovery(w http.ResponseWriter, _ *http.Request) {
	base := f.server.URL
	_ = json.NewEncoder(w).Encode(map[string]string{
		"issuer":                 base,
		"authorization_endpoint": base + "/authorize",
		"token_endpoint":         base + "/token",
		"userinfo_endpoint":      base + "/userinfo",
	})
}

func (f *flowIssuer) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	switch {
	case q.Get("response_type") != "code", q.Get("client_id") != f.clientID, q.Get("redirect_uri") != f.redirect,
		q.Get("code_challenge_method") != "S256", q.Get("code_challenge") == "", q.Get("state") == "",
		!strings.Contains(" "+q.Get("scope")+" ", " openid "):
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	code := fmt.Sprintf("code-%d", time.Now().UnixNano())
	f.mu.Lock()
	f.codes[code] = flowCode{challenge: q.Get("code_challenge")}
	f.mu.Unlock()
	back, _ := url.Parse(f.redirect)
	v := back.Query()
	v.Set("code", code)
	v.Set("state", q.Get("state"))
	back.RawQuery = v.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (f *flowIssuer) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Method != http.MethodPost {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	c, ok := f.codes[r.PostForm.Get("code")]
	delete(f.codes, r.PostForm.Get("code"))
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != f.clientID ||
		r.PostForm.Get("redirect_uri") != f.redirect || base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		return
	}
	f.exchanged++
	access := fmt.Sprintf("access-%d", time.Now().UnixNano())
	f.tokens[access] = true
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300})
}

func (f *flowIssuer) userinfo(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	ok := f.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	f.mu.Unlock()
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"sub": "user-1", "email": "ada@example.test"})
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

// scaffold is what a framework needs around the template files to run.
type scaffold struct {
	framework string
	// packageJSON is the app's package.json.
	packageJSON string
	// extra are the files an app has before sign-in is added.
	extra map[string]string
	// me is the address that answers with the signed-in user.
	me string
	// start is the command that runs the app, without its port.
	start func(port int) *exec.Cmd
}

var signInScaffolds = []scaffold{
	{
		framework:   "express",
		packageJSON: `{"name":"signin-express","private":true,"type":"module","dependencies":{"express":"5.3.0"}}`,
		me:          "/me",
		start: func(port int) *exec.Cmd {
			cmd := exec.Command("node", "server.mjs")
			cmd.Env = append(os.Environ(), fmt.Sprintf("PORT=%d", port))
			return cmd
		},
	},
	{
		framework:   "nextjs",
		packageJSON: `{"name":"signin-next","private":true,"dependencies":{"next":"15.5.29","react":"19.1.10","react-dom":"19.1.10","typescript":"5.9.3","@types/node":"22.20.7","@types/react":"19.3.3"}}`,
		extra: map[string]string{
			"tsconfig.json": `{"compilerOptions":{"target":"ES2022","lib":["dom","esnext"],"module":"esnext","moduleResolution":"bundler","jsx":"preserve","strict":true,"skipLibCheck":true,"noEmit":true,"esModuleInterop":true,"isolatedModules":true,"incremental":true,"plugins":[{"name":"next"}],"paths":{"@/*":["./*"]}},"include":["next-env.d.ts","**/*.ts","**/*.tsx",".next/types/**/*.ts"],"exclude":["node_modules"]}`,
			"app/layout.tsx": `export default function Layout({ children }: { children: React.ReactNode }) {
  return (<html lang="en"><body>{children}</body></html>);
}
`,
			"app/page.tsx": `export default function Page() { return <p>home</p>; }
`,
		},
		me: "/api/me",
		start: func(port int) *exec.Cmd {
			cmd := exec.Command("npx", "next", "dev", "-p", fmt.Sprint(port))
			cmd.Env = append(os.Environ(), "NEXT_TELEMETRY_DISABLED=1")
			return cmd
		},
	},
}

// TestSignInTemplatesSignInWithPKCE scaffolds an app from each template as the
// prompt returns it, installs its dependencies, starts it, and signs in with
// the authorization code flow and PKCE against a stand-in for the engine. It
// ends by reading the signed-in user from the app. It needs node and npm and
// the npm registry, and is skipped where node or npm is missing, except in CI, where it fails.
func TestSignInTemplatesSignInWithPKCE(t *testing.T) {
	for _, bin := range []string{"node", "npm", "npx"} {
		if _, err := exec.LookPath(bin); err != nil {
			if os.Getenv("CI") != "" {
				t.Fatalf("%s is not installed, and CI must run the template tests", bin)
			}
			t.Skipf("%s is not installed", bin)
		}
	}
	if testing.Short() {
		t.Skip("installs dependencies, skipped in short mode")
	}
	for _, sc := range signInScaffolds {
		t.Run(sc.framework, func(t *testing.T) {
			var (
				port   int
				issuer *flowIssuer
				logs   *lockedBuffer
				client *http.Client
				res    *http.Response
				err    error
			)
			// The port is free when it is picked and another process can take it
			// before the app binds, so an app that cannot bind is started again
			// on another port, with the template filled for that port.
			const attempts = 3
			for attempt := 1; ; attempt++ {
				port = freePort(t)
				var dir string
				issuer, dir = prepareSignInApp(t, sc, port)
				var cmd *exec.Cmd
				cmd, logs = startSignInApp(t, sc, dir, port)
				exited := make(chan struct{})
				go func() { _ = cmd.Wait(); close(exited) }()
				t.Cleanup(func() { killGroup(cmd); <-exited })

				jar, _ := cookiejar.New(nil)
				client = &http.Client{Jar: jar, Timeout: 2 * time.Minute}
				base := fmt.Sprintf("http://127.0.0.1:%d", port)

				// Before sign-in nobody is signed in. The first request also waits
				// for the app to listen (and Next.js to compile the route).
				deadline := time.Now().Add(2 * time.Minute)
				for {
					res, err = client.Get(base + sc.me)
					if err == nil || time.Now().After(deadline) {
						break
					}
					select {
					case <-exited:
					case <-time.After(250 * time.Millisecond):
					}
					select {
					case <-exited:
						deadline = time.Time{}
					default:
					}
				}
				if err == nil {
					break
				}
				if attempt < attempts && strings.Contains(logs.String(), "EADDRINUSE") {
					killGroup(cmd)
					<-exited
					continue
				}
				t.Fatalf("app did not start: %v\n%s", err, logs.String())
			}
			base := fmt.Sprintf("http://127.0.0.1:%d", port)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%s before sign-in = %d, want 401", sc.me, res.StatusCode)
			}

			// /login sends the browser to the engine, which sends it back to
			// the callback with a code, and the app finishes the sign-in. The
			// client follows every step with its cookies, as a browser does.
			res, err = client.Get(base + "/login")
			if err != nil {
				t.Fatalf("sign-in: %v\n%s", err, logs.String())
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusOK {
				t.Fatalf("sign-in ended with %d at %s\n%s", res.StatusCode, res.Request.URL, logs.String())
			}
			if n := issuer.exchangedCount(); n != 1 {
				t.Fatalf("the engine traded %d codes, want 1\n%s", n, logs.String())
			}

			res, err = client.Get(base + sc.me)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(res.Body)
			_ = res.Body.Close()
			var user map[string]string
			if res.StatusCode != http.StatusOK || json.Unmarshal(body, &user) != nil || user["sub"] != "user-1" || user["email"] != "ada@example.test" {
				t.Fatalf("%s after sign-in = %d %s, want the signed-in user\n%s", sc.me, res.StatusCode, body, logs.String())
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
			res, err = plain.Get(base + "/auth/callback?code=forged&state=forged")
			if err != nil {
				t.Fatal(err)
			}
			_ = res.Body.Close()
			if res.StatusCode != http.StatusBadRequest {
				t.Errorf("forged callback = %d, want 400", res.StatusCode)
			}
		})
	}
}

// lockedBuffer collects the output of an app that a test is also reading.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// exchangedCount is the number of codes traded so far.
func (f *flowIssuer) exchangedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.exchanged
}

// prepareSignInApp fills the template for a port, writes the app into a new
// directory and installs its dependencies.
func prepareSignInApp(t *testing.T, sc scaffold, port int) (*flowIssuer, string) {
	t.Helper()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/auth/callback", port)
	issuer := newFlowIssuer(t, signInClient, redirect)

	app := signInApp()
	app.RedirectURIs = []string{redirect}
	api := signInStub(app)
	api.projects[0].Issuer = issuer.server.URL
	text, err := signInPrompt(t, api, map[string]string{"framework": sc.framework, "project_id": signInProject, "app_id": "app-1"})
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	write := func(name, code string) {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(code), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json", sc.packageJSON)
	for name, code := range sc.extra {
		write(name, code)
	}
	for name, code := range codeBlocks(t, text) {
		write(name, code)
	}

	install := exec.CommandContext(t.Context(), "npm", "install", "--no-audit", "--no-fund", "--loglevel=error")
	install.Dir = dir
	if out, err := install.CombinedOutput(); err != nil {
		t.Fatalf("npm install: %v\n%s", err, out)
	}
	return issuer, dir
}

// startSignInApp starts the app in dir and returns it with its collected output.
func startSignInApp(t *testing.T, sc scaffold, dir string, port int) (*exec.Cmd, *lockedBuffer) {
	t.Helper()
	logs := &lockedBuffer{}
	cmd := sc.start(port)
	cmd.Dir = dir
	cmd.Stdout, cmd.Stderr = logs, logs
	cmd.SysProcAttr = processGroup()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	return cmd, logs
}
