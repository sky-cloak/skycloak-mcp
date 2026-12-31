package signinapp

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// goApp is a small app that signs in as a template does: /login starts the
// code flow with PKCE, the callback trades the code and sets a session cookie.
func goApp(t *testing.T, engine *StandIn) *httptest.Server {
	t.Helper()
	const verifier = "a-verifier-for-this-test-only-0123456789abcdef"
	var app *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		sum := sha256.Sum256([]byte(verifier))
		q := url.Values{
			"response_type": {"code"}, "client_id": {engine.ClientID}, "redirect_uri": {app.URL + "/auth/callback"},
			"scope": {"openid email"}, "state": {"s1"}, "code_challenge_method": {"S256"},
			"code_challenge": {base64.RawURLEncoding.EncodeToString(sum[:])},
		}
		http.Redirect(w, r, engine.URL+"/authorize?"+q.Encode(), http.StatusFound)
	})
	mux.HandleFunc("/auth/callback", func(w http.ResponseWriter, r *http.Request) {
		res, err := http.PostForm(engine.URL+"/token", url.Values{
			"grant_type": {"authorization_code"}, "code": {r.URL.Query().Get("code")}, "client_id": {engine.ClientID},
			"redirect_uri": {app.URL + "/auth/callback"}, "code_verifier": {verifier},
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		defer func() { _ = res.Body.Close() }()
		var tokens struct {
			AccessToken string `json:"access_token"`
		}
		if res.StatusCode != http.StatusOK || json.NewDecoder(res.Body).Decode(&tokens) != nil || r.URL.Query().Get("state") != "s1" {
			http.Error(w, "sign-in failed", http.StatusBadRequest)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "signed-in", Path: "/", HttpOnly: true})
		http.Redirect(w, r, "/", http.StatusFound)
	})
	mux.HandleFunc("/{$}", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("home")) })
	app = httptest.NewServer(mux)
	t.Cleanup(app.Close)
	engine.SetRedirect(app.URL + "/auth/callback")
	return app
}

func TestBrowserSignsInThroughTheSignInPage(t *testing.T) {
	engine := NewStandIn("client-1")
	t.Cleanup(engine.Close)
	engine.ShowProvider("google")
	app := goApp(t, engine)

	b := NewBrowser()
	got, err := b.SignIn(app.URL+"/login", engine.Username, engine.Password)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != http.StatusOK || got.Path != "/" || engine.Exchanged() != 1 {
		t.Errorf("ended at %s with %d after %d codes, want / with 200 after 1", got.Path, got.Status, engine.Exchanged())
	}
	if !HasProviderButton(got.Page, "google") || HasProviderButton(got.Page, "github") {
		t.Errorf("the page must show the google button and no github one: %s", got.Page)
	}
	if c, ok := b.CookieSet("session"); !ok || !c.HttpOnly {
		t.Errorf("session cookie as set = %+v, %v, want it recorded with HttpOnly", c, ok)
	}
}

func TestBrowserReportsARefusedSignInWithoutThePassword(t *testing.T) {
	engine := NewStandIn("client-1")
	t.Cleanup(engine.Close)
	app := goApp(t, engine)

	const wrong = "a-wrong-password-that-must-not-be-printed"
	_, err := NewBrowser().SignIn(app.URL+"/login", engine.Username, wrong)
	if err == nil || !strings.Contains(err.Error(), "did not send the browser back to the app: it answered 401") {
		t.Fatalf("err = %v, want the refusal named", err)
	}
	if strings.Contains(err.Error(), wrong) || engine.Exchanged() != 0 {
		t.Errorf("the error holds the password, or a code was traded: %v", err)
	}
}

func TestBrowserReportsAnAppThatNeverReachesASignInPage(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNotFound) }))
	t.Cleanup(app.Close)
	_, err := NewBrowser().SignIn(app.URL+"/login", "u", "p")
	if err == nil || !strings.Contains(err.Error(), "did not lead to a sign-in page") {
		t.Fatalf("err = %v, want it to say the app led to no sign-in page", err)
	}
}

func TestStandInHoldsToThePKCERules(t *testing.T) {
	engine := NewStandIn("client-1")
	t.Cleanup(engine.Close)
	engine.SetRedirect("http://127.0.0.1:1/auth/callback")
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for name, query := range map[string]string{
		"plain challenge": "response_type=code&client_id=client-1&redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fauth%2Fcallback&scope=openid&state=s&code_challenge=c&code_challenge_method=plain",
		"no challenge":    "response_type=code&client_id=client-1&redirect_uri=http%3A%2F%2F127.0.0.1%3A1%2Fauth%2Fcallback&scope=openid&state=s",
		"other redirect":  "response_type=code&client_id=client-1&redirect_uri=http%3A%2F%2Fother.example.test%2F&scope=openid&state=s&code_challenge=c&code_challenge_method=S256",
	} {
		res, err := plain.Get(engine.URL + "/authorize?" + query)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: authorize = %d, want 400", name, res.StatusCode)
		}
	}
	res, err := http.PostForm(engine.URL+"/token", url.Values{"grant_type": {"authorization_code"}, "code": {"forged"}, "client_id": {"client-1"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadRequest || engine.Exchanged() != 0 {
		t.Errorf("a forged code = %d with %d traded, want 400 and none", res.StatusCode, engine.Exchanged())
	}
}

func TestFilesReadsEachFileOfAPromptText(t *testing.T) {
	text := "Intro.\n\nserver.mjs\n````js\nconsole.log(1);\n````\n\nlib/oidc.ts\n````ts\nexport const a = 1;\n````\n"
	got := Files(text)
	if len(got) != 2 || got["server.mjs"] != "console.log(1);\n" || got["lib/oidc.ts"] != "export const a = 1;\n" {
		t.Errorf("Files = %q", got)
	}
	if err := (Scaffold{}).Write(t.TempDir(), Files("no code here")); err == nil {
		t.Error("a text with no file was written as an app")
	}
}

func TestEveryScaffoldCanBeFound(t *testing.T) {
	for _, name := range []string{"express", "nextjs"} {
		if sc, ok := Find(name); !ok || sc.Me == "" || sc.PackageJSON == "" {
			t.Errorf("Find(%q) = %+v, %v", name, sc, ok)
		}
	}
	if _, ok := Find("rails"); ok {
		t.Error("a framework with no template was found")
	}
}
