package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sky-cloak/skycloak-mcp/test/signinapp"
)

const (
	fakeToken     = "a-token-that-must-never-be-printed"
	fakeCode      = "123456"
	fakeWorkspace = "11111111-1111-1111-1111-111111111111"
	fakeProject   = "22222222-2222-2222-2222-222222222222"
	fakeApp       = "33333333-3333-3333-3333-333333333333"
	fakeProvider  = "44444444-4444-4444-4444-444444444444"
	fakeEmail     = "dev@example.test"
)

// fakeKind is how a fake API differs from one where every step works.
type fakeKind struct {
	// noGoogle leaves the Google button off the sign-in page.
	noGoogle bool
	// firstSignIn refuses a sign-in that names no terms version.
	firstSignIn bool
}

// fakeAPI answers the API calls of a run, under /api as a console serves
// them. The engine it points a project at is the stand-in, whose one user is
// the project's test user.
type fakeAPI struct {
	fakeKind
	engine *signinapp.StandIn

	mu                         sync.Mutex
	codesSent, wrongCodes      int
	terms                      string
	made, deleted, signedOut   int
	devKeys, sessionWithBearer bool
	unknown                    []string
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	answer := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	problem := func(status int, code string) {
		answer(status, map[string]any{"status": status, "code": code, "message": "Refused."})
	}
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	text := func(name string) string { s, _ := body[name].(string); return s }

	const projects = "/api/v1/workspaces/" + fakeWorkspace + "/projects"
	const project = projects + "/" + fakeProject
	route := r.Method + " " + r.URL.Path
	switch route {
	case "POST /api/v1/sign-in":
		if text("email") != fakeEmail || text("turnstileToken") == "" || r.Header.Get("Authorization") != "" {
			problem(http.StatusBadRequest, "invalid_request")
			return
		}
		f.codesSent++
		w.WriteHeader(http.StatusAccepted)
		return
	case "POST /api/v1/sign-in/complete":
		if text("email") != fakeEmail || text("code") != fakeCode {
			f.wrongCodes++
			problem(http.StatusUnauthorized, "unauthorized")
			return
		}
		if f.firstSignIn && text("termsVersion") == "" {
			problem(http.StatusBadRequest, "terms_required")
			return
		}
		f.terms = text("termsVersion")
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "a-session", Path: "/", HttpOnly: true})
		answer(http.StatusCreated, map[string]string{"email": fakeEmail, "accessToken": fakeToken, "accessTokenExpiresAt": "2030-01-02T03:04:05Z"})
		return
	case "DELETE /api/v1/session":
		f.sessionWithBearer = r.Header.Get("Authorization") != ""
		if c, err := r.Cookie("session"); err != nil || c.Value != "a-session" {
			problem(http.StatusUnauthorized, "unauthorized")
			return
		}
		f.signedOut++
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+fakeToken {
		problem(http.StatusUnauthorized, "unauthorized")
		return
	}
	made := map[string]any{
		"id": fakeProject, "name": "sign-in-check", "displayName": "Sign-in check", "region": "us",
		"environment": "development", "state": "active", "address": "sign-in-check.us.example.test", "issuer": f.engine.URL,
	}
	app := map[string]any{
		"id": fakeApp, "name": "Sign-in check app", "clientId": f.engine.ClientID, "clientType": "public", "protocol": "oidc",
		"grantTypes": []string{"authorization_code"}, "redirectUris": body["redirectUris"],
	}
	switch route {
	case "GET /api/v1/workspaces":
		answer(http.StatusOK, map[string]any{"items": []any{map[string]string{"id": fakeWorkspace, "name": "Acme"}}})
	case "GET /api/v1/regions":
		answer(http.StatusOK, map[string]any{"items": []any{map[string]string{"code": "us", "name": "United States", "dataCountry": "United States"}}})
	case "POST " + projects:
		if text("displayName") != projectName || text("region") != "us" {
			problem(http.StatusBadRequest, "invalid_request")
			return
		}
		f.made++
		answer(http.StatusCreated, made)
	case "GET " + projects:
		answer(http.StatusOK, map[string]any{"items": []any{made}})
	case "GET " + project:
		answer(http.StatusOK, made)
	case "DELETE " + project:
		f.deleted++
		w.WriteHeader(http.StatusNoContent)
	case "POST " + project + "/broker/providers":
		if text("type") != "google" || body["devKeys"] != true || body["clientSecret"] != nil {
			problem(http.StatusBadRequest, "invalid_request")
			return
		}
		f.devKeys = true
		if !f.noGoogle {
			f.engine.ShowProvider("google")
		}
		answer(http.StatusCreated, map[string]any{"id": fakeProvider, "name": "Google", "type": "google", "devKeys": true})
	case "POST " + project + "/apps":
		uris, _ := body["redirectUris"].([]any)
		if len(uris) != 1 || text("clientType") != "public" {
			problem(http.StatusBadRequest, "invalid_request")
			return
		}
		f.engine.SetRedirect(uris[0].(string))
		answer(http.StatusCreated, app)
	case "GET " + project + "/apps":
		app["redirectUris"] = []string{f.engine.Redirect()}
		answer(http.StatusOK, map[string]any{"items": []any{app}})
	case "PUT " + project + "/test-user":
		answer(http.StatusOK, map[string]string{"id": "u1", "username": f.engine.Username, "password": f.engine.Password})
	default:
		f.unknown = append(f.unknown, route)
		problem(http.StatusNotFound, "not_found")
	}
}

type checked struct {
	api    *fakeAPI
	out    string
	err    error
	record string
}

// check runs the check once against a fake API and the stand-in engine, with
// the Express template. The app's port is free when it is picked and another
// process can take it before the app binds, so such a run is made again.
func check(t *testing.T, kind fakeKind, typed string, change func(*config)) checked {
	t.Helper()
	if bin := signinapp.MissingTool(); bin != "" {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s is not installed, and CI must run the sign-in check's tests", bin)
		}
		t.Skipf("%s is not installed", bin)
	}
	if testing.Short() {
		t.Skip("installs dependencies, skipped in short mode")
	}
	for attempt := 1; ; attempt++ {
		api := &fakeAPI{fakeKind: kind, engine: signinapp.NewStandIn("client-check")}
		srv := httptest.NewServer(api)
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := l.Addr().(*net.TCPAddr).Port
		_ = l.Close()
		cfg := config{
			api: srv.URL + "/api", email: fakeEmail, framework: "express", region: "us", port: port, limit: 5 * time.Minute,
			dir: t.TempDir(), record: filepath.Join(t.TempDir(), "record.txt"),
		}
		if change != nil {
			change(&cfg)
		}
		var out bytes.Buffer
		_, err = run(context.Background(), cfg, strings.NewReader(typed), &out)
		srv.Close()
		api.engine.Close()
		if err != nil && strings.Contains(err.Error(), "is in use") && attempt < 3 {
			continue
		}
		record, _ := os.ReadFile(cfg.record)
		got := checked{api: api, out: out.String(), err: err, record: string(record)}
		for _, secret := range []string{fakeToken, fakeCode, api.engine.Password} {
			if strings.Contains(got.out, secret) || (err != nil && strings.Contains(err.Error(), secret)) || strings.Contains(got.record, secret) {
				t.Errorf("the output, the error or the record holds a code, a token or a password:\n%s\n%v", got.out, err)
			}
		}
		if len(api.unknown) > 0 {
			t.Errorf("the run made calls the API does not have: %v", api.unknown)
		}
		return got
	}
}

func TestSignInCheckGoesFromTheEmailedCodeToASignedInUser(t *testing.T) {
	got := check(t, fakeKind{}, fakeCode+"\n", nil)
	if got.err != nil {
		t.Fatalf("%v\n%s", got.err, got.out)
	}
	api := got.api
	if api.codesSent != 1 || api.made != 1 || !api.devKeys || api.engine.Exchanged() != 1 {
		t.Errorf("codes sent %d, projects made %d, dev keys %v, codes traded %d", api.codesSent, api.made, api.devKeys, api.engine.Exchanged())
	}
	if api.deleted != 1 || api.signedOut != 1 || api.sessionWithBearer {
		t.Errorf("deleted %d projects and ended %d sessions (with the token: %v), want one of each, by the cookie alone", api.deleted, api.signedOut, api.sessionWithBearer)
	}
	for _, want := range []string{"Signed in with the emailed code.", "Added Google on dev keys.", "The sign-in page shows the Google button.", "The app read the signed-in user.", "(limit 5m0s): passed."} {
		if !strings.Contains(got.out, want) {
			t.Errorf("the output lacks %q:\n%s", want, got.out)
		}
	}
	if !strings.Contains(got.record, " framework=express elapsed=") || !strings.HasSuffix(got.record, " limit=300s passed\n") {
		t.Errorf("record = %q, want the framework, the elapsed time and the verdict", got.record)
	}
}

func TestSignInCheckFailsOverTheLimitAndRecordsTheTime(t *testing.T) {
	got := check(t, fakeKind{}, fakeCode+"\n", func(c *config) { c.limit = time.Nanosecond; c.keep = true })
	if got.err != errOverLimit {
		t.Fatalf("err = %v, want the run to be over the limit\n%s", got.err, got.out)
	}
	if !strings.HasSuffix(got.record, " over the limit\n") || !strings.Contains(got.out, "over the limit.") {
		t.Errorf("record = %q, output:\n%s", got.record, got.out)
	}
	if got.api.deleted != 0 {
		t.Error("the project was deleted though the run was told to keep it")
	}
}

func TestSignInCheckFailsWhenTheGoogleButtonIsMissing(t *testing.T) {
	got := check(t, fakeKind{noGoogle: true}, fakeCode+"\n", nil)
	if got.err == nil || !strings.Contains(got.err.Error(), "does not show the Google button") {
		t.Fatalf("err = %v, want the missing button named\n%s", got.err, got.out)
	}
	if got.api.deleted != 1 || got.record != "" {
		t.Errorf("deleted %d projects, record %q: a failed run deletes its project and records no time", got.api.deleted, got.record)
	}
}

func TestSignInCheckAsksAgainForACodeAndGivesUpAfterThree(t *testing.T) {
	got := check(t, fakeKind{}, "12345\n000000\n"+fakeCode+"\n", nil)
	if got.err != nil || got.api.wrongCodes != 1 || strings.Count(got.out, "That code was not accepted.") != 2 {
		t.Fatalf("err %v, wrong codes sent %d\n%s", got.err, got.api.wrongCodes, got.out)
	}
	got = check(t, fakeKind{}, "000000\n000001\n000002\n"+fakeCode+"\n", nil)
	if got.err == nil || !strings.Contains(got.err.Error(), "no sign-in code was accepted") || got.api.made != 0 {
		t.Fatalf("err = %v, made %d projects, want the run to stop before it makes anything", got.err, got.api.made)
	}
}

func TestSignInCheckSendsTheTermsVersionOfAFirstSignIn(t *testing.T) {
	got := check(t, fakeKind{firstSignIn: true}, fakeCode+"\n", nil)
	if got.err == nil || !strings.Contains(got.err.Error(), "-terms") || got.api.made != 0 {
		t.Fatalf("err = %v, want it to ask for -terms", got.err)
	}
	got = check(t, fakeKind{firstSignIn: true}, fakeCode+"\n", func(c *config) { c.terms = "2026-11" })
	if got.err != nil || got.api.terms != "2026-11" {
		t.Fatalf("err = %v, terms sent %q", got.err, got.api.terms)
	}
}

func TestParse(t *testing.T) {
	env := map[string]string{envAPI: "https://console.example.test/api", envEmail: fakeEmail}
	cfg, err := parse(nil, func(k string) string { return env[k] }, io.Discard)
	if err != nil || cfg.api != env[envAPI] || cfg.email != fakeEmail || cfg.framework != "nextjs" || cfg.port != 3000 || cfg.limit != 5*time.Minute || cfg.keep {
		t.Errorf("defaults = %+v, %v", cfg, err)
	}
	cfg, err = parse([]string{"-api", "http://localhost:8080/api", "-email", "a@example.test", "-framework", "express", "-port", "3100", "-limit", "90s", "-record", "times.txt"}, func(string) string { return "" }, io.Discard)
	if err != nil || cfg.api != "http://localhost:8080/api" || cfg.framework != "express" || cfg.port != 3100 || cfg.limit != 90*time.Second || cfg.record != "times.txt" {
		t.Errorf("flags = %+v, %v", cfg, err)
	}
	for name, args := range map[string][]string{
		"no api":        {"-email", fakeEmail},
		"no email":      {"-api", "https://console.example.test/api"},
		"plain http":    {"-api", "http://console.example.test/api", "-email", fakeEmail},
		"port":          {"-api", "https://console.example.test/api", "-email", fakeEmail, "-port", "0"},
		"limit":         {"-api", "https://console.example.test/api", "-email", fakeEmail, "-limit", "0s"},
		"extra":         {"-api", "https://console.example.test/api", "-email", fakeEmail, "now"},
		"unknown flag":  {"-api", "https://console.example.test/api", "-email", fakeEmail, "-password", "x"},
		"bad framework": nil,
	} {
		if name == "bad framework" {
			if _, err := run(context.Background(), config{framework: "rails"}, strings.NewReader(""), io.Discard); err == nil {
				t.Error("a framework with no template was accepted")
			}
			continue
		}
		if _, err := parse(args, func(string) string { return "" }, io.Discard); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if code := mainWith(context.Background(), []string{"-email", fakeEmail}, func(string) string { return "" }, strings.NewReader(""), io.Discard, io.Discard); code != 2 {
		t.Errorf("a missing -api exits %d, want 2", code)
	}
}
