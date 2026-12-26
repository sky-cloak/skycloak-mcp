package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
)

// liveDoor is one way in for a signed-in caller: an address, the issuer whose
// tokens it takes, and the exchange those tokens go to.
type liveDoor struct {
	name string
	path string
	kid  string
	// project is true when the door's keys come from the project exchange.
	project bool
	config  func(cfg *httpConfig, issuer, other string)
	claims  jwt.MapClaims
}

// liveDoors are all of them. Their tokens name no scope, or not openid: an
// issuer may leave the claim out, and its userinfo endpoint may need no scope,
// so only that endpoint can say that a token lacks one.
func liveDoors() []liveDoor {
	return []liveDoor{
		{
			name: "login realm", path: "/mcp",
			config: func(cfg *httpConfig, issuer, _ string) { cfg.issuer = issuer },
		},
		{
			name: "broker", path: "/mcp",
			config: func(cfg *httpConfig, issuer, _ string) { cfg.brokerURL = issuer },
			claims: jwt.MapClaims{"aud": brokerResource, "sides": []string{"managed_keycloak"}},
		},
		{
			name: "broker mode, Managed Keycloak side", path: "/mcp",
			config: func(cfg *httpConfig, issuer, _ string) { cfg.brokerURL, cfg.brokerMode = issuer, true },
			claims: jwt.MapClaims{"aud": brokerResource, "sides": []string{"managed_keycloak"}},
		},
		{
			name: "broker mode, project side", path: "/mcp", project: true,
			config: func(cfg *httpConfig, issuer, _ string) { cfg.brokerURL, cfg.brokerMode = issuer, true },
			claims: jwt.MapClaims{"aud": brokerResource, "sides": []string{"platform"}},
		},
		{
			name: "login realm beside the broker", path: "/mcp",
			config: func(cfg *httpConfig, issuer, other string) {
				cfg.issuer, cfg.brokerURL, cfg.trustRealmIssuer = issuer, other, true
			},
		},
		{
			name: "console issuer", path: "/mcp", kid: "mcp-test-kid",
			config: func(cfg *httpConfig, issuer, _ string) { cfg.consoleIssuer = issuer },
			claims: jwt.MapClaims{"aud": brokerResource, "mk_org": "org-1", "scope": "mcp"},
		},
		{
			name: "project sign-in address", path: secondPath, project: true,
			config: func(cfg *httpConfig, issuer, _ string) { cfg.platformIssuer = issuer },
			claims: jwt.MapClaims{"aud": brokerResource + secondPath},
		},
	}
}

type liveServer struct {
	door  liveDoor
	realm *fakeRealm
	dash  *fakeSessionKeyAPI
	api   *fakeSecondAPI
	ts    *httptest.Server
	logs  *safeBuffer

	mu  sync.Mutex
	now time.Time
}

func newLiveServer(t *testing.T, door liveDoor, on bool, userinfo http.HandlerFunc) *liveServer {
	t.Helper()
	kid := door.kid
	if kid == "" {
		kid = "test-kid"
	}
	st := &liveServer{
		door: door, realm: newFakeRealmWithKID(t, kid), dash: newFakeSessionKeyAPI(t, writeSessionScopes),
		api: newFakeSecondAPI(t), logs: &safeBuffer{}, now: time.Now(),
	}
	st.realm.answerUserinfo(userinfo)
	cfg := httpConfig{
		endpoint: newFakeUpstream(t).srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
		dashboardURL: st.dash.srv.URL, platformEndpoint: st.api.srv.URL, publicURL: brokerResource,
		logger: log.New(st.logs, "", 0), liveTokenCheck: on, clock: st.clock,
	}
	door.config(&cfg, st.realm.srv.URL, newFakeRealm(t).srv.URL)
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	st.ts = httptest.NewServer(newHTTPHandler(cfg))
	t.Cleanup(st.ts.Close)
	return st
}

func (st *liveServer) clock() time.Time {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.now
}

func (st *liveServer) wait(d time.Duration) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.now = st.now.Add(d)
}

// token is a new token of person-1's one grant. n tells two apart.
func (st *liveServer) token(t *testing.T, n int) string {
	t.Helper()
	claims := jwt.MapClaims{
		"iss": st.realm.srv.URL, "sub": "person-1", "grant_id": "grant-1",
		"exp": time.Now().Add(time.Hour + time.Duration(n)*time.Second).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
	}
	for k, v := range st.door.claims {
		claims[k] = v
	}
	return st.realm.tokenWithClaims(t, claims)
}

func (st *liveServer) call(t *testing.T, token string) (int, string, http.Header) {
	t.Helper()
	resp := mcpPost(t, st.ts.URL+st.door.path, token, "", initBody)
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), resp.Header
}

func (st *liveServer) exchanges() int {
	if st.door.project {
		calls, _, _, _ := st.api.snapshot()
		return calls
	}
	calls, _, _ := st.dash.snapshot()
	return calls
}

func livePerson(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{"sub": "person-1"})
}

// signInEnded is how an issuer answers for a token it no longer accepts.
func signInEnded(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="acme", error="invalid_token", error_description="user_session_not_found"`)
	w.WriteHeader(http.StatusUnauthorized)
}

func answers(status int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }
}

func TestLiveCheckEndsACachedSessionWithinAMinute(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, livePerson)
			token := st.token(t, 0)
			for range 3 {
				if status, body, _ := st.call(t, token); status != http.StatusOK {
					t.Fatalf("a live token = %d: %s", status, body)
				}
			}
			if checks, exchanges := st.realm.checks(), st.exchanges(); checks != 1 || exchanges != 1 {
				t.Fatalf("three calls made %d checks and %d exchanges, want 1 and 1", checks, exchanges)
			}

			st.realm.answerUserinfo(signInEnded)
			st.wait(time.Minute)
			status, body, header := st.call(t, token)
			if status != http.StatusUnauthorized || !strings.Contains(body, "sign in again") {
				t.Fatalf("an ended token = %d %q, want 401", status, body)
			}
			if !strings.Contains(header.Get("WWW-Authenticate"), "resource_metadata=") {
				t.Errorf("challenge = %q, want the sign-in challenge", header.Get("WWW-Authenticate"))
			}
			if logs := st.logs.String(); !strings.Contains(logs, "reason=ended") || strings.Contains(logs, token) {
				t.Errorf("logs must say the token ended and never show it: %s", strings.ReplaceAll(logs, token, "<TOKEN>"))
			}

			// The key went with it: the next token of the same grant gets its own.
			st.realm.answerUserinfo(livePerson)
			if status, body, _ := st.call(t, st.token(t, 1)); status != http.StatusOK {
				t.Fatalf("the next token = %d: %s", status, body)
			}
			if got := st.exchanges(); got != 2 {
				t.Errorf("%d exchanges in all, want 2: the ended token's key was served again", got)
			}
		})
	}
}

// A 401 of something in front of the issuer says nothing about the sign-in: the
// person goes on, with the same key.
func TestLiveCheckTakesAProxys401ForNoAnswer(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, livePerson)
			token := st.token(t, 0)
			if status, body, _ := st.call(t, token); status != http.StatusOK {
				t.Fatalf("a live token = %d: %s", status, body)
			}
			st.realm.answerUserinfo(answers(http.StatusUnauthorized))
			st.wait(time.Minute)
			if status, body, _ := st.call(t, token); status != http.StatusOK {
				t.Errorf("after a 401 without a challenge = %d: %s", status, body)
			}
			if status, _, header := st.call(t, st.token(t, 1)); status != http.StatusServiceUnavailable || header.Get("WWW-Authenticate") != "" {
				t.Errorf("a new token = %d, challenge %q, want 503 and none", status, header.Get("WWW-Authenticate"))
			}
			st.realm.answerUserinfo(livePerson)
			st.wait(time.Minute)
			if status, body, _ := st.call(t, st.token(t, 2)); status != http.StatusOK || st.exchanges() != 1 {
				t.Errorf("afterwards = %d %q after %d exchanges, want 200 and 1", status, body, st.exchanges())
			}
		})
	}
}

// A token that only ran out leaves its key to the token a client refreshes it to.
func TestLiveCheckKeepsTheKeyOfAnExpiredToken(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, livePerson)
			st.door.claims = maps.Clone(door.claims)
			if st.door.claims == nil {
				st.door.claims = jwt.MapClaims{}
			}
			st.door.claims["exp"] = time.Now().Add(50 * time.Second).Unix()
			token := st.token(t, 0)
			if status, body, _ := st.call(t, token); status != http.StatusOK {
				t.Fatalf("a live token = %d: %s", status, body)
			}
			st.realm.answerUserinfo(signInEnded)
			st.wait(time.Minute)
			status, body, header := st.call(t, token)
			if status != http.StatusUnauthorized || !strings.Contains(header.Get("WWW-Authenticate"), "resource_metadata=") {
				t.Fatalf("an expired token = %d %q, challenge %q, want 401 and the sign-in challenge", status, body, header.Get("WWW-Authenticate"))
			}
			if logs := st.logs.String(); !strings.Contains(logs, "reason=expired") {
				t.Errorf("logs do not say the token expired: %s", strings.ReplaceAll(logs, token, "<TOKEN>"))
			}

			st.realm.answerUserinfo(livePerson)
			delete(st.door.claims, "exp")
			if status, body, _ := st.call(t, st.token(t, 1)); status != http.StatusOK {
				t.Fatalf("the refreshed token = %d: %s", status, body)
			}
			if got := st.exchanges(); got != 1 {
				t.Errorf("%d exchanges, want 1: an expiry cost the sign-in its key", got)
			}
		})
	}
}

func TestLiveCheckIssuerDownIs503AfterFiveMinutes(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, livePerson)
			token := st.token(t, 0)
			if status, body, _ := st.call(t, token); status != http.StatusOK {
				t.Fatalf("a live token = %d: %s", status, body)
			}
			st.realm.answerUserinfo(answers(http.StatusTooManyRequests))
			for minute := 1; minute < 5; minute++ {
				st.wait(time.Minute)
				if status, body, _ := st.call(t, token); status != http.StatusOK {
					t.Fatalf("minute %d without an answer = %d: %s", minute, status, body)
				}
			}
			st.wait(time.Minute)
			unavailable := func(what, token string) {
				t.Helper()
				status, body, header := st.call(t, token)
				if status != http.StatusServiceUnavailable || !strings.Contains(body, "could not confirm") {
					t.Errorf("%s = %d %q, want 503 and why", what, status, body)
				}
				if header.Get("WWW-Authenticate") != "" || header.Get("Retry-After") != "60" {
					t.Errorf("%s: headers %v, want Retry-After and no challenge", what, header)
				}
			}
			unavailable("after five minutes", token)
			unavailable("a token never seen live", st.token(t, 1))
		})
	}
}

// The userinfo endpoint of an OpenID provider refuses a token without openid
// before it looks at the sign-in. Waiting never helps such a caller; signing in
// with the scope does.
func TestLiveCheckAsksForAMissingOpenIDScope(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, missingOpenID)
			token := st.token(t, 0)
			for range 2 {
				status, body, header := st.call(t, token)
				if status != http.StatusForbidden || !strings.Contains(body, "openid") || !strings.Contains(body, "ign in again") {
					t.Fatalf("a token without openid = %d %q, want 403 and what to do", status, body)
				}
				challenges, err := oauthex.ParseWWWAuthenticate(header.Values("WWW-Authenticate"))
				if err != nil || len(challenges) != 1 {
					t.Fatalf("challenge %q: %v", header.Values("WWW-Authenticate"), err)
				}
				params := challenges[0].Params
				if challenges[0].Scheme != "bearer" || params["error"] != "insufficient_scope" || params["error_description"] == "" ||
					params["resource_metadata"] == "" || !slices.Contains(strings.Fields(params["scope"]), "openid") {
					t.Errorf("challenge = %v, want insufficient_scope, openid and the metadata", challenges[0])
				}
				if header.Get("Retry-After") != "" {
					t.Error("told to wait, which never helps")
				}
			}
			if checks, exchanges := st.realm.checks(), st.exchanges(); checks != 1 || exchanges != 0 {
				t.Errorf("%d checks and %d exchanges, want 1 and 0", checks, exchanges)
			}
			if logs := st.logs.String(); !strings.Contains(logs, "stage=live status=403") || strings.Contains(logs, token) {
				t.Errorf("logs must name the refusal and never show the token: %s", strings.ReplaceAll(logs, token, "<TOKEN>"))
			}

			// The way out: the token of a sign-in with the scope.
			st.realm.answerUserinfo(livePerson)
			if status, body, _ := st.call(t, st.token(t, 1)); status != http.StatusOK {
				t.Errorf("after signing in again = %d: %s", status, body)
			}
		})
	}
}

func missingOpenID(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("WWW-Authenticate", `Bearer realm="acme", error="insufficient_scope", error_description="Missing openid scope"`)
	w.WriteHeader(http.StatusForbidden)
}

// The new token must not lose what the old one could do, whether or not the
// address advertises its scopes.
func TestLiveCheckStepUpKeepsTheScopesOfTheToken(t *testing.T) {
	for _, door := range liveDoors() {
		if door.kid == "" && door.path != secondPath {
			continue // a token of these that names its scopes has openid
		}
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, missingOpenID)
			st.door.claims = maps.Clone(door.claims)
			st.door.claims["scope"] = `mcp tools:write odd"scope back\slash mcp`
			status, body, header := st.call(t, st.token(t, 0))
			if status != http.StatusForbidden {
				t.Fatalf("a token without openid = %d %q, want 403", status, body)
			}
			challenges, err := oauthex.ParseWWWAuthenticate(header.Values("WWW-Authenticate"))
			if err != nil || len(challenges) != 1 {
				t.Fatalf("challenge %q: %v", header.Values("WWW-Authenticate"), err)
			}
			asked := strings.Fields(challenges[0].Params["scope"])
			for _, scope := range []string{"openid", "mcp", "tools:write"} {
				if n := len(slices.DeleteFunc(slices.Clone(asked), func(s string) bool { return s != scope })); n != 1 {
					t.Errorf("asks for %q, want %s in it once", asked, scope)
				}
			}
			if challenges[0].Params["error"] != "insufficient_scope" || strings.Contains(header.Get("WWW-Authenticate"), "odd") {
				t.Errorf("challenge = %q: a scope no challenge can hold broke it", header.Get("WWW-Authenticate"))
			}
		})
	}
}

// An issuer that refuses the token of the next sign-in too would have a client
// that does not count its tries sign in for ever.
func TestLiveCheckSendsAPersonToStepUpOnce(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, missingOpenID)
			first := st.token(t, 0)
			if status, body, _ := st.call(t, first); status != http.StatusForbidden {
				t.Fatalf("the first token = %d %q, want 403", status, body)
			}
			st.door.claims = maps.Clone(door.claims)
			if st.door.claims == nil {
				st.door.claims = jwt.MapClaims{}
			}
			st.door.claims["iat"] = time.Now().Unix()
			status, body, header := st.call(t, st.token(t, 1))
			if status != http.StatusServiceUnavailable || header.Get("WWW-Authenticate") != "" || header.Get("Retry-After") != "60" {
				t.Errorf("the token of the next sign-in = %d %q %v, want 503, Retry-After and no challenge", status, body, header)
			}
			if status, body, _ := st.call(t, first); status != http.StatusForbidden {
				t.Errorf("the first token again = %d %q, want 403", status, body)
			}
			st.realm.answerUserinfo(livePerson)
			if status, body, _ := st.call(t, st.token(t, 2)); status != http.StatusOK {
				t.Errorf("a token the issuer confirms = %d: %s", status, body)
			}
		})
	}
}

// A token that names its scopes without openid never reaches the issuer, where
// openid is needed: the challenge that names the scopes answers it, the same
// with the check on and off.
func TestLiveCheckIsNotAskedForATokenThatNamesNoOpenID(t *testing.T) {
	for _, door := range liveDoors() {
		if door.kid != "" || door.path == secondPath {
			continue // these issuers grant scopes of their own
		}
		for _, on := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s, check on %t", door.name, on), func(t *testing.T) {
				st := newLiveServer(t, door, on, livePerson)
				st.door.claims = maps.Clone(door.claims)
				if st.door.claims == nil {
					st.door.claims = jwt.MapClaims{}
				}
				st.door.claims["scope"] = "profile email"
				status, body, header := st.call(t, st.token(t, 0))
				if status != http.StatusUnauthorized || !strings.Contains(header.Get("WWW-Authenticate"), `scope="openid profile email`) {
					t.Errorf("= %d %q, challenge %q, want 401 and the scopes", status, body, header.Get("WWW-Authenticate"))
				}
				if got := st.realm.checks(); got != 0 {
					t.Errorf("%d checks, want 0", got)
				}
			})
		}
	}
}

func TestLiveCheckOffAsksNobody(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, false, signInEnded)
			token := st.token(t, 0)
			for range 3 {
				if status, body, _ := st.call(t, token); status != http.StatusOK {
					t.Fatalf("with the check off = %d: %s", status, body)
				}
				st.wait(time.Minute)
			}
			if checks, exchanges := st.realm.checks(), st.exchanges(); checks != 0 || exchanges != 1 {
				t.Errorf("%d checks and %d exchanges, want 0 and 1", checks, exchanges)
			}
		})
	}
}

func TestLiveCheckSkipsAnIssuerWithoutUserinfo(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, nil)
			token := st.token(t, 0)
			for range 3 {
				if status, body, _ := st.call(t, token); status != http.StatusOK {
					t.Fatalf("an issuer with no userinfo endpoint = %d: %s", status, body)
				}
				st.wait(time.Minute)
			}
			if checks, exchanges := st.realm.checks(), st.exchanges(); checks != 0 || exchanges != 1 {
				t.Errorf("%d checks and %d exchanges, want 0 and 1", checks, exchanges)
			}
		})
	}
}

// Only a token that verified is sent to the issuer.
func TestLiveCheckNeverSendsARefusedToken(t *testing.T) {
	for _, door := range liveDoors() {
		t.Run(door.name, func(t *testing.T) {
			st := newLiveServer(t, door, true, livePerson)
			token := st.token(t, 0)
			forged := token[:strings.LastIndex(token, ".")+1] + strings.Repeat("A", 342)
			if status, _, _ := st.call(t, forged); status != http.StatusUnauthorized {
				t.Errorf("a forged token = %d, want 401", status)
			}
			if got := st.realm.checks(); got != 0 {
				t.Errorf("a forged token made %d checks, want 0", got)
			}
		})
	}
}

func TestLiveCheckSetting(t *testing.T) {
	for value, want := range map[string]bool{"": false, "false": false, "0": false, "true": true, "1": true} {
		got, err := boolFromEnv(func(name string) string {
			if name != "SKYCLOAK_LIVE_TOKEN_CHECK" {
				t.Errorf("read %s", name)
			}
			return value
		}, envLiveTokenCheck)
		if err != nil || got != want {
			t.Errorf("%q: %t, %v, want %t", value, got, err, want)
		}
	}
	if _, err := boolFromEnv(func(string) string { return "yes please" }, envLiveTokenCheck); err == nil {
		t.Error("a value that is not a boolean was accepted")
	}

	logs := &safeBuffer{}
	logStartupConfig(httpConfig{liveTokenCheck: true, logger: log.New(logs, "", 0)})
	if !strings.Contains(logs.String(), "live_token_check=true") {
		t.Errorf("startup line does not say the check is on: %s", logs)
	}
}
