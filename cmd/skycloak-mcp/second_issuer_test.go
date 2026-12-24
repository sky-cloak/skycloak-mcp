package main

import (
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// twoIssuerStack has a login realm and a broker, each with its own keys, in
// front of one server that trusts both.
type twoIssuerStack struct {
	realm, broker, stranger *fakeRealm
	ts                      *httptest.Server
	dash                    *fakeSessionKeyAPI
	upstream                *fakeUpstream
	api                     *fakeSecondAPI
}

func newTwoIssuerStack(t *testing.T, mutate func(*httpConfig)) *twoIssuerStack {
	t.Helper()
	st := &twoIssuerStack{
		realm:    newFakeRealm(t),
		broker:   newFakeRealm(t),
		stranger: newFakeRealm(t),
		dash:     newFakeSessionKeyAPI(t, writeSessionScopes),
		upstream: newFakeUpstream(t),
		api:      newFakeSecondAPI(t),
	}
	cfg := httpConfig{
		endpoint:         st.upstream.srv.URL,
		platformEndpoint: st.api.srv.URL,
		apiVersion:       "v1",
		userAgent:        "test",
		allowWrites:      true,
		issuer:           st.realm.srv.URL,
		brokerURL:        st.broker.srv.URL,
		trustRealmIssuer: true,
		dashboardURL:     st.dash.srv.URL,
		publicURL:        brokerResource,
		logger:           log.New(&safeBuffer{}, "", 0),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	st.ts = httptest.NewServer(newHTTPHandler(cfg))
	t.Cleanup(st.ts.Close)
	return st
}

func (st *twoIssuerStack) brokerToken(t *testing.T, realm *fakeRealm) string {
	t.Helper()
	return realm.tokenWithClaims(t, jwt.MapClaims{
		"iss":   realm.srv.URL,
		"sub":   "person-1",
		"aud":   brokerResource,
		"sides": []string{"managed_keycloak"},
		"exp":   time.Now().Add(time.Hour).Unix(),
		"iat":   time.Now().Add(-time.Minute).Unix(),
	})
}

func initStatus(t *testing.T, base, token string) int {
	t.Helper()
	resp := mcpPost(t, base, token, "", initBody)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestSecondIssuerAcceptsBothAndRefusesOthers(t *testing.T) {
	for _, advertise := range []bool{false, true} {
		name := "advertising the broker"
		if advertise {
			name = "advertising the login realm"
		}
		t.Run(name, func(t *testing.T) {
			st := newTwoIssuerStack(t, func(c *httpConfig) { c.advertiseRealmIssuer = advertise })

			if got := initStatus(t, st.ts.URL, st.realm.token(t, "person-1")); got != http.StatusOK {
				t.Errorf("login realm token = %d, want 200", got)
			}
			if got := initStatus(t, st.ts.URL, st.brokerToken(t, st.broker)); got != http.StatusOK {
				t.Errorf("broker token = %d, want 200", got)
			}
			if got := initStatus(t, st.ts.URL, st.stranger.token(t, "person-1")); got != http.StatusUnauthorized {
				t.Errorf("other issuer token = %d, want 401", got)
			}
			if got := initStatus(t, st.ts.URL, st.brokerToken(t, st.stranger)); got != http.StatusUnauthorized {
				t.Errorf("other issuer broker-shaped token = %d, want 401", got)
			}
		})
	}
}

// A token that names one issuer but is signed by another's key is refused.
func TestSecondIssuerChecksTheSignatureOfTheNamedIssuer(t *testing.T) {
	st := newTwoIssuerStack(t, nil)
	forgedAsRealm := st.stranger.tokenWithClaims(t, jwt.MapClaims{
		"iss": st.realm.srv.URL, "sub": "person-1", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
	})
	if got := initStatus(t, st.ts.URL, forgedAsRealm); got != http.StatusUnauthorized {
		t.Errorf("token naming the login realm, signed elsewhere = %d, want 401", got)
	}
	forgedAsBroker := st.stranger.tokenWithClaims(t, jwt.MapClaims{
		"iss": st.broker.srv.URL, "sub": "person-1", "aud": brokerResource,
		"sides": []string{"managed_keycloak"}, "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
	})
	if got := initStatus(t, st.ts.URL, forgedAsBroker); got != http.StatusUnauthorized {
		t.Errorf("token naming the broker, signed elsewhere = %d, want 401", got)
	}
}

func TestSecondIssuerNamesOnlyOneInTheMetadata(t *testing.T) {
	for _, tt := range []struct {
		advertise bool
		want      func(*twoIssuerStack) string
	}{
		{false, func(st *twoIssuerStack) string { return st.broker.srv.URL }},
		{true, func(st *twoIssuerStack) string { return st.realm.srv.URL }},
	} {
		st := newTwoIssuerStack(t, func(c *httpConfig) { c.advertiseRealmIssuer = tt.advertise })
		status, body, _ := get(t, st.ts.URL+resourceMetadataPath)
		if status != http.StatusOK {
			t.Fatalf("metadata = %d: %s", status, body)
		}
		var md struct {
			AuthorizationServers []string `json:"authorization_servers"`
		}
		if err := json.Unmarshal(body, &md); err != nil {
			t.Fatal(err)
		}
		if len(md.AuthorizationServers) != 1 || md.AuthorizationServers[0] != tt.want(st) {
			t.Errorf("advertise login realm=%t: authorization_servers = %v, want only %q", tt.advertise, md.AuthorizationServers, tt.want(st))
		}
	}
}

// Without the setting, the login realm is not trusted beside a broker.
func TestSecondIssuerIsOffByDefault(t *testing.T) {
	st := newTwoIssuerStack(t, func(c *httpConfig) { c.trustRealmIssuer = false })
	if got := initStatus(t, st.ts.URL, st.realm.token(t, "person-1")); got != http.StatusUnauthorized {
		t.Errorf("login realm token = %d, want 401", got)
	}
	if got := initStatus(t, st.ts.URL, st.brokerToken(t, st.broker)); got != http.StatusOK {
		t.Errorf("broker token = %d, want 200", got)
	}
}

func TestSecondIssuerSettingsAreChecked(t *testing.T) {
	base := httpConfig{issuer: "https://realm.test", brokerURL: "https://broker.test", publicURL: brokerResource, dashboardURL: "https://dash.test"}
	for _, tt := range []struct {
		name   string
		mutate func(*httpConfig)
		bad    bool
	}{
		{"trust with broker", func(c *httpConfig) { c.trustRealmIssuer = true }, false},
		{"trust without broker", func(c *httpConfig) { c.trustRealmIssuer = true; c.brokerURL = "" }, true},
		{"trust with an empty realm issuer", func(c *httpConfig) { c.trustRealmIssuer = true; c.issuer = "" }, true},
		{"trust with console issuer", func(c *httpConfig) { c.trustRealmIssuer = true; c.consoleIssuer = "https://console.test" }, true},
		{"advertise without trust", func(c *httpConfig) { c.advertiseRealmIssuer = true }, true},
		{"advertise with trust", func(c *httpConfig) { c.trustRealmIssuer = true; c.advertiseRealmIssuer = true }, false},
		{"advertise with broker mode", func(c *httpConfig) {
			c.trustRealmIssuer, c.advertiseRealmIssuer, c.brokerMode = true, true, true
		}, false},
		{"realm issuer is the broker", func(c *httpConfig) { c.trustRealmIssuer = true; c.issuer = c.brokerURL }, true},
		{"realm issuer is the broker with a slash", func(c *httpConfig) { c.trustRealmIssuer = true; c.issuer = c.brokerURL + "/" }, true},
		{"broker is the realm issuer with a slash", func(c *httpConfig) { c.trustRealmIssuer = true; c.brokerURL = c.issuer + "/" }, true},
		{"realm issuer is the broker, not trusted", func(c *httpConfig) { c.issuer = c.brokerURL }, true},
		{"trust with broker mode", func(c *httpConfig) { c.trustRealmIssuer, c.brokerMode = true, true }, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base
			tt.mutate(&cfg)
			if err := cfg.validate(); (err != nil) != tt.bad {
				t.Errorf("validate = %v, want error=%t", err, tt.bad)
			}
		})
	}
}

func TestBoolFromEnv(t *testing.T) {
	get := func(v string) func(string) string { return func(string) string { return v } }
	if on, err := boolFromEnv(get(""), envTrustRealmIssuer); on || err != nil {
		t.Errorf("unset = %t, %v", on, err)
	}
	if on, err := boolFromEnv(get(" true "), envTrustRealmIssuer); !on || err != nil {
		t.Errorf("true = %t, %v", on, err)
	}
	if _, err := boolFromEnv(get("yes please"), envTrustRealmIssuer); err == nil || !strings.Contains(err.Error(), envTrustRealmIssuer) {
		t.Errorf("typo error = %v", err)
	}
}

// With the login realm trusted and broker mode on, a realm token is served
// Managed Keycloak only and a broker token the one side it names, whichever of the
// two is advertised. The sides scope is asked for only with the broker.
func TestSecondIssuerWithBrokerMode(t *testing.T) {
	for _, tt := range []struct {
		name      string
		advertise bool
		scopes    []string
	}{
		{"advertising the broker", false, []string{"openid", "profile", "email", "sides"}},
		{"advertising the login realm", true, []string{"openid", "profile", "email"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newTwoIssuerStack(t, func(c *httpConfig) { c.brokerMode, c.advertiseRealmIssuer = true, tt.advertise })

			_, body, _ := get(t, st.ts.URL+resourceMetadataPath)
			var md struct {
				Scopes []string `json:"scopes_supported"`
			}
			if err := json.Unmarshal(body, &md); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(md.Scopes, tt.scopes) {
				t.Errorf("scopes_supported = %v, want %v", md.Scopes, tt.scopes)
			}
			_, _, header := get(t, st.ts.URL+"/mcp")
			want := `scope="` + strings.Join(tt.scopes, " ") + `"`
			if got := header.Get("WWW-Authenticate"); !strings.Contains(got, want) {
				t.Errorf("challenge = %q, want %s", got, want)
			}

			names, _ := signedInTools(t, st.ts.URL+"/mcp", st.realm.token(t, "person-1"))
			if !slices.Contains(names, "skycloak_list_clusters") || slices.Contains(names, "skycloak_list_projects") {
				t.Errorf("login realm tools = %v, want Managed Keycloak only", names)
			}
			if calls, _, _, _ := st.api.snapshot(); calls != 0 {
				t.Errorf("the project exchange was called %d times for a login realm token", calls)
			}

			both := st.broker.tokenWithClaims(t, jwt.MapClaims{
				"iss": st.broker.srv.URL, "sub": "person-2", "aud": brokerResource,
				"sides": []string{"managed_keycloak", "platform"},
				"exp":   time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
			})
			if status, body, _ := postStatus(t, st.ts.URL+"/mcp", both); status != http.StatusForbidden || !strings.Contains(body, "Sign in again with one account") {
				t.Errorf("both sides = %d %q, want 403 asking to sign in again with one account", status, body)
			}

			if got := initStatus(t, st.ts.URL, st.stranger.token(t, "person-1")); got != http.StatusUnauthorized {
				t.Errorf("other issuer token = %d, want 401", got)
			}
			if got := initStatus(t, st.ts.URL, st.brokerToken(t, st.stranger)); got != http.StatusUnauthorized {
				t.Errorf("other issuer broker-shaped token = %d, want 401", got)
			}
		})
	}
}

func TestSecondIssuerIgnoresATrailingSlash(t *testing.T) {
	for _, tt := range []struct {
		name              string
		configured, named string
	}{
		{"configured with a slash, named without", "/", ""},
		{"configured without a slash, named with", "", "/"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newTwoIssuerStack(t, func(c *httpConfig) { c.issuer += tt.configured })
			claims := func(issuer string) jwt.MapClaims {
				return jwt.MapClaims{
					"iss": issuer, "sub": "person-1",
					"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
				}
			}
			named := st.realm.srv.URL + tt.named
			if got := initStatus(t, st.ts.URL, st.realm.tokenWithClaims(t, claims(named))); got != http.StatusOK {
				t.Errorf("login realm token = %d, want 200", got)
			}
			if got := initStatus(t, st.ts.URL, st.stranger.tokenWithClaims(t, claims(named))); got != http.StatusUnauthorized {
				t.Errorf("token signed elsewhere = %d, want 401", got)
			}
		})
	}
}

// Two issuers can hand out the same subject; each gets its own session, so
// one person's key is never served to the other.
func TestSecondIssuerKeepsSessionsApart(t *testing.T) {
	st := newTwoIssuerStack(t, nil)
	st.dash.keyByIssuer = map[string]string{st.realm.srv.URL: "sk_sc_realm", st.broker.srv.URL: "sk_sc_broker"}
	_, realm := signedInTools(t, st.ts.URL+"/mcp", st.realm.token(t, "person-1"))
	_, broker := signedInTools(t, st.ts.URL+"/mcp", st.brokerToken(t, st.broker))

	// Twice over, so the second round runs on the cached keys.
	for range 2 {
		for _, tt := range []struct {
			session *mcp.ClientSession
			key     string
		}{{realm, "sk_sc_realm"}, {broker, "sk_sc_broker"}} {
			before := len(st.upstream.seenKeys())
			if _, err := tt.session.CallTool(context.Background(), &mcp.CallToolParams{Name: "skycloak_list_clusters"}); err != nil {
				t.Fatal(err)
			}
			seen := st.upstream.seenKeys()[before:]
			if len(seen) == 0 || slices.ContainsFunc(seen, func(k string) bool { return k != tt.key }) {
				t.Errorf("the call acted with %v, want only %s", seen, tt.key)
			}
		}
	}
	if calls, _, _ := st.dash.snapshot(); calls != 2 {
		t.Errorf("exchanges = %d, want one per issuer", calls)
	}
}

func TestRenamedBoolFromEnv(t *testing.T) {
	for _, tt := range []struct {
		name string
		env  map[string]string
		want bool
		// errNames is the setting an error must name, empty for no error.
		errNames string
	}{
		{"unset", nil, false, ""},
		{"current name", map[string]string{envTrustRealmIssuer: "true"}, true, ""},
		{"earlier name", map[string]string{envTrustHubIssuer: "true"}, true, ""},
		{"current wins when off", map[string]string{envTrustRealmIssuer: "false", envTrustHubIssuer: "true"}, false, ""},
		{"current wins when on", map[string]string{envTrustRealmIssuer: "true", envTrustHubIssuer: "false"}, true, ""},
		{"blank current name", map[string]string{envTrustRealmIssuer: " ", envTrustHubIssuer: "true"}, true, ""},
		{"typo in the current name", map[string]string{envTrustRealmIssuer: "yes please"}, false, envTrustRealmIssuer},
		{"typo in the earlier name", map[string]string{envTrustHubIssuer: "yes please"}, false, envTrustHubIssuer},
	} {
		t.Run(tt.name, func(t *testing.T) {
			get := func(k string) string { return tt.env[k] }
			on, err := renamedBoolFromEnv(get, envTrustRealmIssuer, envTrustHubIssuer)
			if on != tt.want || (err != nil) != (tt.errNames != "") {
				t.Fatalf("got %t, %v", on, err)
			}
			if err != nil && !strings.Contains(err.Error(), tt.errNames) {
				t.Errorf("error = %v, want it to name %s", err, tt.errNames)
			}
		})
	}
}
