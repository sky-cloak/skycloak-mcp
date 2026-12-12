package main

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// twoIssuerStack has a login realm and a broker, each with its own keys, in
// front of one server that trusts both.
type twoIssuerStack struct {
	hub, broker, stranger *fakeRealm
	ts                    *httptest.Server
	dash                  *fakeSessionKeyAPI
}

func newTwoIssuerStack(t *testing.T, mutate func(*httpConfig)) *twoIssuerStack {
	t.Helper()
	st := &twoIssuerStack{
		hub:      newFakeRealm(t),
		broker:   newFakeRealm(t),
		stranger: newFakeRealm(t),
		dash:     newFakeSessionKeyAPI(t, writeSessionScopes),
	}
	cfg := httpConfig{
		endpoint:       newFakeUpstream(t).srv.URL,
		apiVersion:     "v1",
		userAgent:      "test",
		allowWrites:    true,
		issuer:         st.hub.srv.URL,
		brokerURL:      st.broker.srv.URL,
		trustHubIssuer: true,
		dashboardURL:   st.dash.srv.URL,
		publicURL:      brokerResource,
		logger:         log.New(&safeBuffer{}, "", 0),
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
			st := newTwoIssuerStack(t, func(c *httpConfig) { c.advertiseHubIssuer = advertise })

			if got := initStatus(t, st.ts.URL, st.hub.token(t, "person-1")); got != http.StatusOK {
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
	forgedAsHub := st.stranger.tokenWithClaims(t, jwt.MapClaims{
		"iss": st.hub.srv.URL, "sub": "person-1", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Add(-time.Minute).Unix(),
	})
	if got := initStatus(t, st.ts.URL, forgedAsHub); got != http.StatusUnauthorized {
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
		{true, func(st *twoIssuerStack) string { return st.hub.srv.URL }},
	} {
		st := newTwoIssuerStack(t, func(c *httpConfig) { c.advertiseHubIssuer = tt.advertise })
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
	st := newTwoIssuerStack(t, func(c *httpConfig) { c.trustHubIssuer = false })
	if got := initStatus(t, st.ts.URL, st.hub.token(t, "person-1")); got != http.StatusUnauthorized {
		t.Errorf("login realm token = %d, want 401", got)
	}
	if got := initStatus(t, st.ts.URL, st.brokerToken(t, st.broker)); got != http.StatusOK {
		t.Errorf("broker token = %d, want 200", got)
	}
}

func TestSecondIssuerSettingsAreChecked(t *testing.T) {
	base := httpConfig{issuer: "https://hub.test", brokerURL: "https://broker.test", publicURL: brokerResource, dashboardURL: "https://dash.test"}
	for _, tt := range []struct {
		name   string
		mutate func(*httpConfig)
		bad    bool
	}{
		{"trust with broker", func(c *httpConfig) { c.trustHubIssuer = true }, false},
		{"trust without broker", func(c *httpConfig) { c.trustHubIssuer = true; c.brokerURL = "" }, true},
		{"trust with an empty realm issuer", func(c *httpConfig) { c.trustHubIssuer = true; c.issuer = "" }, true},
		{"trust with console issuer", func(c *httpConfig) { c.trustHubIssuer = true; c.consoleIssuer = "https://console.test" }, true},
		{"advertise without trust", func(c *httpConfig) { c.advertiseHubIssuer = true }, true},
		{"advertise with trust", func(c *httpConfig) { c.trustHubIssuer = true; c.advertiseHubIssuer = true }, false},
		{"advertise with broker mode", func(c *httpConfig) {
			c.trustHubIssuer, c.advertiseHubIssuer, c.brokerMode = true, true, true
		}, true},
		{"trust with broker mode", func(c *httpConfig) { c.trustHubIssuer, c.brokerMode = true, true }, false},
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
	if on, err := boolFromEnv(get(""), envTrustHubIssuer); on || err != nil {
		t.Errorf("unset = %t, %v", on, err)
	}
	if on, err := boolFromEnv(get(" true "), envTrustHubIssuer); !on || err != nil {
		t.Errorf("true = %t, %v", on, err)
	}
	if _, err := boolFromEnv(get("yes please"), envTrustHubIssuer); err == nil || !strings.Contains(err.Error(), envTrustHubIssuer) {
		t.Errorf("typo error = %v", err)
	}
}

// With broker mode on, a login realm token is still served Managed Keycloak
// only, a broker token is still checked as before, and others are refused.
func TestSecondIssuerWithBrokerMode(t *testing.T) {
	st := newTwoIssuerStack(t, func(c *httpConfig) { c.brokerMode = true })
	if got := initStatus(t, st.ts.URL, st.hub.token(t, "person-1")); got != http.StatusOK {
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
}

// Two issuers can hand out the same subject; each gets its own session, so
// one person's key is never served to the other.
func TestSecondIssuerKeepsSessionsApart(t *testing.T) {
	st := newTwoIssuerStack(t, nil)
	for i := 0; i < 2; i++ {
		if got := initStatus(t, st.ts.URL, st.hub.token(t, "person-1")); got != http.StatusOK {
			t.Fatalf("login realm token = %d, want 200", got)
		}
		if got := initStatus(t, st.ts.URL, st.brokerToken(t, st.broker)); got != http.StatusOK {
			t.Fatalf("broker token = %d, want 200", got)
		}
	}
	if calls, _, _ := st.dash.snapshot(); calls != 2 {
		t.Errorf("exchanges = %d, want one per issuer", calls)
	}
}
