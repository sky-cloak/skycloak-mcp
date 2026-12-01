package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const exchangeFailureMessage = "Skycloak couldn't start your session, try again"

// exchangeLimit is the exchange limit the stub tests run with, short enough that
// a hang is answered well inside the 4 second bound the tests assert.
const exchangeLimit = 1500 * time.Millisecond

// exchangeStack serves the hosted handler against a dashboard whose session-key
// route is the given handler, so a test can make the exchange misbehave.
func exchangeStack(t *testing.T, dashboard http.HandlerFunc) (*fakeRealm, *httptest.Server, *safeBuffer) {
	t.Helper()
	realm := newFakeRealm(t)
	dash := httptest.NewServer(dashboard)
	logs := &safeBuffer{}
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint:        newFakeUpstream(t).srv.URL,
		apiVersion:      "v1",
		userAgent:       "test",
		allowWrites:     true,
		issuer:          realm.srv.URL,
		dashboardURL:    dash.URL,
		exchangeTimeout: exchangeLimit,
		logger:          log.New(logs, "", 0),
	}))
	t.Cleanup(func() {
		ts.Close()
		dash.CloseClientConnections()
		dash.Close()
	})
	return realm, ts, logs
}

func initialize(t *testing.T, url, token string) (int, string, http.Header, time.Duration) {
	t.Helper()
	start := time.Now()
	resp := mcpPost(t, url, token, "", initBody)
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	return resp.StatusCode, string(body), resp.Header, time.Since(start)
}

// A dashboard that accepts the call and never answers must not hold the
// client's initialize past its own probe.
func TestHangingExchangeAnswers502InTime(t *testing.T) {
	release := make(chan struct{})
	realm, ts, logs := exchangeStack(t, func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	// Registered after the stack so it runs first: the stub must be let go
	// before the servers wait on their handlers.
	t.Cleanup(func() { close(release) })
	token := realm.token(t, "user-1")

	status, body, _, took := initialize(t, ts.URL, token)
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502: %s", status, truncate([]byte(body)))
	}
	if !strings.Contains(body, exchangeFailureMessage) {
		t.Fatalf("body %q does not read %q", body, exchangeFailureMessage)
	}
	if took >= 4*time.Second {
		t.Fatalf("answered after %s, want under 4s", took)
	}
	if got := logs.String(); !strings.Contains(got, "stage=exchange") || !strings.Contains(got, "status=502") || strings.Contains(got, token) {
		t.Fatalf("log %q must name the stage and status and never carry the token", got)
	}
}

// A reset connection is answered at once, with a single attempt.
func TestResetExchangeAnswers502AtOnce(t *testing.T) {
	var calls atomic.Int32
	realm, ts, logs := exchangeStack(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		if tcp, ok := conn.(*net.TCPConn); ok {
			_ = tcp.SetLinger(0) // closing now sends a reset
		}
		_ = conn.Close()
	})
	token := realm.token(t, "user-1")

	status, body, _, took := initialize(t, ts.URL, token)
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502: %s", status, truncate([]byte(body)))
	}
	if !strings.Contains(body, exchangeFailureMessage) {
		t.Fatalf("body %q does not read %q", body, exchangeFailureMessage)
	}
	if took >= time.Second {
		t.Fatalf("answered after %s, want under 1s", took)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("the exchange was tried %d times, want 1", n)
	}
	if got := logs.String(); !strings.Contains(got, "stage=exchange") || strings.Contains(got, token) {
		t.Fatalf("log %q must name the stage and never carry the token", got)
	}
}

// A refused token is re-challenged so the client signs in again.
func TestRefusedExchangeTokenIsChallenged(t *testing.T) {
	realm, ts, logs := exchangeStack(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"token refused"}`))
	})

	status, _, header, _ := initialize(t, ts.URL, realm.token(t, "user-1"))
	if status != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", status)
	}
	if header.Get("WWW-Authenticate") == "" {
		t.Fatal("a 401 carried no WWW-Authenticate challenge")
	}
	if got := logs.String(); !strings.Contains(got, "stage=exchange") || !strings.Contains(got, "status=401") {
		t.Fatalf("log %q does not name the stage and status", got)
	}
}

// A failed exchange is not remembered: the next request asks again.
func TestFailedExchangeIsNotCached(t *testing.T) {
	var calls atomic.Int32
	realm, ts, logs := exchangeStack(t, func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
	})
	token := realm.token(t, "user-1")

	for range 2 {
		if status, _, _, _ := initialize(t, ts.URL, token); status != http.StatusBadGateway {
			t.Fatalf("status = %d, want 502", status)
		}
	}
	if n := calls.Load(); n != 2 {
		t.Fatalf("the exchange was tried %d times for 2 requests, want 2", n)
	}
	if got := logs.String(); !strings.Contains(got, "stage=exchange") || strings.Contains(got, token) {
		t.Fatalf("log %q must name the stage and never carry the token", got)
	}
}

// An issuer whose key lookup hangs is answered inside the client's probe, and
// the cold lookup plus the exchange never add up past it.
func TestHangingIssuerAnswersInTime(t *testing.T) {
	realm := newFakeRealm(t)
	token := realm.token(t, "user-1")
	release := make(chan struct{})
	hung := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	var exchanged atomic.Int32
	dash := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		exchanged.Add(1)
		http.Error(w, `{"error":"boom"}`, http.StatusInternalServerError)
	}))
	logs := &safeBuffer{}
	ts := httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint:     newFakeUpstream(t).srv.URL,
		apiVersion:   "v1",
		userAgent:    "test",
		allowWrites:  true,
		issuer:       hung.URL,
		dashboardURL: dash.URL,
		logger:       log.New(logs, "", 0),
	}))
	t.Cleanup(func() {
		close(release)
		ts.Close()
		hung.CloseClientConnections()
		hung.Close()
		dash.Close()
	})

	status, _, _, took := initialize(t, ts.URL, token)
	if status == http.StatusOK {
		t.Fatal("a token no issuer key could verify was accepted")
	}
	if took >= 4*time.Second {
		t.Fatalf("answered after %s, want under 4s", took)
	}
	if got := logs.String(); !strings.Contains(got, "stage=verify") || strings.Contains(got, token) {
		t.Fatalf("log %q must name the verify stage and never carry the token", got)
	}
	if exchanged.Load() != 0 {
		t.Fatal("the exchange was tried for a token that did not verify")
	}
}
