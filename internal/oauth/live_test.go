package oauth

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// liveStack is a checker against a fake issuer whose userinfo endpoint answers
// as the test says, on a clock the test moves.
type liveStack struct {
	iss     *fakeIssuer
	v       *Verifier
	checker *LiveChecker
	calls   atomic.Int64

	mu     sync.Mutex
	now    time.Time
	answer http.HandlerFunc
	sent   []string
	logs   []string
}

func newLiveStack(t *testing.T) *liveStack {
	t.Helper()
	st := &liveStack{iss: newFakeIssuer(t), now: time.Now()}
	st.iss.userinfo = st.iss.srv.URL + "/userinfo"
	st.iss.srv.Config.Handler = st.withUserinfo(st.iss.srv.Config.Handler)
	st.v = NewVerifier(st.iss.srv.URL, nil)
	st.checker = NewLiveChecker(st.v, nil)
	st.checker.SetClock(st.clock)
	st.checker.timeout = time.Minute // a slow machine is not a slow issuer
	st.checker.SetLogger(func(format string, args ...any) {
		st.mu.Lock()
		defer st.mu.Unlock()
		st.logs = append(st.logs, fmt.Sprintf(format, args...))
	})
	st.set(answerFor("user-1"))
	return st
}

func (st *liveStack) withUserinfo(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/userinfo" {
			next.ServeHTTP(w, r)
			return
		}
		st.calls.Add(1)
		st.mu.Lock()
		st.sent = append(st.sent, r.Header.Get("Authorization"))
		answer := st.answer
		st.mu.Unlock()
		answer(w, r)
	})
}

func (st *liveStack) clock() time.Time {
	st.mu.Lock()
	defer st.mu.Unlock()
	return st.now
}

func (st *liveStack) wait(d time.Duration) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.now = st.now.Add(d)
}

func (st *liveStack) set(answer http.HandlerFunc) {
	st.mu.Lock()
	defer st.mu.Unlock()
	st.answer = answer
}

// impatient makes the checker give up on the issuer almost at once.
func (st *liveStack) impatient(on bool) {
	st.checker.timeout = time.Minute
	if on {
		st.checker.timeout = 50 * time.Millisecond
	}
}

// verified returns a token of subject the verifier has accepted. n tells apart
// two tokens of one person.
func (st *liveStack) verified(t *testing.T, subject string, n int) string {
	t.Helper()
	token := st.iss.token(t, "kid-1", st.iss.srv.URL, subject, time.Now().Add(time.Hour+time.Duration(n)*time.Second))
	if _, err := st.v.Verify(t.Context(), token); err != nil {
		t.Fatalf("Verify: %v", err)
	}
	return token
}

func (st *liveStack) check(t *testing.T, token string) error {
	t.Helper()
	return st.checker.Check(t.Context(), token, "user-1", nil)
}

func answerFor(subject string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"sub": subject})
	}
}

func status(code int) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		_, _ = w.Write([]byte(`{"error":"refused"}`))
	}
}

func text(body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }
}

func hang(_ http.ResponseWriter, r *http.Request) {
	select {
	case <-r.Context().Done():
	case <-time.After(10 * time.Second):
	}
}

// refuse answers 403 with a challenge, as an issuer does, and a body that says
// what any proxy in front of it might.
func refuse(challenge string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte("Forbidden: insufficient_scope"))
	}
}

const needsScope = `Bearer realm="acme", error="insufficient_scope", error_description="Missing openid scope"`

// noAnswers are the ways an issuer can fail to say whether a token is live.
func noAnswers() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"400": status(http.StatusBadRequest),
		"403": status(http.StatusForbidden),
		"404": status(http.StatusNotFound),
		// A 403 of anything but the endpoint itself, such as a firewall.
		"403 without a challenge":           refuse(""),
		"403 with another scheme":           refuse(`Basic realm="proxy", error="insufficient_scope"`),
		"403 for another reason":            refuse(`Bearer error="invalid_request"`),
		"403 with a challenge nobody reads": refuse(`Bearer error="insufficient_scope`),
		"429":                               status(http.StatusTooManyRequests),
		"500":                               status(http.StatusInternalServerError),
		"502":                               status(http.StatusBadGateway),
		"503":                               status(http.StatusServiceUnavailable),
		"timeout":                           hang,
		"not JSON":                          text("<html>maintenance</html>"),
		"empty":                             text(""),
		"no subject":                        text(`{"email":"a@example.test"}`),
		"another subject":                   answerFor("user-2"),
		"dropped connection": func(http.ResponseWriter, *http.Request) {
			panic(http.ErrAbortHandler)
		},
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		},
	}
}

func TestLiveEndedTokenIsRefusedWithinAMinute(t *testing.T) {
	st := newLiveStack(t)
	token := st.verified(t, "user-1", 0)
	dropped := 0
	check := func() error {
		return st.checker.Check(t.Context(), token, "user-1", func() { dropped++ })
	}
	if err := check(); err != nil {
		t.Fatalf("a live token: %v", err)
	}

	st.set(status(http.StatusUnauthorized))
	st.wait(LiveCheckInterval)
	var refusal *VerifyError
	if err := check(); !errors.Is(err, ErrInvalidToken) || !errors.As(err, &refusal) || refusal.Reason != ReasonEnded {
		t.Fatalf("a minute after the token ended: %v, want an ended token", err)
	}
	if dropped != 1 {
		t.Fatalf("told of the end %d times, want 1", dropped)
	}

	// It stays ended, and its end is told once.
	st.wait(LiveCheckInterval)
	if err := check(); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("a minute later: %v, want an ended token", err)
	}
	if dropped != 1 {
		t.Fatalf("told of the end %d times, want 1", dropped)
	}

	// An issuer that then fails does not bring it back.
	st.set(status(http.StatusServiceUnavailable))
	st.wait(LiveCheckInterval)
	if err := check(); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("with the issuer down: %v, want an ended token", err)
	}
}

func TestLiveAsksOnceAMinute(t *testing.T) {
	st := newLiveStack(t)
	token := st.verified(t, "user-1", 0)
	for range 50 {
		if err := st.check(t, token); err != nil {
			t.Fatal(err)
		}
		st.wait(time.Second)
	}
	if got := st.calls.Load(); got != 1 {
		t.Fatalf("50 calls in a minute made %d checks, want 1", got)
	}
	st.wait(10 * time.Second)
	if err := st.check(t, token); err != nil {
		t.Fatal(err)
	}
	if got := st.calls.Load(); got != 2 {
		t.Fatalf("the next minute made %d checks in all, want 2", got)
	}
}

// An issuer that does not answer is not asked again within the minute either.
func TestLiveAsksAFailingIssuerOnceAMinute(t *testing.T) {
	st := newLiveStack(t)
	st.set(status(http.StatusServiceUnavailable))
	token := st.verified(t, "user-1", 0)
	for range 50 {
		_ = st.check(t, token)
		st.wait(time.Second)
	}
	if got := st.calls.Load(); got != 1 {
		t.Fatalf("50 calls in a minute made %d checks, want 1", got)
	}
}

func TestLiveAsksOnceForCallsAtTheSameMoment(t *testing.T) {
	st := newLiveStack(t)
	token := st.verified(t, "user-1", 0)
	arrived, release := make(chan struct{}, 50), make(chan struct{})
	st.set(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		answerFor("user-1")(w, r)
	})
	errs := make(chan error, 50)
	var started sync.WaitGroup
	for range 50 {
		started.Add(1)
		go func() {
			started.Done()
			errs <- st.checker.Check(context.Background(), token, "user-1", nil)
		}()
	}
	started.Wait()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Error("the issuer was never asked")
	}
	close(release)
	for range 50 {
		if err := <-errs; err != nil {
			t.Errorf("Check: %v", err)
		}
	}
	if got := st.calls.Load(); got != 1 {
		t.Fatalf("50 calls at once made %d checks, want 1", got)
	}
}

func TestLiveKeepsTheLastYesForFiveMinutes(t *testing.T) {
	for name, answer := range noAnswers() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := newLiveStack(t)
			token := st.verified(t, "user-1", 0)
			if err := st.check(t, token); err != nil {
				t.Fatalf("a live token: %v", err)
			}
			st.set(answer)
			st.impatient(name == "timeout")
			for at := LiveCheckInterval; at < liveGrace; at += LiveCheckInterval {
				st.wait(LiveCheckInterval)
				if err := st.check(t, token); err != nil {
					t.Fatalf("%s after the last yes: %v, want it kept", at, err)
				}
			}
			st.wait(LiveCheckInterval)
			err := st.check(t, token)
			if !errors.Is(err, ErrLiveUnknown) || errors.Is(err, ErrInvalidToken) {
				t.Fatalf("%s after the last yes: %v, want %v and never an ended token", liveGrace, err, ErrLiveUnknown)
			}

			st.set(answerFor("user-1"))
			st.impatient(false)
			st.wait(LiveCheckInterval)
			if err := st.check(t, token); err != nil {
				t.Fatalf("once the issuer answers again: %v", err)
			}
		})
	}
}

func TestLiveTokenWithoutAYesGetsNoGrace(t *testing.T) {
	for name, answer := range noAnswers() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st := newLiveStack(t)
			st.set(answer)
			st.impatient(name == "timeout")
			token := st.verified(t, "user-1", 0)
			err := st.check(t, token)
			if !errors.Is(err, ErrLiveUnknown) || errors.Is(err, ErrInvalidToken) {
				t.Fatalf("first use: %v, want %v", err, ErrLiveUnknown)
			}
		})
	}
}

// An endpoint that needs a scope the token lacks says so before it looks at the
// sign-in, so its answer is neither an end nor a yes, and waiting changes nothing.
func TestLiveMissingScopeAsksForIt(t *testing.T) {
	st := newLiveStack(t)
	st.set(refuse(needsScope))
	token := st.verified(t, "user-1", 0) // names no scope at all
	check := func() error {
		return st.checker.Check(t.Context(), token, "user-1", func() { t.Error("told of an end nobody stated") })
	}
	for range 3 {
		if err := check(); !errors.Is(err, ErrNeedsOpenID) || errors.Is(err, ErrInvalidToken) || errors.Is(err, ErrLiveUnknown) {
			t.Fatalf("a token without the scope: %v, want %v", err, ErrNeedsOpenID)
		}
	}
	if got := st.calls.Load(); got != 1 {
		t.Errorf("%d checks in a minute, want 1", got)
	}

	// The scopes of a token never change, so an issuer that then fails does not
	// turn the refusal into one that waiting could solve.
	st.set(status(http.StatusBadGateway))
	st.wait(LiveCheckInterval)
	if err := check(); !errors.Is(err, ErrNeedsOpenID) {
		t.Errorf("while the issuer fails: %v, want %v", err, ErrNeedsOpenID)
	}
	if len(st.logs) == 0 || strings.Contains(strings.Join(st.logs, "\n"), token) {
		t.Error("want a log line that never shows the token")
	}

	st.set(status(http.StatusUnauthorized))
	st.wait(LiveCheckInterval)
	if err := st.check(t, token); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("once ended: %v, want %v", err, ErrInvalidToken)
	}
}

func TestLiveMissingScopeKeepsTheLastYes(t *testing.T) {
	st := newLiveStack(t)
	token := st.verified(t, "user-1", 0)
	if err := st.check(t, token); err != nil {
		t.Fatal(err)
	}
	st.set(refuse(needsScope))
	for at := LiveCheckInterval; at < liveGrace; at += LiveCheckInterval {
		st.wait(LiveCheckInterval)
		if err := st.check(t, token); err != nil {
			t.Fatalf("%s after the last yes: %v", at, err)
		}
	}
	st.wait(LiveCheckInterval)
	if err := st.check(t, token); !errors.Is(err, ErrNeedsOpenID) {
		t.Errorf("after five minutes: %v, want %v", err, ErrNeedsOpenID)
	}
}

// Signing in again would bring the same scopes and the same answer, so a client
// that has openid is never sent to do it.
func TestLiveMissingScopeNeverAsksForOneTheTokenHas(t *testing.T) {
	st := newLiveStack(t)
	st.set(refuse(needsScope))
	token := signWithRealmKey(t, st.iss, "kid-1", jwt.MapClaims{
		"iss": st.iss.srv.URL, "sub": "user-1", "scope": "profile openid", "exp": time.Now().Add(time.Hour).Unix(),
	})
	if _, err := st.v.Verify(t.Context(), token); err != nil {
		t.Fatal(err)
	}
	if err := st.check(t, token); !errors.Is(err, ErrLiveUnknown) || errors.Is(err, ErrNeedsOpenID) {
		t.Errorf("a token that has openid: %v, want %v", err, ErrLiveUnknown)
	}
}

func TestLiveCheckTakesAboutASecondAtMost(t *testing.T) {
	st := newLiveStack(t)
	st.set(hang)
	st.checker.timeout = NewLiveChecker(st.v, nil).timeout
	token := st.verified(t, "user-1", 0)
	start := time.Now()
	if err := st.check(t, token); !errors.Is(err, ErrLiveUnknown) {
		t.Fatalf("a hanging issuer: %v, want %v", err, ErrLiveUnknown)
	}
	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("a hanging issuer held the call for %s", took)
	}
	start = time.Now()
	_ = st.check(t, token)
	if took := time.Since(start); took > 500*time.Millisecond {
		t.Fatalf("the next call of the minute waited %s too", took)
	}
}

// A caller that goes away does not take the answer from the others.
func TestLiveCheckOutlivesTheCallerThatStartedIt(t *testing.T) {
	st := newLiveStack(t)
	token := st.verified(t, "user-1", 0)
	arrived, release := make(chan struct{}), make(chan struct{})
	st.set(func(w http.ResponseWriter, r *http.Request) {
		close(arrived)
		<-release
		answerFor("user-1")(w, r)
	})
	ctx, cancel := context.WithCancel(t.Context())
	first := make(chan error, 1)
	go func() { first <- st.checker.Check(ctx, token, "user-1", nil) }()
	select {
	case <-arrived:
	case <-time.After(5 * time.Second):
		t.Fatal("the issuer was never asked")
	}
	second := make(chan error, 1)
	go func() { second <- st.checker.Check(context.Background(), token, "user-1", nil) }()
	cancel()
	if err := <-first; !errors.Is(err, ErrLiveUnknown) {
		t.Errorf("the caller that left: %v, want %v", err, ErrLiveUnknown)
	}
	close(release)
	if err := <-second; err != nil {
		t.Errorf("the caller that stayed: %v", err)
	}
	if got := st.calls.Load(); got != 1 {
		t.Errorf("%d checks, want 1", got)
	}
}

func TestLiveTokenIsNeverSentThroughARedirect(t *testing.T) {
	var reached atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		answerFor("user-1")(w, r)
	}))
	t.Cleanup(elsewhere.Close)
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, target := range []string{elsewhere.URL, "/userinfo?again"} {
			t.Run(fmt.Sprintf("%d to %s", code, strings.TrimPrefix(target, elsewhere.URL)), func(t *testing.T) {
				st := newLiveStack(t)
				st.set(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, target, code) })
				if err := st.check(t, st.verified(t, "user-1", 0)); !errors.Is(err, ErrLiveUnknown) {
					t.Errorf("a redirect: %v, want %v", err, ErrLiveUnknown)
				}
				if got := st.calls.Load(); got != 1 {
					t.Errorf("the issuer was sent %d requests, want 1", got)
				}
			})
		}
	}
	if got := reached.Load(); got != 0 {
		t.Fatalf("the other server was sent %d requests, want 0", got)
	}
}

func TestLiveUserinfoAddressIsOnTheIssuersOrigin(t *testing.T) {
	const issuer = "https://auth.example.test/realms/a"
	for _, ok := range []string{
		"https://auth.example.test/realms/a/userinfo",
		"https://AUTH.example.test:443/userinfo",
		"",
	} {
		if got, err := userinfoAddress(issuer, ok); err != nil || got != ok {
			t.Errorf("%q: %q, %v, want it accepted", ok, got, err)
		}
	}
	if _, err := userinfoAddress("http://127.0.0.1:9000", "http://127.0.0.1:9000/userinfo"); err != nil {
		t.Errorf("plain http on a loopback host: %v", err)
	}
	for _, bad := range []string{
		"http://auth.example.test/userinfo",
		"https://auth.example.test:8443/userinfo",
		"https://other.example.test/userinfo",
		"https://auth.example.test.other.test/userinfo",
		"https://auth.example.test@other.test/userinfo",
		"https://name:pass@auth.example.test/userinfo",
		"//auth.example.test/userinfo",
		"/userinfo",
		"userinfo",
		"ftp://auth.example.test/userinfo",
		"https://auth.example.test/%zz",
	} {
		if got, err := userinfoAddress(issuer, bad); err == nil {
			t.Errorf("%q was accepted as %q", bad, got)
		}
	}
	if _, err := userinfoAddress("http://auth.example.test", "http://auth.example.test/userinfo"); err == nil {
		t.Error("plain http on a host that is not loopback was accepted")
	}
}

// An address that cannot be used is not the same as none: the token goes
// nowhere and is not taken for live.
func TestLiveTokenIsNotSentToAnotherOrigin(t *testing.T) {
	var reached atomic.Int64
	elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		answerFor("user-1")(w, r)
	}))
	t.Cleanup(elsewhere.Close)
	for _, address := range []any{elsewhere.URL + "/userinfo", "/userinfo", 7, []string{"x"}} {
		st := newLiveStack(t)
		st.iss.userinfo = address
		if err := st.check(t, st.verified(t, "user-1", 0)); !errors.Is(err, ErrLiveUnknown) {
			t.Errorf("userinfo_endpoint %v: %v, want %v", address, err, ErrLiveUnknown)
		}
		if got := st.calls.Load(); got != 0 {
			t.Errorf("userinfo_endpoint %v: %d requests, want 0", address, got)
		}
	}
	if got := reached.Load(); got != 0 {
		t.Fatalf("the other server was sent %d requests, want 0", got)
	}
}

func TestLiveIssuerWithoutUserinfoIsNotAsked(t *testing.T) {
	for _, address := range []any{nil, ""} {
		st := newLiveStack(t)
		st.iss.userinfo = address
		st.set(status(http.StatusUnauthorized))
		token := st.verified(t, "user-1", 0)
		for range 3 {
			if err := st.check(t, token); err != nil {
				t.Fatalf("an issuer with no userinfo endpoint: %v", err)
			}
			st.wait(LiveCheckInterval)
		}
		if got := st.calls.Load(); got != 0 {
			t.Errorf("%d checks, want 0", got)
		}
		if len(st.logs) != 1 || !strings.Contains(st.logs[0], "no userinfo endpoint") {
			t.Errorf("logs = %q, want one line saying the issuer has no userinfo endpoint", st.logs)
		}
	}
}

func TestLiveAnswerIsNeverUsedForAnotherToken(t *testing.T) {
	st := newLiveStack(t)
	first, second := st.verified(t, "user-1", 1), st.verified(t, "user-1", 2)
	other := st.verified(t, "user-2", 3)
	st.set(func(w http.ResponseWriter, r *http.Request) {
		switch r.Header.Get("Authorization") {
		case "Bearer " + first:
			answerFor("user-1")(w, r)
		case "Bearer " + other:
			answerFor("user-2")(w, r)
		default:
			status(http.StatusUnauthorized)(w, r)
		}
	})
	for range 2 {
		if err := st.check(t, first); err != nil {
			t.Errorf("the live token: %v", err)
		}
		if err := st.check(t, second); !errors.Is(err, ErrInvalidToken) {
			t.Errorf("the ended token of the same person: %v, want %v", err, ErrInvalidToken)
		}
		if err := st.checker.Check(t.Context(), other, "user-2", nil); err != nil {
			t.Errorf("another person's token: %v", err)
		}
	}
	if got := st.calls.Load(); got != 3 {
		t.Errorf("%d checks for three tokens, want 3", got)
	}
}

func TestLiveNeverShowsTheToken(t *testing.T) {
	st := newLiveStack(t)
	token := st.verified(t, "user-1", 0)
	var said []string
	for name, answer := range noAnswers() {
		st.set(answer)
		st.impatient(name == "timeout")
		st.wait(LiveCheckInterval)
		if err := st.check(t, token); err != nil {
			said = append(said, err.Error())
		}
	}
	st.set(status(http.StatusUnauthorized))
	st.impatient(false)
	st.wait(LiveCheckInterval)
	if err := st.check(t, token); err != nil {
		said = append(said, err.Error())
	}
	said = append(said, st.logs...)
	if len(st.logs) == 0 {
		t.Error("an issuer that does not answer left no log line")
	}
	st.checker.mu.Lock()
	said = append(said, fmt.Sprintf("%+v", st.checker.entries))
	st.checker.mu.Unlock()
	if len(st.sent) == 0 || st.sent[0] != "Bearer "+token {
		t.Errorf("the issuer was sent %d headers, want the token as a bearer", len(st.sent))
	}
	signature := token[strings.LastIndex(token, ".")+1:]
	for _, s := range said {
		if strings.Contains(s, token) || strings.Contains(s, signature) {
			t.Error("the token is readable in an error, a log line or the cache")
		}
	}
}

func TestLiveMemoryIsBounded(t *testing.T) {
	st := newLiveStack(t)
	digest := func(n int) (key [32]byte) {
		binary.BigEndian.PutUint64(key[:], uint64(n))
		return key
	}
	for n := range maxLiveTokens + 100 {
		st.checker.record(digest(n), st.clock(), liveYes, "")
		st.wait(time.Millisecond)
	}
	if got := len(st.checker.entries); got != maxLiveTokens {
		t.Fatalf("%d tokens held, want %d", got, maxLiveTokens)
	}
	if _, kept := st.checker.entries[digest(maxLiveTokens+99)]; !kept {
		t.Error("the newest token was dropped")
	}
	if _, kept := st.checker.entries[digest(0)]; kept {
		t.Error("the oldest token was kept")
	}
	// A token nobody has used for the grace time holds nothing worth keeping.
	st.wait(liveGrace)
	st.checker.record(digest(-1), st.clock(), liveYes, "")
	if got := len(st.checker.entries); got != 1 {
		t.Errorf("%d tokens held after the others lapsed, want 1", got)
	}
}

// Off is a nil checker.
func TestLiveNilCheckerAsksNobody(t *testing.T) {
	var off *LiveChecker
	if err := off.Check(t.Context(), "token", "user-1", nil); err != nil {
		t.Fatalf("a checker that is off: %v", err)
	}
}
