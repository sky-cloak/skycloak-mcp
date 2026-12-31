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

// refuseWith answers with a challenge, as an issuer does, and a body that says
// what any proxy in front of it might.
func refuseWith(code int, challenge string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if challenge != "" {
			w.Header().Set("WWW-Authenticate", challenge)
		}
		w.WriteHeader(code)
		_, _ = w.Write([]byte("refused: insufficient_scope invalid_token"))
	}
}

func refuse(challenge string) http.HandlerFunc { return refuseWith(http.StatusForbidden, challenge) }

// ended is how an issuer answers for a token it no longer accepts.
var ended = refuseWith(http.StatusUnauthorized, `Bearer realm="acme", error="invalid_token", error_description="user_session_not_found"`)

const needsScope = `Bearer realm="acme", error="insufficient_scope", error_description="Missing openid scope"`

// noAnswers are the ways an issuer can fail to say whether a token is live.
func noAnswers() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"400": status(http.StatusBadRequest),
		// A 401 of anything but the endpoint itself, such as a proxy's own page.
		"401":                               status(http.StatusUnauthorized),
		"401 with another scheme":           refuseWith(http.StatusUnauthorized, `Basic realm="proxy", error="invalid_token"`),
		"401 for another reason":            refuseWith(http.StatusUnauthorized, `Bearer error="invalid_request"`),
		"401 about a proof":                 refuseWith(http.StatusUnauthorized, `DPoP error="invalid_dpop_proof", algs="ES256"`),
		"401 that wants a nonce":            refuseWith(http.StatusUnauthorized, `DPoP error="use_dpop_nonce"`),
		"401 with a challenge nobody reads": refuseWith(http.StatusUnauthorized, `Bearer error="invalid_token`),
		"403":                               status(http.StatusForbidden),
		"404":                               status(http.StatusNotFound),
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

	st.set(ended)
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

// Issuers word their refusal in more than one way.
func TestLiveEndIsReadFromTheChallenge(t *testing.T) {
	for _, challenge := range []string{
		`Bearer error="invalid_token"`,
		`Bearer realm="acme"`,
		`bearer realm="acme", error="invalid_token"`,
		`DPoP error="invalid_token", error_description="over", algs="ES256 RS256"`,
		`Basic realm="proxy", Bearer error="invalid_token"`,
	} {
		t.Run(challenge, func(t *testing.T) {
			st := newLiveStack(t)
			token := st.verified(t, "user-1", 0)
			st.set(refuseWith(http.StatusUnauthorized, challenge))
			told := 0
			err := st.checker.Check(t.Context(), token, "user-1", func() { told++ })
			if !errors.Is(err, ErrInvalidToken) || told != 1 {
				t.Errorf("%v, told of the end %d times, want an ended token and 1", err, told)
			}
		})
	}
}

// Around a token's own expiry the issuer's refusal says that it expired, not
// that the sign-in ended: the next token of the same sign-in is as good as ever.
func TestLiveExpiredTokenIsNotAnEnd(t *testing.T) {
	for name, tc := range map[string]struct {
		left time.Duration
		want VerifyReason
	}{
		"past its expiry":              {-10 * time.Second, ReasonExpired},
		"at its expiry":                {0, ReasonExpired},
		"the issuer's clock is ahead":  {verifyLeeway, ReasonExpired},
		"with time left on both sides": {verifyLeeway + time.Second, ReasonEnded},
	} {
		t.Run(name, func(t *testing.T) {
			st := newLiveStack(t)
			token := st.verified(t, "user-1", 0)
			if err := st.check(t, token); err != nil {
				t.Fatalf("a live token: %v", err)
			}
			exp := readClaims(token).ExpiresAt.Time
			st.wait(exp.Sub(st.clock()) - tc.left)
			st.set(ended)
			told := 0
			check := func() error { return st.checker.Check(t.Context(), token, "user-1", func() { told++ }) }
			var refusal *VerifyError
			if err := check(); !errors.As(err, &refusal) || refusal.Reason != tc.want {
				t.Fatalf("%v, want a token refused as %s", err, tc.want)
			}
			if want := map[VerifyReason]int{ReasonExpired: 0, ReasonEnded: 1}[tc.want]; told != want {
				t.Errorf("told of the end %d times, want %d", told, want)
			}
			// An issuer that then fails does not bring it back.
			st.set(status(http.StatusServiceUnavailable))
			st.wait(LiveCheckInterval)
			if err := check(); !errors.As(err, &refusal) || refusal.Reason != tc.want {
				t.Errorf("with the issuer down: %v, want %s", err, tc.want)
			}
		})
	}
}

// Verification allows for clocks that differ, so a token just past its expiry is
// fine while its issuer says so.
func TestLiveTokenPastItsExpiryIsStillAsked(t *testing.T) {
	st := newLiveStack(t)
	token := st.verified(t, "user-1", 0)
	st.wait(readClaims(token).ExpiresAt.Sub(st.clock()) + 10*time.Second)
	if err := st.check(t, token); err != nil {
		t.Errorf("a token its issuer still accepts: %v", err)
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

	st.set(ended)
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

// scoped is a verified token of subject that names its scopes, issued at iat.
func (st *liveStack) scoped(t *testing.T, subject, scope string, iat time.Time) string {
	t.Helper()
	claims := jwt.MapClaims{"iss": st.iss.srv.URL, "sub": subject, "exp": time.Now().Add(10 * time.Hour).Unix()}
	if scope != "" {
		claims["scope"] = scope
	}
	if !iat.IsZero() {
		claims["iat"] = iat.Unix()
	}
	return signWithRealmKey(t, st.iss, "kid-1", claims)
}

// A client that does not count its tries would sign in for ever at an issuer
// that refuses the next token too. The person is sent once, then told to wait.
func TestLiveMissingScopeSendsAPersonToSignInOnce(t *testing.T) {
	st := newLiveStack(t)
	st.verified(t, "user-1", 0) // which finds the endpoint
	st.set(refuse(needsScope))
	check := func(what, token, subject string, want error) {
		t.Helper()
		err := st.checker.Check(t.Context(), token, subject, func() { t.Error("told of an end nobody stated") })
		if !errors.Is(err, want) || errors.Is(err, ErrNeedsOpenID) != errors.Is(want, ErrNeedsOpenID) || errors.Is(err, ErrInvalidToken) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
	start := st.clock()
	first := st.scoped(t, "user-1", "", start.Add(-time.Hour))
	otherTool := st.scoped(t, "user-1", "tools", start.Add(-2*time.Hour))
	otherPerson := st.scoped(t, "user-2", "", start.Add(time.Minute))

	check("the first token", first, "user-1", ErrNeedsOpenID)
	st.wait(20 * time.Second)
	second := st.scoped(t, "user-1", "", st.clock())
	unsigned := st.scoped(t, "user-1", "", time.Time{})
	check("the token of the next sign-in", second, "user-1", ErrLiveUnknown)
	check("one that does not say when it was issued", unsigned, "user-1", ErrLiveUnknown)
	check("a token from before, such as another tool's", otherTool, "user-1", ErrNeedsOpenID)
	check("another person's", otherPerson, "user-2", ErrNeedsOpenID)

	// Both keep their answer for as long as the first try is remembered.
	for at := 20 * time.Second; at+LiveCheckInterval < stepUpMemory; at += LiveCheckInterval {
		st.wait(LiveCheckInterval)
		check("the first token again", first, "user-1", ErrNeedsOpenID)
		check("the next one again", second, "user-1", ErrLiveUnknown)
	}
	// Then the person is asked once more.
	st.wait(LiveCheckInterval)
	check("the next one, later", second, "user-1", ErrNeedsOpenID)
	st.wait(20 * time.Second)
	check("the token after it", st.scoped(t, "user-1", "", st.clock()), "user-1", ErrLiveUnknown)

	// A token that has what the issuer needs is served whatever came before it.
	st.set(answerFor("user-1"))
	check("a token its issuer confirms", st.scoped(t, "user-1", "openid", st.clock()), "user-1", nil)
}

// Once the new sign-in works, the person is no longer in the middle of one. The
// next tool they connect gets the challenge it needs, not a call to wait.
func TestLiveConfirmedSignInAsksTheNextToolToo(t *testing.T) {
	st := newLiveStack(t)
	st.verified(t, "user-1", 0) // which finds the endpoint
	check := func(what, token string, want error) {
		t.Helper()
		if err := st.check(t, token); !errors.Is(err, want) || errors.Is(err, ErrNeedsOpenID) != errors.Is(want, ErrNeedsOpenID) {
			t.Errorf("%s: %v, want %v", what, err, want)
		}
	}
	older := st.scoped(t, "user-1", "openid", st.clock().Add(-time.Hour))

	st.set(refuse(needsScope))
	check("the first tool", st.scoped(t, "user-1", "", st.clock().Add(-time.Minute)), ErrNeedsOpenID)
	st.wait(20 * time.Second)
	st.set(answerFor("user-1"))
	check("a tool that signed in before", older, nil)
	st.set(refuse(needsScope))
	check("a tool connected while the first signs in again", st.scoped(t, "user-1", "", st.clock()), ErrLiveUnknown)

	st.wait(stepUpMemory)
	check("the first tool, later", st.scoped(t, "user-1", "a", st.clock().Add(-time.Minute)), ErrNeedsOpenID)
	st.wait(20 * time.Second)
	st.set(answerFor("user-1"))
	check("its new sign-in", st.scoped(t, "user-1", "openid", st.clock()), nil)
	st.wait(20 * time.Second)
	st.set(refuse(needsScope))
	check("a second tool", st.scoped(t, "user-1", "b", st.clock()), ErrNeedsOpenID)
	st.wait(20 * time.Second)
	check("the second tool's new sign-in, refused too", st.scoped(t, "user-1", "b", st.clock()), ErrLiveUnknown)
}

// A tool whose every token is refused stays told to wait, however often a good
// tool of the same person gets a new token meanwhile.
func TestLiveGoodToolDoesNotSendABadOneRoundAgain(t *testing.T) {
	st := newLiveStack(t)
	st.verified(t, "user-1", 0) // which finds the endpoint
	asked := 0
	for range int(stepUpMemory / LiveCheckInterval) {
		st.set(refuse(needsScope))
		if errors.Is(st.check(t, st.scoped(t, "user-1", "", st.clock())), ErrNeedsOpenID) {
			asked++
		}
		st.wait(20 * time.Second)
		if errors.Is(st.check(t, st.scoped(t, "user-1", "", st.clock())), ErrNeedsOpenID) {
			asked++
		}
		st.wait(20 * time.Second)
		st.set(answerFor("user-1"))
		if err := st.check(t, st.scoped(t, "user-1", "openid", st.clock())); err != nil {
			t.Fatalf("the good tool: %v", err)
		}
		st.wait(20 * time.Second)
	}
	if asked != 1 {
		t.Errorf("sent to sign in %d times, want 1", asked)
	}
}

func TestLiveStepUpMemoryIsBounded(t *testing.T) {
	st := newLiveStack(t)
	person := func(n int) (key [32]byte) {
		binary.BigEndian.PutUint64(key[:], uint64(n))
		return key
	}
	for n := range maxLiveTokens + 100 {
		st.checker.askedToStepUp(person(n), person(n), time.Time{}, st.clock())
		st.wait(time.Millisecond)
	}
	if got := len(st.checker.stepUps); got != maxLiveTokens {
		t.Fatalf("%d people held, want %d", got, maxLiveTokens)
	}
	st.wait(stepUpMemory)
	st.checker.askedToStepUp(person(-1), person(-1), time.Time{}, st.clock())
	if got := len(st.checker.stepUps); got != 1 {
		t.Errorf("%d people held after the others lapsed, want 1", got)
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
		st.set(ended)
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

// metadata makes the issuer publish two documents: the OpenID one, answered by
// openID, and the RFC 8414 one, which names no userinfo endpoint. It returns how
// often the first was asked for.
func (st *liveStack) metadata(openID http.HandlerFunc) *atomic.Int64 {
	next := st.iss.srv.Config.Handler
	var reads atomic.Int64
	st.iss.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			reads.Add(1)
			openID(w, r)
		case "/.well-known/oauth-authorization-server":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer": st.iss.srv.URL, "jwks_uri": st.iss.srv.URL + "/protocol/openid-connect/certs",
			})
		default:
			next.ServeHTTP(w, r)
		}
	})
	return &reads
}

func (st *liveStack) openIDDocument(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer": st.iss.srv.URL, "jwks_uri": st.iss.srv.URL + "/protocol/openid-connect/certs",
		"userinfo_endpoint": st.iss.srv.URL + "/userinfo",
	})
}

// One failed read of the OpenID document leaves a document that names no
// userinfo endpoint. That must not turn the check off until a restart.
func TestLiveReadsTheMetadataAgainWhileItNamesNoEndpoint(t *testing.T) {
	st := newLiveStack(t)
	var up atomic.Bool
	reads := st.metadata(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			status(http.StatusBadGateway)(w, r)
			return
		}
		st.openIDDocument(w, r)
	})
	st.set(ended)
	token := st.verified(t, "user-1", 0)

	for range 50 { // within a minute
		if err := st.check(t, token); err != nil {
			t.Fatalf("while no endpoint is known: %v", err)
		}
		st.wait(time.Second)
	}
	if got := reads.Load(); got != 1 {
		t.Errorf("the document was read %d times in a minute, want 1", got)
	}
	st.wait(LiveCheckInterval)
	if err := st.check(t, token); err != nil || reads.Load() != 2 {
		t.Errorf("a read that failed again: %v after %d reads, want none and 2", err, reads.Load())
	}

	up.Store(true)
	st.wait(LiveCheckInterval)
	if err := st.check(t, token); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("once the document can be read: %v, want an ended token", err)
	}
	for range 3 {
		st.wait(LiveCheckInterval)
		_ = st.check(t, token)
	}
	if got := reads.Load(); got != 3 {
		t.Errorf("the document was read %d times, want 3: an endpoint that is known needs no more", got)
	}
	if len(st.logs) != 2 || !strings.Contains(st.logs[0], "no userinfo endpoint") || !strings.Contains(st.logs[1], "are checked") {
		t.Errorf("logs = %q, want one line when the check is off and one when it is on", st.logs)
	}
}

// An issuer that names a wrong address can put it right. That must not need a
// restart here.
func TestLiveReadsTheMetadataAgainWhileTheEndpointIsNoUse(t *testing.T) {
	for what, address := range map[string]string{
		"on another origin":  "https://elsewhere.example/userinfo",
		"which is not there": "/moved",
	} {
		t.Run(what, func(t *testing.T) {
			st := newLiveStack(t)
			if strings.HasPrefix(address, "/") {
				address = st.iss.srv.URL + address
			}
			var right atomic.Bool
			reads := st.metadata(func(w http.ResponseWriter, r *http.Request) {
				if right.Load() {
					st.openIDDocument(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"issuer": st.iss.srv.URL, "jwks_uri": st.iss.srv.URL + "/protocol/openid-connect/certs",
					"userinfo_endpoint": address,
				})
			})
			token := st.verified(t, "user-1", 0)
			for range 50 { // within a minute
				if err := st.check(t, token); !errors.Is(err, ErrLiveUnknown) {
					t.Fatalf("an endpoint %s: %v, want %v", what, err, ErrLiveUnknown)
				}
				st.wait(time.Second)
			}
			if got := reads.Load(); got != 1 {
				t.Errorf("the document was read %d times in a minute, want 1", got)
			}
			st.wait(LiveCheckInterval)
			if err := st.check(t, token); !errors.Is(err, ErrLiveUnknown) || reads.Load() != 2 {
				t.Errorf("while it names the same one: %v after %d reads, want %v and 2", err, reads.Load(), ErrLiveUnknown)
			}

			right.Store(true)
			st.wait(LiveCheckInterval)
			if err := st.check(t, token); err != nil {
				t.Errorf("once the issuer names the right one: %v", err)
			}
			for range 3 {
				st.wait(LiveCheckInterval)
				_ = st.check(t, token)
			}
			if got := reads.Load(); got != 3 {
				t.Errorf("the document was read %d times, want 3: an endpoint that answers needs no more", got)
			}
		})
	}
}

// An issuer in trouble may fail to serve its metadata along with its endpoint.
// Forgetting the endpoint then would turn the check off.
func TestLiveShortFailureKeepsTheEndpoint(t *testing.T) {
	st := newLiveStack(t)
	var down atomic.Bool
	reads := st.metadata(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			status(http.StatusBadGateway)(w, r)
			return
		}
		st.openIDDocument(w, r)
	})
	token := st.verified(t, "user-1", 0)
	if err := st.check(t, token); err != nil {
		t.Fatal(err)
	}
	down.Store(true)
	st.set(status(http.StatusBadGateway))
	for passed := LiveCheckInterval; passed < 2*liveGrace; passed += LiveCheckInterval {
		st.wait(LiveCheckInterval)
		var want error
		if passed >= liveGrace {
			want = ErrLiveUnknown
		}
		if err := st.check(t, token); !errors.Is(err, want) {
			t.Errorf("%s into the failure: %v, want %v", passed, err, want)
		}
	}
	if reads.Load() < 2 {
		t.Error("the document was not read again, so this shows nothing")
	}
	st.set(ended)
	st.wait(LiveCheckInterval)
	if err := st.check(t, token); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("once the endpoint answers again: %v, want an ended token", err)
	}
}

// waitFor fails the test when nothing comes through ch.
func waitFor[T any](t *testing.T, what string, ch <-chan T) (got T) {
	t.Helper()
	select {
	case got = <-ch:
	case <-time.After(20 * time.Second):
		t.Fatalf("%s never came", what)
	}
	return got
}

// A read in the request path is bounded like a check, and holds one call only.
func TestLiveMetadataThatHangsHoldsOneCallBriefly(t *testing.T) {
	st := newLiveStack(t)
	var slow atomic.Bool
	arrived, release := make(chan struct{}, 4), make(chan struct{})
	st.metadata(func(w http.ResponseWriter, r *http.Request) {
		if slow.Load() {
			arrived <- struct{}{}
			select {
			case <-release:
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}
		w.WriteHeader(http.StatusBadGateway)
	})
	token := st.verified(t, "user-1", 0)
	slow.Store(true)

	st.wait(2 * LiveCheckInterval)
	first := make(chan error, 1)
	go func() { first <- st.checker.Check(context.Background(), token, "user-1", nil) }()
	waitFor(t, "a second read", arrived)
	if err := st.check(t, token); err != nil {
		t.Errorf("a call during the read: %v", err)
	}
	select {
	case err := <-first:
		t.Errorf("the read was over (%v), so this shows nothing about the call beside it", err)
	default:
	}
	release <- struct{}{}
	if err := waitFor(t, "the end of the read", first); err != nil {
		t.Errorf("the call that read: %v", err)
	}

	st.impatient(true)
	st.wait(LiveCheckInterval)
	start := time.Now()
	if err := st.check(t, token); err != nil {
		t.Errorf("a read that hangs: %v", err)
	}
	waitFor(t, "a third read", arrived)
	// Less than the 3 seconds the HTTP client allows by itself.
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("a read that hangs held the call for %s", took)
	}
}

// The keys are read again every few minutes. That must not lose the endpoint a
// second look at the metadata has found meanwhile.
func TestLiveKeyRefreshKeepsTheEndpoint(t *testing.T) {
	st := newLiveStack(t)
	var up atomic.Bool
	st.metadata(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			status(http.StatusBadGateway)(w, r)
			return
		}
		st.openIDDocument(w, r)
	})
	next := st.iss.srv.Config.Handler
	var hold atomic.Bool
	arrived, release := make(chan struct{}), make(chan struct{})
	st.iss.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hold.Load() && strings.HasSuffix(r.URL.Path, "/certs") {
			close(arrived)
			<-release
		}
		next.ServeHTTP(w, r)
	})
	token := st.verified(t, "user-1", 0)
	up.Store(true)
	hold.Store(true)
	st.v.mu.Lock()
	st.v.clock = func() time.Time { return time.Now().Add(maxKeySetAge) }
	st.v.mu.Unlock()
	refreshed := make(chan error, 1)
	go func() {
		_, err := st.v.Verify(context.Background(), token)
		refreshed <- err
	}()
	waitFor(t, "the refresh", arrived)
	st.wait(2 * LiveCheckInterval)
	st.set(ended)
	if err := st.check(t, token); !errors.Is(err, ErrInvalidToken) {
		t.Errorf("during the refresh: %v, want an ended token", err)
	}
	close(release)
	if err := waitFor(t, "the end of the refresh", refreshed); err != nil {
		t.Fatal(err)
	}
	if got, err := st.v.userinfoEndpoint(t.Context(), time.Time{}, time.Second, false); got == "" || err != nil {
		t.Error("the refresh of the keys lost the userinfo endpoint")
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
			ended(w, r)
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
	st.set(ended)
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
