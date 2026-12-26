package oauth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/oauthex"
	"golang.org/x/sync/singleflight"

	"github.com/sky-cloak/skycloak-mcp/internal/grant"
)

// ErrLiveUnknown means the issuer did not say whether a token is still live and
// no recent answer covers for it. It is never a reason to sign in again: the
// token may be perfectly good.
var ErrLiveUnknown = errors.New("the token issuer did not confirm that this sign-in is still active")

// ErrNeedsOpenID means the issuer will not say whether a token is still live
// because the token was granted without the openid scope. Signing in again with
// that scope helps.
var ErrNeedsOpenID = errors.New("the token issuer needs the openid scope to confirm that this sign-in is still active")

const (
	// LiveCheckInterval is how long one answer about a token is used, whatever
	// the answer was, so an issuer is asked about a token once per interval.
	LiveCheckInterval = time.Minute
	// liveGrace is how long the last yes covers for an issuer that stops
	// answering.
	liveGrace = 5 * time.Minute
	// liveTimeout bounds one check, which sits in the request path.
	liveTimeout = time.Second
	// maxLiveTokens bounds the answers held. Dropping one early costs one more
	// check, and the grace of that token. It bounds the people held in stepUps too.
	maxLiveTokens = 4096
	// stepUpMemory is how long a person who was asked to sign in again with openid
	// is not asked once more.
	stepUpMemory = 10 * time.Minute
)

// LiveChecker asks an issuer's userinfo endpoint whether the tokens it issued
// are still live. A signature and an expiry say what was true when the token
// was issued; only the issuer knows that the sign-in has ended since.
//
// Only the endpoint's own 401 means a token has ended, and near the token's own
// expiry it means no more than that. Everything else that is not a yes says
// nothing about the sign-in, so the last yes keeps counting for a while. An
// endpoint that asks for a scope the token lacks is one of those, told apart
// because the caller can do something about it.
//
// Answers are kept by the SHA-256 of the whole token, so no answer reaches
// another token, even of the same person, and no token can be read back.
type LiveChecker struct {
	verifier *Verifier
	hc       *http.Client
	logf     func(format string, args ...any)
	clock    func() time.Time
	// timeout is liveTimeout, except in tests.
	timeout time.Duration

	mu      sync.Mutex
	entries map[[sha256.Size]byte]liveEntry
	// stepUps holds, by the digest of a subject, who was asked to sign in again
	// with openid.
	stepUps map[[sha256.Size]byte]stepUp
	// group makes calls that arrive together share one check.
	group singleflight.Group
	// unchecked is true once it was logged that the issuer names no userinfo
	// endpoint, until it names one.
	unchecked atomic.Bool
	// silent is true while the endpoint's last answer said nothing about a token.
	silent atomic.Bool
}

// stepUp is one request to sign in again with openid.
type stepUp struct {
	// token is the digest of the token it answered.
	token [sha256.Size]byte
	at    time.Time
	// failed is true once a token issued since was refused for a scope as well.
	failed bool
}

// answeredBy reports whether a token issued at that time may be what came of the
// request. One that does not say when it was issued may be.
func (s stepUp) answeredBy(issued time.Time) bool {
	return issued.IsZero() || issued.Add(verifyLeeway).After(s.at)
}

// liveEntry is what the issuer last said about one token.
type liveEntry struct {
	// asked is when the last check was sent.
	asked time.Time
	// yes is when the last check that found the token live was sent. Zero when
	// none did, and once the token has ended.
	yes time.Time
	// over is why the issuer no longer accepts the token, empty while it does.
	over VerifyReason
	// needsOpenID is true once the endpoint refused the token for want of a
	// scope. A token never gains one, so only a yes clears it.
	needsOpenID bool
	// detail is why the last check gave no answer.
	detail string
}

type liveAnswer int

const (
	liveUnknown liveAnswer = iota
	liveYes
	liveEnded
	liveExpired
	liveNeedsOpenID
)

// NewLiveChecker returns a checker of the tokens v verifies. transport may be nil.
func NewLiveChecker(v *Verifier, transport http.RoundTripper) *LiveChecker {
	return &LiveChecker{
		verifier: v,
		hc: &http.Client{
			Transport: transport,
			// A redirect would carry the token to an address nobody checked.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		clock:   time.Now,
		timeout: liveTimeout,
		entries: map[[sha256.Size]byte]liveEntry{},
		stepUps: map[[sha256.Size]byte]stepUp{},
	}
}

// SetClock replaces the clock. It is meant for tests.
func (c *LiveChecker) SetClock(clock func() time.Time) { c.clock = clock }

// SetLogger sets where checks that got no answer are logged. Nothing it is
// given is a credential.
func (c *LiveChecker) SetLogger(logf func(format string, args ...any)) { c.logf = logf }

func (c *LiveChecker) log(format string, args ...any) {
	if c.logf != nil {
		c.logf(format, args...)
	}
}

// Check returns nil when raw is live, an ErrInvalidToken when its issuer says it
// has ended or expired, ErrNeedsOpenID when the issuer does not say for want of
// that scope, and ErrLiveUnknown when it does not say for any other reason. raw
// must have been verified, and subject is its subject. onEnd, when set, runs once
// when the token is found to have ended, and not when it only expired.
//
// A nil checker asks nobody, and neither does one whose issuer names no userinfo
// endpoint. While it names none, or one that is no use, its metadata is looked at
// again every LiveCheckInterval.
func (c *LiveChecker) Check(ctx context.Context, raw, subject string, onEnd func()) error {
	if c == nil {
		return nil
	}
	address, err := c.verifier.userinfoEndpoint(ctx, c.clock(), c.timeout, c.silent.Load())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLiveUnknown, err)
	}
	if address == "" {
		if !c.unchecked.Swap(true) {
			c.log("live token check: issuer %s names no userinfo endpoint, so its tokens are not checked", c.verifier.issuer)
		}
		return nil
	}
	if c.unchecked.CompareAndSwap(true, false) {
		c.log("live token check: issuer %s now names a userinfo endpoint, so its tokens are checked", c.verifier.issuer)
	}

	key := sha256.Sum256([]byte(raw))
	if e, ok := c.recent(key); ok {
		return c.verdict(e)
	}
	flight := c.group.DoChan(string(key[:]), func() (any, error) {
		// A call that queued behind a check takes its answer.
		if _, ok := c.recent(key); ok {
			return nil, nil
		}
		asked := c.clock()
		// Detached: the answer serves every call waiting on it.
		answer, detail := c.ask(context.WithoutCancel(ctx), address, raw, subject)
		c.silent.Store(answer == liveUnknown)
		person := sha256.Sum256([]byte(subject))
		switch {
		case answer == liveYes:
			c.steppedUp(person, issuedAt(raw))
		case answer == liveNeedsOpenID && c.askedToStepUp(person, key, issuedAt(raw), asked):
			answer, detail = liveUnknown, "the endpoint refused the token of a new sign-in for want of a scope too"
		}
		if answer == liveUnknown || answer == liveNeedsOpenID {
			c.log("live token check: no answer: grant=%q err=%q", grant.Label(raw), detail)
		}
		if c.record(key, asked, answer, detail) && onEnd != nil {
			onEnd()
		}
		return nil, nil
	})
	select {
	case <-flight:
	case <-ctx.Done():
		// Out of time or gone: what is held already decides.
	}
	c.mu.Lock()
	e, ok := c.entries[key]
	c.mu.Unlock()
	if !ok {
		return ErrLiveUnknown
	}
	return c.verdict(e)
}

// recent is the entry of key while its answer may still be used.
func (c *LiveChecker) recent(key [sha256.Size]byte) (liveEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[key]
	return e, ok && c.clock().Sub(e.asked) < LiveCheckInterval
}

func (c *LiveChecker) verdict(e liveEntry) error {
	switch {
	case e.over != "":
		return rejected(e.over, "the token issuer no longer accepts this token")
	case !e.yes.IsZero() && c.clock().Sub(e.yes) < liveGrace:
		return nil
	case e.needsOpenID:
		return ErrNeedsOpenID
	default:
		return fmt.Errorf("%w: %s", ErrLiveUnknown, e.detail)
	}
}

// record keeps an answer and reports whether it is the one that ended the token.
func (c *LiveChecker) record(key [sha256.Size]byte, asked time.Time, answer liveAnswer, detail string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, known := c.entries[key]
	if !known {
		makeRoom(c.entries, asked, liveGrace, func(e liveEntry) time.Time { return e.asked })
	}
	ends := answer == liveEnded && e.over != ReasonEnded
	switch answer {
	case liveYes:
		e.yes, e.over, e.needsOpenID = asked, "", false
	case liveEnded:
		e.yes, e.over = time.Time{}, ReasonEnded
	case liveExpired:
		e.over = cmp.Or(e.over, ReasonExpired)
	case liveNeedsOpenID:
		e.needsOpenID = true
	}
	e.asked, e.detail = asked, detail
	c.entries[key] = e
	return ends
}

// askedToStepUp reports whether person was asked to sign in again a short while
// ago and token is what came of it: asking once more would only go round in
// circles. If not, they are asked now. A token issued before they were asked is
// not what came of it, but another tool's.
func (c *LiveChecker) askedToStepUp(person, token [sha256.Size]byte, issued, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	last, ok := c.stepUps[person]
	if ok && now.Sub(last.at) < stepUpMemory {
		if token == last.token || !last.answeredBy(issued) {
			return false
		}
		last.failed = true
		c.stepUps[person] = last
		return true
	}
	makeRoom(c.stepUps, now, stepUpMemory, func(s stepUp) time.Time { return s.at })
	c.stepUps[person] = stepUp{token: token, at: now}
	return false
}

// steppedUp forgets that person was asked to sign in again once a token issued
// since is live, so that the next tool they connect is asked for what it needs.
// Not after a new sign-in has failed as well: a good tool that gets new tokens
// would then send a bad one round in circles.
func (c *LiveChecker) steppedUp(person [sha256.Size]byte, issued time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if last, ok := c.stepUps[person]; ok && !last.failed && !issued.IsZero() && last.answeredBy(issued) {
		delete(c.stepUps, person)
	}
}

// makeRoom drops the entries that are as old as keep, and if that is not enough,
// the oldest ones.
func makeRoom[E any](held map[[sha256.Size]byte]E, now time.Time, keep time.Duration, at func(E) time.Time) {
	maps.DeleteFunc(held, func(_ [sha256.Size]byte, e E) bool { return now.Sub(at(e)) >= keep })
	for len(held) >= maxLiveTokens {
		var oldest [sha256.Size]byte
		var since time.Time
		for k, e := range held {
			if since.IsZero() || at(e).Before(since) {
				oldest, since = k, at(e)
			}
		}
		delete(held, oldest)
	}
}

// ask sends one check. The detail of an unknown answer never holds the token:
// client errors quote the address, never a header.
func (c *LiveChecker) ask(ctx context.Context, address, raw, subject string) (liveAnswer, string) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return liveUnknown, err.Error()
	}
	req.Header.Set("Authorization", "Bearer "+raw)
	req.Header.Set("Accept", "application/json")
	resp, err := c.hc.Do(req)
	if err != nil {
		return liveUnknown, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusUnauthorized:
		switch {
		case !refusesToken(resp.Header):
			return liveUnknown, "status 401 without a challenge about the token"
		case expires(raw, c.clock().Add(verifyLeeway)):
			return liveExpired, ""
		}
		return liveEnded, ""
	case http.StatusOK:
	case http.StatusForbidden:
		if asksForScope(resp.Header) && !namesOpenID(raw) {
			return liveNeedsOpenID, "the endpoint needs a scope the token lacks"
		}
		return liveUnknown, "status 403"
	default:
		return liveUnknown, fmt.Sprintf("status %d", resp.StatusCode)
	}
	var info struct {
		Subject string `json:"sub"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return liveUnknown, "the answer is not the JSON of a userinfo endpoint"
	}
	// OpenID Connect Core 5.3.2: an answer about anyone else must not be used.
	if info.Subject == "" || info.Subject != subject {
		return liveUnknown, "the answer does not name the subject of the token"
	}
	return liveYes, ""
}

// refusesToken reports whether a 401 is the endpoint's own refusal of the token
// (RFC 6750 section 3, RFC 9449 section 7.1). A firewall or a proxy in front of
// it sends no such challenge, and one about a proof or a nonce does not say that
// the sign-in is over.
func refusesToken(h http.Header) bool {
	return challenged(h, func(c oauthex.Challenge) bool {
		reason := c.Params["error"]
		return (c.Scheme == "bearer" || c.Scheme == "dpop") && (reason == "" || reason == "invalid_token")
	})
}

// asksForScope reports whether a 403 is the endpoint's own refusal of a token
// for want of a scope (RFC 6750 section 3.1).
func asksForScope(h http.Header) bool {
	return challenged(h, func(c oauthex.Challenge) bool {
		return c.Scheme == "bearer" && c.Params["error"] == "insufficient_scope"
	})
}

func challenged(h http.Header, by func(oauthex.Challenge) bool) bool {
	challenges, err := oauthex.ParseWWWAuthenticate(h.Values("WWW-Authenticate"))
	return err == nil && slices.ContainsFunc(challenges, by)
}

// readClaims reads the claims of a token that was verified before.
func readClaims(raw string) (claims realmClaims) {
	_, _, _ = jwt.NewParser().ParseUnverified(raw, &claims)
	return claims
}

// expires reports whether raw has expired by at.
func expires(raw string, at time.Time) bool {
	exp := readClaims(raw).ExpiresAt
	return exp != nil && !at.Before(exp.Time)
}

// issuedAt is when raw was issued, zero when it does not say.
func issuedAt(raw string) time.Time {
	if iat := readClaims(raw).IssuedAt; iat != nil {
		return iat.Time
	}
	return time.Time{}
}

// GrantedScopes is the scopes a verified token names, none when it names none.
func GrantedScopes(raw string) []string {
	if scope := readClaims(raw).Scope; scope != nil {
		return strings.Fields(*scope)
	}
	return nil
}

// namesOpenID reports whether a verified token says it was granted openid.
// Signing in again for a scope it has would only end the same way, over and over.
func namesOpenID(raw string) bool { return slices.Contains(GrantedScopes(raw), "openid") }

// userinfoAddress returns the userinfo endpoint an issuer's metadata names, or
// an error when a token must not be sent there. It has to be on the origin of
// the issuer itself, the one address this server was configured to trust, over
// https (plain http only for a loopback host). An issuer that names none gives
// an empty address.
func userinfoAddress(issuer, address string) (string, error) {
	if address == "" {
		return "", nil
	}
	want, err := url.Parse(issuer)
	if err != nil {
		return "", errors.New("the issuer is not an address")
	}
	got, err := url.Parse(address)
	if err != nil || got.Host == "" || got.User != nil {
		return "", errors.New("the issuer's userinfo endpoint is not a usable address")
	}
	if got.Scheme != "https" && (got.Scheme != "http" || !isLoopback(got.Hostname())) {
		return "", errors.New("the issuer's userinfo endpoint is not https")
	}
	if got.Scheme != want.Scheme || !strings.EqualFold(got.Hostname(), want.Hostname()) || portOf(got) != portOf(want) {
		return "", fmt.Errorf("the issuer's userinfo endpoint is on %q, not on the issuer's own host", got.Host)
	}
	return address, nil
}

func portOf(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "http" {
		return "80"
	}
	return "443"
}
