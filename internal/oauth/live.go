package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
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
	// check, and the grace of that token.
	maxLiveTokens = 4096
)

// LiveChecker asks an issuer's userinfo endpoint whether the tokens it issued
// are still live. A signature and an expiry say what was true when the token
// was issued; only the issuer knows that the sign-in has ended since.
//
// Only a 401 means a token has ended. Everything else that is not a yes says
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
	// group makes calls that arrive together share one check.
	group singleflight.Group
	// noEndpoint logs once that the issuer has no userinfo endpoint.
	noEndpoint sync.Once
}

// liveEntry is what the issuer last said about one token.
type liveEntry struct {
	// asked is when the last check was sent.
	asked time.Time
	// yes is when the last check that found the token live was sent. Zero when
	// none did, and once the token has ended.
	yes   time.Time
	ended bool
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
// has ended, ErrNeedsOpenID when the issuer does not say for want of that scope,
// and ErrLiveUnknown when it does not say for any other reason. raw must have
// been verified, and subject is its subject. onEnd, when set, runs once when the
// token is found to have ended.
//
// A nil checker asks nobody, and neither does one whose issuer names no userinfo
// endpoint.
func (c *LiveChecker) Check(ctx context.Context, raw, subject string, onEnd func()) error {
	if c == nil {
		return nil
	}
	address, err := userinfoAddress(c.verifier.issuer, c.verifier.userinfoEndpoint())
	if err != nil {
		return fmt.Errorf("%w: %w", ErrLiveUnknown, err)
	}
	if address == "" {
		c.noEndpoint.Do(func() {
			c.log("live token check: issuer %s names no userinfo endpoint, so its tokens are not checked", c.verifier.issuer)
		})
		return nil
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
	case e.ended:
		return rejected(ReasonEnded, "the token issuer no longer accepts this token")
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
		c.evictLocked(asked)
	}
	ends := answer == liveEnded && !e.ended
	switch answer {
	case liveYes:
		e.yes, e.ended, e.needsOpenID = asked, false, false
	case liveEnded:
		e.yes, e.ended = time.Time{}, true
	case liveNeedsOpenID:
		e.needsOpenID = true
	}
	e.asked, e.detail = asked, detail
	c.entries[key] = e
	return ends
}

// evictLocked drops the entries whose last yes no longer counts, and if that is
// not enough, the ones asked about longest ago.
func (c *LiveChecker) evictLocked(now time.Time) {
	for k, e := range c.entries {
		if now.Sub(e.asked) >= liveGrace {
			delete(c.entries, k)
		}
	}
	for len(c.entries) >= maxLiveTokens {
		var oldest [sha256.Size]byte
		var asked time.Time
		for k, e := range c.entries {
			if asked.IsZero() || e.asked.Before(asked) {
				oldest, asked = k, e.asked
			}
		}
		delete(c.entries, oldest)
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

// asksForScope reports whether a 403 is the endpoint's own refusal of a token
// for want of a scope (RFC 6750 section 3.1). A firewall or a proxy in front of
// it sends no such challenge.
func asksForScope(h http.Header) bool {
	challenges, err := oauthex.ParseWWWAuthenticate(h.Values("WWW-Authenticate"))
	return err == nil && slices.ContainsFunc(challenges, func(c oauthex.Challenge) bool {
		return c.Scheme == "bearer" && c.Params["error"] == "insufficient_scope"
	})
}

// namesOpenID reports whether a verified token says it was granted openid.
// Signing in again for a scope it has would only end the same way, over and over.
func namesOpenID(raw string) bool {
	var claims realmClaims
	_, _, err := jwt.NewParser().ParseUnverified(raw, &claims)
	return err == nil && claims.Scope != nil && slices.Contains(strings.Fields(*claims.Scope), "openid")
}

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
