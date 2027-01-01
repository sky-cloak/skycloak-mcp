package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"

	"github.com/sky-cloak/skycloak-mcp/internal/grant"
)

// Sentinel errors so the transport can map a refusal to the right status
// without matching on message text.
var (
	// ErrNotPermitted means the dashboard refused this caller: the token was
	// rejected, or they are not a member of the workspace they asked for.
	ErrNotPermitted = errors.New("not permitted")
	// ErrExchangeFailed means the exchange itself did not complete.
	ErrExchangeFailed = errors.New("session key exchange failed")
	// ErrBadRequest means the dashboard rejected what we asked for, typically a
	// malformed ?workspace= value. That is the caller's request to fix, not
	// their permissions, so it must not be reported as a refusal.
	ErrBadRequest = errors.New("invalid request")
)

// OIDCScopes are the scopes a Skycloak sign-in has to be granted, whichever
// flow obtains the token. Treat it as read-only.
//
// `openid` is load-bearing, not cosmetic: exchanging a token for a session key
// makes the dashboard call Keycloak's userinfo endpoint, and Keycloak answers
// 403 there for any token whose grant lacks it. Such a token still verifies and
// still passes introspection, so the omission looks like a permissions problem
// rather than a missing scope. `profile` and `email` carry the identity that
// same validation reads.
var OIDCScopes = []string{"openid", "profile", "email"}

// ScopeSides is the scope a broker sign-in asks for so the token carries the
// `sides` claim.
const ScopeSides = "sides"

const (
	// refreshSkew mints a replacement before the current key lapses, so a tool
	// call started just under the wire does not 401 halfway through.
	refreshSkew = 5 * time.Minute
	// exchangeTimeout bounds the whole dashboard call, which sits in the request
	// path and must answer inside a client's short initialize probe. There is no
	// retry inside the request.
	exchangeTimeout = 3 * time.Second
	// maxSessions bounds the cache. Entries are small, but the map is keyed by
	// something a caller influences, so it needs a ceiling.
	maxSessions = 512
)

// WorkspaceChoice is one of the workspaces a caller could have meant.
type WorkspaceChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// AmbiguousWorkspaceError is returned when the caller belongs to several
// workspaces and named none. It carries the choices so the transport can tell
// the user which ones exist and how to pick.
type AmbiguousWorkspaceError struct {
	Choices []WorkspaceChoice
}

func (e *AmbiguousWorkspaceError) Error() string {
	names := make([]string, 0, len(e.Choices))
	for _, c := range e.Choices {
		names = append(names, fmt.Sprintf("%s (%s)", c.Name, c.ID))
	}
	return "you belong to more than one Skycloak workspace, so this session has no default: " +
		"reconnect with `?workspace=<id>` on the server URL. Available: " + strings.Join(names, ", ")
}

// Session is a minted, workspace-scoped Skycloak API key and what it may do.
type Session struct {
	APIKey      string
	WorkspaceID string
	// WorkspaceName and PickReason are empty when the dashboard is older than
	// the fields and does not report them.
	WorkspaceName string
	PickReason    string
	ExpiresAt     time.Time
	Scopes        []string
	// owner digests the subject and grant the key was minted for: see Forget.
	owner string
}

// Exchanger swaps a verified Keycloak access token for a short-lived Skycloak
// API key, and remembers the result until it is nearly spent.
//
// The cache is keyed by a digest of the token's subject, the requested
// workspace, its workspaces claim and its grant_id when it has them, never by
// the token or the key: two tokens of one grant are the same session, a reconnect (a new grant)
// never reuses the key of the grant it replaced, and nothing secret is used as a
// map key. Tokens with no grant_id share one session per (user, workspace).
//
// A cached session also freezes the caller's scopes, so a role changed mid-key
// is only picked up at the next refresh. Exchanging sooner to catch that would
// cost more than it buys: every exchange creates another key, and the keys a
// person can hold for a workspace are limited. An empty grant is the exception,
// and is never cached.
type Exchanger struct {
	dashboardURL string
	hc           *http.Client
	// timeout bounds one exchange call; exchangeTimeout unless changed.
	timeout time.Duration

	mu       sync.Mutex
	sessions map[string]*Session
	// minting is the exchanges now running: see Forget.
	minting grant.Minting
	clock   func() time.Time
	// mint coalesces concurrent misses for the same session, so a burst of
	// requests creates one key rather than one each.
	mint singleflight.Group
	// renewals coalesces the replacements of one refused key: see Renew.
	renewals singleflight.Group
}

// NewExchanger returns an Exchanger against the given dashboard base URL.
// hc may be nil.
func NewExchanger(dashboardURL string, hc *http.Client) *Exchanger {
	if hc == nil {
		hc = &http.Client{Timeout: exchangeTimeout}
	}
	return &Exchanger{
		dashboardURL: strings.TrimRight(dashboardURL, "/"),
		hc:           hc,
		timeout:      exchangeTimeout,
		sessions:     map[string]*Session{},
		minting:      grant.Minting{},
		clock:        time.Now,
	}
}

// SetTimeout changes the limit on one exchange call. It is meant for tests.
func (e *Exchanger) SetTimeout(d time.Duration) { e.timeout = d }

// Session returns the API key this caller's MCP session runs on, minting one if
// there is no live key for the (subject, workspace, grant).
func (e *Exchanger) Session(ctx context.Context, token, subject, workspaceID string) (*Session, error) {
	return e.SessionFor(ctx, token, subject, workspaceID, "")
}

// SessionFor is Session for a console token that names a Managed Keycloak
// organization. The organization is sent with the exchange so the session key
// is bound to exactly that organization, and it is part of the cache key so two
// organizations never share a session.
func (e *Exchanger) SessionFor(ctx context.Context, token, subject, workspaceID, organization string) (*Session, error) {
	grantKey := grant.Key(token)
	key := sessionKey(subject, workspaceID, organization, grantKey)

	e.mu.Lock()
	cached, ok := e.sessions[key]
	now := e.clock()
	e.mu.Unlock()
	if ok && now.Before(cached.ExpiresAt.Add(-refreshSkew)) {
		return cached, nil
	}

	result, err, _ := e.mint.Do(key, func() (any, error) {
		// Re-check under the flight: a request that queued behind an in-flight
		// mint should take its result rather than start another.
		e.mu.Lock()
		fresh, ok := e.sessions[key]
		e.mu.Unlock()
		if ok && e.clock().Before(fresh.ExpiresAt.Add(-refreshSkew)) {
			return fresh, nil
		}

		// Detached from the initiating request: its result serves every caller
		// waiting on this flight, so one client hanging up must not fail them
		// all. exchangeTimeout still bounds it.
		// The caller's deadline is kept, so a request that has already spent part
		// of its budget on token verification leaves the exchange only the rest.
		deadline, hasDeadline := ctx.Deadline()
		detached := context.WithoutCancel(ctx)
		if hasDeadline {
			var cancel context.CancelFunc
			detached, cancel = context.WithDeadline(detached, deadline)
			defer cancel()
		}
		owner := sessionKey(subject, "", "", grantKey)
		e.mu.Lock()
		done := e.minting.Start(owner)
		e.mu.Unlock()
		minted, err := e.request(detached, token, workspaceID, organization)
		e.mu.Lock()
		defer e.mu.Unlock()
		keep := done()
		if err != nil {
			// Deliberately not cached: a dashboard blip must not lock the caller
			// out for the rest of the key's lifetime.
			return nil, err
		}
		if !grant.Answers(grant.Pick(token, grant.SideManagedKeycloak), minted.WorkspaceID) {
			return nil, fmt.Errorf("%w: the answer is for another workspace than the one picked at sign-in", ErrExchangeFailed)
		}
		if len(minted.Scopes) == 0 {
			// A grant of nothing is what a user gets between connecting and having
			// their workspace role granted, and the transport refuses on it. Caching
			// it would hold that refusal for the key's whole life, so the admin's
			// grant would not take effect until it lapsed. Re-exchanging costs one
			// dashboard call per request, and only for a caller who cannot use the
			// server yet anyway.
			return minted, nil
		}
		if !keep {
			// The sign-in ended meanwhile. Whoever waits was let in before that.
			return minted, nil
		}
		minted.owner = owner
		e.evictLocked(e.clock())
		e.sessions[key] = minted
		// Also index under the workspace the dashboard actually chose. Asking for
		// no workspace and asking for that same workspace by id are the same
		// session: without this, each spelling would exchange for a key of its
		// own.
		if resolved := sessionKey(subject, minted.WorkspaceID, organization, grantKey); resolved != key {
			e.sessions[resolved] = minted
		}
		return minted, nil
	})
	if err != nil {
		return nil, err
	}
	return result.(*Session), nil
}

// Forget drops every key held for subject under token's grant, whatever
// workspace it is for, and those an exchange is still fetching. Call it when the
// token has ended.
func (e *Exchanger) Forget(token, subject string) {
	owner := sessionKey(subject, "", "", grant.Key(token))
	e.mu.Lock()
	defer e.mu.Unlock()
	e.minting.Forget(owner)
	maps.DeleteFunc(e.sessions, func(_ string, s *Session) bool { return s.owner == owner })
}

// evictLocked drops lapsed entries, and if the cache is still full, the entry
// closest to expiry.
func (e *Exchanger) evictLocked(now time.Time) {
	for k, s := range e.sessions {
		if now.After(s.ExpiresAt) {
			delete(e.sessions, k)
		}
	}
	for len(e.sessions) >= maxSessions {
		var soonestKey string
		var soonest time.Time
		for k, s := range e.sessions {
			if soonestKey == "" || s.ExpiresAt.Before(soonest) {
				soonestKey, soonest = k, s.ExpiresAt
			}
		}
		delete(e.sessions, soonestKey)
	}
}

type sessionKeyResponse struct {
	APIKey        string    `json:"api_key"`
	WorkspaceID   string    `json:"workspace_id"`
	WorkspaceName string    `json:"workspace_name"`
	PickReason    string    `json:"pick_reason"`
	ExpiresAt     time.Time `json:"expires_at"`
	Scopes        []string  `json:"scopes"`
}

func (e *Exchanger) request(ctx context.Context, token, workspaceID, organization string) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, e.timeout)
	defer cancel()

	body := struct {
		WorkspaceID  string `json:"workspace_id,omitempty"`
		Organization string `json:"mk_org,omitempty"`
	}{WorkspaceID: workspaceID, Organization: organization}
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrExchangeFailed, err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.dashboardURL+"/api/mcp/session-key", bytes.NewReader(buf))
	if err != nil {
		return nil, fmt.Errorf("%w: %s", ErrExchangeFailed, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")

	resp, err := e.hc.Do(req)
	if err != nil {
		// http.Client errors quote the request URL but never headers, so the
		// token cannot ride along here.
		return nil, fmt.Errorf("%w: %w", ErrExchangeFailed, err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, exchangeError(resp)
	}

	var out sessionKeyResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, fmt.Errorf("%w: decoding the response: %w", ErrExchangeFailed, err)
	}
	if out.APIKey == "" {
		return nil, fmt.Errorf("%w: the dashboard returned no key", ErrExchangeFailed)
	}
	if out.ExpiresAt.IsZero() {
		return nil, fmt.Errorf("%w: the dashboard returned no expiry", ErrExchangeFailed)
	}
	return &Session{
		APIKey:        out.APIKey,
		WorkspaceID:   out.WorkspaceID,
		WorkspaceName: out.WorkspaceName,
		PickReason:    out.PickReason,
		ExpiresAt:     out.ExpiresAt,
		Scopes:        out.Scopes,
	}, nil
}

// StatusError carries the status the dashboard answered with. Every refusal is
// remapped onto a status of our own, so without this the answer that actually
// caused it is lost.
type StatusError struct {
	Status int
	Err    error
}

func (e *StatusError) Error() string { return e.Err.Error() }
func (e *StatusError) Unwrap() error { return e.Err }

// exchangeError turns a non-200 into something the caller can act on.
func exchangeError(resp *http.Response) error {
	var payload struct {
		Error      string            `json:"error"`
		Workspaces []WorkspaceChoice `json:"workspaces"`
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<10))
	_ = json.Unmarshal(raw, &payload)

	var err error
	switch resp.StatusCode {
	case http.StatusBadRequest:
		if len(payload.Workspaces) > 0 {
			err = &AmbiguousWorkspaceError{Choices: payload.Workspaces}
		} else {
			err = fmt.Errorf("%w: %s", ErrBadRequest, message(payload.Error, "the dashboard rejected the request"))
		}
	case http.StatusUnauthorized, http.StatusForbidden:
		err = fmt.Errorf("%w: %s", ErrNotPermitted, message(payload.Error, "the dashboard refused this sign-in"))
	default:
		err = fmt.Errorf("%w: status %d: %s", ErrExchangeFailed, resp.StatusCode, message(payload.Error, "no detail"))
	}
	return &StatusError{Status: resp.StatusCode, Err: err}
}

func message(from, fallback string) string {
	if s := strings.TrimSpace(from); s != "" {
		return s
	}
	return fallback
}

// sessionKey digests the identity of a session. The subject is not secret, but
// hashing keeps identifiers out of any map dump or profile.
// A token with no grant claim keeps the key it had before grants were part of
// it, so refreshing it does not exchange for another key.
func sessionKey(subject, workspaceID, organization, grantKey string) string {
	id := subject + "\x00" + workspaceID + "\x00" + organization
	if grantKey != "" {
		id += "\x00" + grantKey
	}
	sum := sha256.Sum256([]byte(id))
	return hex.EncodeToString(sum[:])
}

// ConsoleScopes are the scopes a console sign-in asks for. platform:delete lets
// the person, when they are an Owner and tick the box on the consent page,
// allow deleting and restoring projects; without the tick the grant has only
// the first two.
var ConsoleScopes = []string{"platform:read", "platform:write", "platform:delete"}
