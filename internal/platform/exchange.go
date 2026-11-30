package platform

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// ExchangePath is where the API swaps a sign-in of its broker tenant for a
// short-lived key of one workspace. It is served beside the API, not under /v1.
const ExchangePath = "/exchange/session-key"

const (
	// exchangeSkew gets a new key a little before the cached one lapses, so a
	// tool call started just under the wire does not fail halfway.
	exchangeSkew    = time.Minute
	exchangeTimeout = 15 * time.Second
	// maxSessions bounds the cache, whose keys a caller influences.
	maxSessions = 512
)

// Session is a key the exchange issued and what it may do.
type Session struct {
	APIKey        string
	WorkspaceID   string
	WorkspaceName string
	PickReason    string
	ExpiresAt     time.Time
	Scopes        []string
	// ReadOnly is true when the member's role only reads; Note then says who can write.
	ReadOnly bool
	Note     string
}

// WorkspaceChoice is one workspace a person who belongs to several could mean.
type WorkspaceChoice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ExchangeError is a refusal from the exchange. Its message says what the
// person can do about it and never carries the token.
type ExchangeError struct {
	Status int
	// Detail is the exchange's own sentence, when it gave one.
	Detail     string
	Workspaces []WorkspaceChoice
}

func (e *ExchangeError) Error() string {
	switch e.Status {
	case http.StatusBadRequest:
		if len(e.Workspaces) > 0 {
			names := make([]string, 0, len(e.Workspaces))
			for _, c := range e.Workspaces {
				names = append(names, fmt.Sprintf("%s (%s)", c.Name, c.ID))
			}
			return "several workspaces: add ?workspace=<id> to the server address. Available: " + strings.Join(names, ", ")
		}
		return "the request was refused: " + orText(e.Detail, "bad request")
	case http.StatusUnauthorized:
		return "the sign-in was not accepted; sign in again"
	case http.StatusForbidden:
		detail := strings.ToLower(e.Detail)
		if strings.Contains(detail, "not a member") {
			return "this email is not a member of that workspace: check the ?workspace=<id> in the server address"
		}
		msg := "no Platform workspace for this email"
		if strings.Contains(detail, "verified email") {
			msg += ": the sign-in has no verified email address"
		} else if e.Detail != "" && !strings.Contains(detail, "no platform workspace") {
			msg += ": " + e.Detail
		}
		return msg
	case http.StatusTooManyRequests:
		return "too many sign-ins; try again shortly"
	}
	return fmt.Sprintf("the session key exchange failed with status %d", e.Status)
}

func orText(s, fallback string) string {
	if s = strings.TrimSpace(s); s != "" {
		return s
	}
	return fallback
}

// Exchanger swaps a verified sign-in for a session key and keeps it until it
// lapses. The cache is keyed by a digest of the token's subject and the named
// workspace, never by the token or the key.
type Exchanger struct {
	endpoint string
	hc       *http.Client

	mu       sync.Mutex
	sessions map[string]*Session
	clock    func() time.Time
	mint     singleflight.Group
}

// NewExchanger returns an Exchanger against the API at endpoint, the same
// address the tools call. hc may be nil.
func NewExchanger(endpoint string, hc *http.Client) *Exchanger {
	if hc == nil {
		hc = &http.Client{Timeout: exchangeTimeout}
	}
	return &Exchanger{
		endpoint: strings.TrimRight(endpoint, "/"),
		hc:       hc,
		sessions: map[string]*Session{},
		clock:    time.Now,
	}
}

// Session returns the key subject's session runs on in workspaceID, or in
// their only workspace when workspaceID is empty, exchanging token for one when
// none is held.
func (e *Exchanger) Session(ctx context.Context, token, subject, workspaceID string) (*Session, error) {
	key := sessionDigest(subject, workspaceID)
	if s := e.cached(key); s != nil {
		return s, nil
	}
	result, err, _ := e.mint.Do(key, func() (any, error) {
		if s := e.cached(key); s != nil {
			return s, nil
		}
		// Detached: the result serves every caller waiting on this flight.
		s, err := e.request(context.WithoutCancel(ctx), token, workspaceID)
		if err != nil {
			return nil, err
		}
		e.mu.Lock()
		e.evictLocked(e.clock())
		e.sessions[key] = s
		e.mu.Unlock()
		return s, nil
	})
	if err != nil {
		return nil, err
	}
	return result.(*Session), nil
}

func (e *Exchanger) cached(key string) *Session {
	e.mu.Lock()
	defer e.mu.Unlock()
	if s, ok := e.sessions[key]; ok && e.clock().Before(s.ExpiresAt.Add(-exchangeSkew)) {
		return s
	}
	return nil
}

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

func (e *Exchanger) request(ctx context.Context, token, workspaceID string) (*Session, error) {
	ctx, cancel := context.WithTimeout(ctx, exchangeTimeout)
	defer cancel()
	address := e.endpoint + ExchangePath
	if workspaceID != "" {
		address += "?" + url.Values{"workspace": {workspaceID}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, nil)
	if err != nil {
		return nil, fmt.Errorf("session key exchange: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := e.hc.Do(req)
	if err != nil {
		// http.Client errors quote the URL, never the headers.
		return nil, fmt.Errorf("session key exchange: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("session key exchange: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		var refusal struct {
			Error      string            `json:"error"`
			Workspaces []WorkspaceChoice `json:"workspaces"`
		}
		_ = json.Unmarshal(raw, &refusal)
		return nil, &ExchangeError{Status: resp.StatusCode, Detail: strings.TrimSpace(refusal.Error), Workspaces: refusal.Workspaces}
	}
	var out struct {
		APIKey        string    `json:"api_key"`
		WorkspaceID   string    `json:"workspace_id"`
		WorkspaceName string    `json:"workspace_name"`
		PickReason    string    `json:"pick_reason"`
		ExpiresAt     time.Time `json:"expires_at"`
		Scopes        []string  `json:"scopes"`
		ReadOnly      bool      `json:"read_only"`
		Note          string    `json:"note"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("session key exchange: decoding the answer: %w", err)
	}
	// Anything but a key of this API would be served as another surface.
	if !strings.HasPrefix(out.APIKey, KeyPrefix) {
		return nil, errors.New("session key exchange: the answer holds no session key")
	}
	if out.ExpiresAt.IsZero() {
		return nil, errors.New("session key exchange: the answer has no expiry")
	}
	return &Session{
		APIKey: out.APIKey, WorkspaceID: out.WorkspaceID, WorkspaceName: out.WorkspaceName,
		PickReason: out.PickReason, ExpiresAt: out.ExpiresAt, Scopes: out.Scopes,
		ReadOnly: out.ReadOnly, Note: out.Note,
	}, nil
}

func sessionDigest(subject, workspaceID string) string {
	sum := sha256.Sum256([]byte(subject + "\x00" + workspaceID))
	return hex.EncodeToString(sum[:])
}
