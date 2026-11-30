package platform

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// stubExchange answers POST /exchange/session-key the way the API does.
type stubExchange struct {
	srv *httptest.Server

	mu     sync.Mutex
	calls  int
	auth   []string
	query  []string
	status int
	body   any
	expiry time.Time
}

func newStubExchange(t *testing.T) *stubExchange {
	t.Helper()
	s := &stubExchange{expiry: time.Now().Add(time.Hour)}
	s.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != ExchangePath {
			http.NotFound(w, r)
			return
		}
		s.mu.Lock()
		s.calls++
		s.auth = append(s.auth, r.Header.Get("Authorization"))
		s.query = append(s.query, r.URL.RawQuery)
		status, body, expiry := s.status, s.body, s.expiry
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"api_key": "sk_plt_session", "workspace_id": "3f1c2a7e-0000-4000-8000-000000000001",
			"workspace_name": "Acme", "pick_reason": "only_workspace",
			"expires_at": expiry.UTC().Format(time.RFC3339), "scopes": []string{"projects:read"},
			"read_only": true, "note": "read only",
		})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

func (s *stubExchange) set(status int, body any) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.status, s.body = status, body
}

func TestExchangeReturnsTheSessionAndPassesTheWorkspace(t *testing.T) {
	s := newStubExchange(t)
	e := NewExchanger(s.srv.URL, s.srv.Client())

	got, err := e.Session(t.Context(), "tok", "person-1", "3f1c2a7e-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if got.APIKey != "sk_plt_session" || got.WorkspaceName != "Acme" || !got.ReadOnly || got.Scopes[0] != "projects:read" {
		t.Fatalf("session = %+v", got)
	}
	if s.auth[0] != "Bearer tok" || s.query[0] != "workspace=3f1c2a7e-0000-4000-8000-000000000001" {
		t.Fatalf("auth=%q query=%q", s.auth[0], s.query[0])
	}
}

func TestExchangeIsCachedUntilExpiry(t *testing.T) {
	s := newStubExchange(t)
	e := NewExchanger(s.srv.URL, s.srv.Client())
	now := time.Now()
	e.clock = func() time.Time { return now }

	for range 3 {
		if _, err := e.Session(t.Context(), "tok", "person-1", ""); err != nil {
			t.Fatal(err)
		}
	}
	if s.calls != 1 {
		t.Fatalf("calls = %d, want 1", s.calls)
	}
	// Another person, or the same one naming another workspace, is another session.
	_, _ = e.Session(t.Context(), "tok", "person-2", "")
	_, _ = e.Session(t.Context(), "tok", "person-1", "3f1c2a7e-0000-4000-8000-000000000002")
	if s.calls != 3 {
		t.Fatalf("calls = %d, want 3", s.calls)
	}
	now = s.expiry.Add(time.Second)
	if _, err := e.Session(t.Context(), "tok", "person-1", ""); err != nil {
		t.Fatal(err)
	}
	if s.calls != 4 {
		t.Fatalf("an expired session was reused: calls = %d", s.calls)
	}
}

func TestExchangeRefusalsSayWhatToDo(t *testing.T) {
	for _, tt := range []struct {
		name   string
		status int
		body   any
		want   []string
	}{
		{"several workspaces", 400, map[string]any{
			"error":      "This email belongs to more than one Platform workspace: add ?workspace=(id) to the address to name one.",
			"workspaces": []map[string]string{{"id": "id-a", "name": "A"}, {"id": "id-b", "name": "B"}},
		}, []string{"several workspaces: add ?workspace=<id>", "A (id-a)", "B (id-b)"}},
		{"bad workspace", 400, map[string]any{"error": "The workspace must be a workspace ID."}, []string{"The workspace must be a workspace ID."}},
		{"no workspace", 403, map[string]any{"error": "No Platform workspace was found for this email."}, []string{"no Platform workspace for this email"}},
		{"unverified email", 403, map[string]any{"error": "The sign-in has no verified email address, so no workspace can be matched."}, []string{"no Platform workspace for this email", "no verified email"}},
		{"token refused", 401, map[string]any{"error": "The sign-in token is invalid or expired."}, []string{"sign in again"}},
		{"down", 503, map[string]any{"error": "x"}, []string{"503"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			s := newStubExchange(t)
			s.set(tt.status, tt.body)
			_, err := NewExchanger(s.srv.URL, s.srv.Client()).Session(t.Context(), "tok", "p", "")
			var ee *ExchangeError
			if !errors.As(err, &ee) || ee.Status != tt.status {
				t.Fatalf("err = %v, want an ExchangeError with status %d", err, tt.status)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("%q lacks %q", err.Error(), w)
				}
			}
			if strings.Contains(err.Error(), "tok") {
				t.Errorf("the error carries the token: %q", err.Error())
			}
		})
	}
}

func TestExchangeRefusesAnAnswerThatIsNotASessionKey(t *testing.T) {
	for name, body := range map[string]map[string]any{
		"another kind of key": {"api_key": "sk_sc_x", "expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		"no expiry":           {"api_key": "sk_plt_x"},
	} {
		t.Run(name, func(t *testing.T) {
			s := newStubExchange(t)
			s.set(200, body)
			if _, err := NewExchanger(s.srv.URL, s.srv.Client()).Session(t.Context(), "tok", "p", ""); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}
