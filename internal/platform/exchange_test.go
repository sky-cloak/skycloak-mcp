package platform

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	// keys, when set, is the key each successful exchange answers with, in turn.
	keys []string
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
		key := "sk_plt_session"
		if n := s.calls - 1; n < len(s.keys) {
			key = s.keys[n]
		}
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"api_key": key, "workspace_id": "3f1c2a7e-0000-4000-8000-000000000001",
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

// grantToken is a JWT-shaped token of one grant; n makes each one distinct.
func grantToken(grantID string, n int) string {
	enc := base64.RawURLEncoding.EncodeToString
	payload := fmt.Sprintf(`{"sub":"person-1","iat":%d}`, n)
	if grantID != "" {
		payload = fmt.Sprintf(`{"sub":"person-1","grant_id":%q,"iat":%d}`, grantID, n)
	}
	return enc([]byte(`{"alg":"RS256"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func TestAReconnectGetsAFreshKey(t *testing.T) {
	s := newStubExchange(t)
	s.keys = []string{"sk_plt_old", "sk_plt_new"}
	e := NewExchanger(s.srv.URL, s.srv.Client())

	old, err := e.Session(t.Context(), grantToken("grant-1", 1), "person-1", "")
	if err != nil {
		t.Fatal(err)
	}
	// A refreshed token of the same grant keeps the key.
	if again, _ := e.Session(t.Context(), grantToken("grant-1", 2), "person-1", ""); again != old || s.calls != 1 {
		t.Fatalf("same grant: calls = %d", s.calls)
	}
	fresh, err := e.Session(t.Context(), grantToken("grant-2", 1), "person-1", "")
	if err != nil {
		t.Fatal(err)
	}
	if fresh.APIKey != "sk_plt_new" || s.calls != 2 {
		t.Fatalf("the new grant got %q after %d exchanges, want a fresh key", fresh.APIKey, s.calls)
	}
}

func TestTwoGrantsOfOnePersonAreSeparateEntries(t *testing.T) {
	s := newStubExchange(t)
	s.keys = []string{"sk_plt_a", "sk_plt_b"}
	e := NewExchanger(s.srv.URL, s.srv.Client())

	a, _ := e.Session(t.Context(), grantToken("grant-a", 1), "person-1", "")
	b, _ := e.Session(t.Context(), grantToken("grant-b", 1), "person-1", "")
	a2, _ := e.Session(t.Context(), grantToken("grant-a", 2), "person-1", "")
	b2, _ := e.Session(t.Context(), grantToken("grant-b", 2), "person-1", "")
	if a.APIKey != "sk_plt_a" || b.APIKey != "sk_plt_b" || a2 != a || b2 != b || s.calls != 2 {
		t.Fatalf("a=%q b=%q calls=%d", a.APIKey, b.APIKey, s.calls)
	}
}

func TestRefreshedTokensWithoutAGrantShareOneEntry(t *testing.T) {
	s := newStubExchange(t)
	e := NewExchanger(s.srv.URL, s.srv.Client())
	a, _ := e.Session(t.Context(), grantToken("", 1), "person-1", "")
	b, _ := e.Session(t.Context(), grantToken("", 2), "person-1", "")
	if a == nil || a != b || s.calls != 1 {
		t.Fatalf("calls = %d, want 1: a refreshed token minted a new key", s.calls)
	}
}

func TestRenewDropsTheRefusedKeyAndExchangesOnce(t *testing.T) {
	s := newStubExchange(t)
	s.keys = []string{"sk_plt_revoked", "sk_plt_renewed"}
	var logs []string
	e := NewExchanger(s.srv.URL, s.srv.Client())
	e.SetLogger(func(format string, args ...any) { logs = append(logs, fmt.Sprintf(format, args...)) })
	tok := grantToken("grant-1", 1)
	ctx := WithRequestID(t.Context(), "req-7")

	if _, err := e.Session(ctx, tok, "person-1", ""); err != nil {
		t.Fatal(err)
	}
	got, err := e.Renew(ctx, tok, "person-1", "", "sk_plt_revoked")
	if err != nil {
		t.Fatal(err)
	}
	if got.APIKey != "sk_plt_renewed" || s.calls != 2 {
		t.Fatalf("renewed to %q after %d exchanges", got.APIKey, s.calls)
	}
	// The cache now serves the renewed key; renewing a key already replaced
	// takes the new one without another exchange.
	if again, _ := e.Session(ctx, tok, "person-1", ""); again.APIKey != "sk_plt_renewed" {
		t.Fatalf("cache serves %q", again.APIKey)
	}
	if again, _ := e.Renew(ctx, tok, "person-1", "", "sk_plt_revoked"); again.APIKey != "sk_plt_renewed" || s.calls != 2 {
		t.Fatalf("a second renewal exchanged again: calls = %d", s.calls)
	}
	joined := strings.Join(logs, "\n")
	for _, want := range []string{"request=req-7", `grant="grant-1"`, "evicted"} {
		if !strings.Contains(joined, want) {
			t.Errorf("logs lack %q:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, tok) || strings.Contains(joined, "sk_plt_") {
		t.Fatalf("a credential reached the log:\n%s", joined)
	}
}

func TestARefusedRenewalSaysConnectAgain(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		s := newStubExchange(t)
		e := NewExchanger(s.srv.URL, s.srv.Client())
		tok := grantToken("grant-1", 1)
		if _, err := e.Session(t.Context(), tok, "person-1", ""); err != nil {
			t.Fatal(err)
		}
		s.set(status, map[string]any{"error": "grant ended"})
		_, err := e.Renew(t.Context(), tok, "person-1", "", "sk_plt_session")
		if !errors.Is(err, ErrConnectAgain) || s.calls != 2 {
			t.Fatalf("status %d: err = %v after %d exchanges", status, err, s.calls)
		}
	}
}

// A renewal made by naming the workspace also serves the unnamed session it
// replaced, which would otherwise exchange again and could land elsewhere.
func TestRenewKeepsTheEntriesItDropped(t *testing.T) {
	const workspace = "3f1c2a7e-0000-4000-8000-000000000001"
	s := newStubExchange(t)
	s.keys = []string{"sk_plt_revoked", "sk_plt_renewed"}
	e := NewExchanger(s.srv.URL, s.srv.Client())
	tok := grantToken("grant-1", 1)

	if _, err := e.Session(t.Context(), tok, "person-1", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Renew(t.Context(), tok, "person-1", workspace, "sk_plt_revoked"); err != nil {
		t.Fatal(err)
	}
	for _, named := range []string{"", workspace} {
		got, err := e.Session(t.Context(), tok, "person-1", named)
		if err != nil || got.APIKey != "sk_plt_renewed" || s.calls != 2 {
			t.Fatalf("named %q: %+v, %v after %d exchanges", named, got, err, s.calls)
		}
	}
}

func TestARefusedRenewalOfAPickDoesNotPointAtTheAddress(t *testing.T) {
	s := newStubExchange(t)
	e := NewExchanger(s.srv.URL, s.srv.Client())
	tok := pickedToken("3f1c2a7e-0000-4000-8000-000000000001")
	if _, err := e.Session(t.Context(), tok, "person-1", ""); err != nil {
		t.Fatal(err)
	}
	s.set(http.StatusForbidden, map[string]any{"error": "not a member"})
	_, err := e.Renew(t.Context(), tok, "person-1", "", "sk_plt_session")
	if !errors.Is(err, ErrConnectAgain) || strings.Contains(err.Error(), "?workspace=") {
		t.Fatalf("err = %v", err)
	}
}

func pickedToken(workspace string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(`{"workspaces":{"platform":"` + workspace + `"}}`))
	return "h." + payload + ".sig"
}

func TestAKeyForAnotherWorkspaceThanThePickIsNeverServed(t *testing.T) {
	s := newStubExchange(t) // answers for 3f1c2a7e-0000-4000-8000-000000000001
	e := NewExchanger(s.srv.URL, s.srv.Client())
	const pick = "22222222-0000-4000-8000-000000000002"
	for range 2 {
		got, err := e.Session(t.Context(), pickedToken(pick), "person-1", pick)
		var refusal *ExchangeError
		if got != nil || err == nil || errors.As(err, &refusal) {
			t.Fatalf("session = %+v, err = %v", got, err)
		}
	}
	if s.calls != 2 {
		t.Errorf("exchanges = %d, want the refused answer not kept", s.calls)
	}
}

// A refused pick is told in the product's own words, not as an address to fix.
func TestARefusedPickKeepsTheProductsReason(t *testing.T) {
	const pick = "3f1c2a7e-0000-4000-8000-000000000001"
	for _, reason := range []string{
		"The sign-in has no verified email address.",
		"You are not a member of the workspace picked at sign-in: sign in again.",
	} {
		s := newStubExchange(t)
		s.set(http.StatusForbidden, map[string]any{"error": reason})
		_, err := NewExchanger(s.srv.URL, s.srv.Client()).Session(t.Context(), pickedToken(pick), "person-1", pick)
		if err == nil || err.Error() != reason {
			t.Errorf("err = %v, want %q", err, reason)
		}
	}
}
