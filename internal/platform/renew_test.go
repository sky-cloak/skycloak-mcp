package platform

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"testing"
)

// renewAPI answers 401 to any key in revoked and lists one project otherwise,
// recording the key each call carried.
type renewAPI struct {
	mu      sync.Mutex
	revoked map[string]bool
	seen    []string
}

func (a *renewAPI) handler(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	key := r.Header.Get("Authorization")[len("Bearer "):]
	a.seen = append(a.seen, key)
	revoked := a.revoked[key]
	a.mu.Unlock()
	if revoked {
		writeProblem(w, 401, `{"code":"unauthorized","message":"invalid key"}`)
		return
	}
	switch r.URL.Path {
	case "/v1/workspaces":
		writeJSON(w, 200, `{"items":[{"id":"`+wsID+`","name":"Acme"}]}`)
	default:
		writeJSON(w, 200, `{"items":[{"id":"`+projID+`","name":"p","displayName":"P","region":"us"}]}`)
	}
}

// counter is a renewal that answers key (or err) and counts its calls.
type counter struct {
	calls int
	stale []string
	key   string
	err   error
}

func (c *counter) renew(_ context.Context, stale string) (string, error) {
	c.calls++
	c.stale = append(c.stale, stale)
	return c.key, c.err
}

func TestARevokedKeyIsRenewedOnceAndTheCallRetried(t *testing.T) {
	api := &renewAPI{revoked: map[string]bool{testKey: true}}
	c := newTestClient(t, api.handler)
	r := &counter{key: "sk_plt_renewed"}

	got, err := c.ListProjects(WithKeyRenewal(t.Context(), r.renew))
	if err != nil || len(got) != 1 {
		t.Fatalf("got %v, err %v", got, err)
	}
	if r.calls != 1 || r.stale[0] != testKey {
		t.Fatalf("renewals = %d of %v, want one of the revoked key", r.calls, r.stale)
	}
	// The renewed key is kept for the rest of the call and the next ones.
	if _, err := c.ListProjects(t.Context()); err != nil {
		t.Fatal(err)
	}
	for i, k := range api.seen[1:] {
		if k != "sk_plt_renewed" {
			t.Fatalf("call %d carried %q after the renewal", i+1, k)
		}
	}
}

func TestARefusedRenewalAsksToConnectAgainWithoutALoop(t *testing.T) {
	api := &renewAPI{revoked: map[string]bool{testKey: true}}
	c := newTestClient(t, api.handler)
	r := &counter{err: ErrConnectAgain}

	_, err := c.ListProjects(WithKeyRenewal(t.Context(), r.renew))
	if !errors.Is(err, ErrConnectAgain) {
		t.Fatalf("err = %v, want ErrConnectAgain", err)
	}
	if r.calls != 1 || len(api.seen) != 1 {
		t.Fatalf("renewals = %d, API calls = %d, want 1 and 1", r.calls, len(api.seen))
	}
}

func TestARenewedKeyThatIsAlsoRefusedIsNotRenewedAgain(t *testing.T) {
	api := &renewAPI{revoked: map[string]bool{testKey: true, "sk_plt_renewed": true}}
	c := newTestClient(t, api.handler)
	r := &counter{key: "sk_plt_renewed"}

	_, err := c.ListProjects(WithKeyRenewal(t.Context(), r.renew))
	if e, ok := AsAPIError(err); !ok || e.StatusCode != 401 {
		t.Fatalf("err = %v, want the API's 401", err)
	}
	if r.calls != 1 || len(api.seen) != 2 {
		t.Fatalf("renewals = %d, API calls = %d, want 1 and 2", r.calls, len(api.seen))
	}
}

func TestA401WithoutARenewalIsReturnedAsIs(t *testing.T) {
	api := &renewAPI{revoked: map[string]bool{testKey: true}}
	c := newTestClient(t, api.handler)
	if _, err := c.ListProjects(t.Context()); err == nil {
		t.Fatal("a refused key was accepted")
	}
	if len(api.seen) != 1 {
		t.Fatalf("API calls = %d, want 1", len(api.seen))
	}
}
