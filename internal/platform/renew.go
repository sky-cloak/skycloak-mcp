package platform

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
)

// RenewFunc gets a key to replace stale, which the API has just refused.
type RenewFunc func(ctx context.Context, stale string) (string, error)

// renewal lets one call replace its key once: every request of the call that
// is refused after that shares the first answer instead of asking again.
type renewal struct {
	fn   RenewFunc
	once sync.Once
	key  string
	err  error
}

type renewalKey struct{}

// WithKeyRenewal lets the calls made with ctx replace a key the API refuses
// with 401, at most once, and retry each refused request once with the new
// key.
func WithKeyRenewal(ctx context.Context, fn RenewFunc) context.Context {
	return context.WithValue(ctx, renewalKey{}, &renewal{fn: fn})
}

func (r *renewal) get(ctx context.Context, stale string) (string, error) {
	r.once.Do(func() { r.key, r.err = r.fn(ctx, stale) })
	return r.key, r.err
}

// keyHolder is the key a Client sends, which a renewal may replace.
type keyHolder struct {
	mu  sync.Mutex
	key string
}

func (h *keyHolder) get() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.key
}

func (h *keyHolder) set(k string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.key = k
}

// renewingTransport sends the held key and, on a 401 to a call that may renew,
// gets a new key and retries the request once.
type renewingTransport struct {
	base http.RoundTripper
	keys *keyHolder
}

func (t *renewingTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	sent := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
	resp, err := t.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	r, _ := req.Context().Value(renewalKey{}).(*renewal)
	if r == nil || (req.Body != nil && req.GetBody == nil) {
		return resp, nil
	}
	current := t.keys.get()
	if current == sent {
		fresh, err := r.get(req.Context(), sent)
		if err != nil {
			drain(resp)
			return nil, err
		}
		if fresh == "" || fresh == sent {
			return resp, nil
		}
		t.keys.set(fresh)
		current = fresh
	}
	retry := req.Clone(req.Context())
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return resp, nil
		}
		retry.Body = body
	}
	retry.Header.Set("Authorization", "Bearer "+current)
	drain(resp)
	return t.base.RoundTrip(retry)
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
}
