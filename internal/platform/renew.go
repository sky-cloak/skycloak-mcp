package platform

import (
	"context"
	"net/http"
	"sync"

	"github.com/sky-cloak/skycloak-mcp/internal/keyrenew"
)

// RenewFunc gets a key to replace stale, which the API has just refused.
type RenewFunc = keyrenew.Func

type renewalKey struct{}

// WithKeyRenewal lets the calls made with ctx replace a key the API refuses
// with 401, at most once, and retry each refused request once with the new
// key.
func WithKeyRenewal(ctx context.Context, fn RenewFunc) context.Context {
	return context.WithValue(ctx, renewalKey{}, keyrenew.NewOnce(fn))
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
	return (&keyrenew.Transport{
		Base: t.base, Header: "Authorization", Prefix: "Bearer ",
		Key: t.keys.get, SetKey: t.keys.set,
		From: func(ctx context.Context) *keyrenew.Once {
			o, _ := ctx.Value(renewalKey{}).(*keyrenew.Once)
			return o
		},
	}).RoundTrip(req)
}
