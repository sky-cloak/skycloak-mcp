package skycloak

import (
	"context"
	"net/http"
	"sync"

	"github.com/sky-cloak/skycloak-mcp/internal/keyrenew"
)

type renewalKey struct{}

// WithKeyRenewal lets the calls made with ctx replace a key the API refuses
// with 401, at most once, and retry each refused request once with the new
// key. When fn gives none, the 401 is returned as it is.
func WithKeyRenewal(ctx context.Context, fn keyrenew.Func) context.Context {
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

func renewingTransport(base http.RoundTripper, keys *keyHolder) http.RoundTripper {
	return &keyrenew.Transport{
		Base: base, Header: "API-Key",
		Key: keys.get, SetKey: keys.set,
		From: func(ctx context.Context) *keyrenew.Once {
			o, _ := ctx.Value(renewalKey{}).(*keyrenew.Once)
			return o
		},
	}
}
