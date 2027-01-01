// Package keyrenew replaces a session key an API refuses with 401 and repeats
// the refused request once with the new one.
package keyrenew

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
)

// Func gets a key to replace stale, which the API has just refused. An empty
// key with no error means there is none, and the 401 is returned as it is.
type Func func(ctx context.Context, stale string) (string, error)

// Once lets one call replace its key once: every request of the call that is
// refused after that shares the first answer instead of asking again.
type Once struct {
	fn   Func
	once sync.Once
	key  string
	err  error
}

// NewOnce returns a Once that asks fn.
func NewOnce(fn Func) *Once { return &Once{fn: fn} }

func (o *Once) get(ctx context.Context, stale string) (string, error) {
	o.once.Do(func() { o.key, o.err = o.fn(ctx, stale) })
	return o.key, o.err
}

// Transport repeats a request refused with 401, once, with a new key. The
// request already carries the held key; a request whose context has no Once is
// passed through.
type Transport struct {
	Base http.RoundTripper
	// Header carries the key, after Prefix.
	Header, Prefix string
	// Key reads the key now held, and SetKey replaces it.
	Key    func() string
	SetKey func(string)
	// From returns the renewal of a request's context, nil when it has none.
	From func(context.Context) *Once
}

// RoundTrip implements http.RoundTripper.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	sent := strings.TrimPrefix(req.Header.Get(t.Header), t.Prefix)
	resp, err := t.Base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusUnauthorized {
		return resp, err
	}
	o := t.From(req.Context())
	if o == nil || (req.Body != nil && req.GetBody == nil) {
		return resp, nil
	}
	current := t.Key()
	if current == sent {
		fresh, err := o.get(req.Context(), sent)
		if err != nil {
			drain(resp)
			return nil, err
		}
		if fresh == "" || fresh == sent {
			return resp, nil
		}
		t.SetKey(fresh)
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
	retry.Header.Set(t.Header, t.Prefix+current)
	drain(resp)
	return t.Base.RoundTrip(retry)
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	_ = resp.Body.Close()
}
