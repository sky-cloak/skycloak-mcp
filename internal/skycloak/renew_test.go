package skycloak

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"
)

func TestARefusedWriteIsRepeatedOnceWithItsBody(t *testing.T) {
	var mu sync.Mutex
	var keys, bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		keys = append(keys, r.Header.Get("API-Key"))
		bodies = append(bodies, string(body))
		mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	renewals := 0
	ctx := WithKeyRenewal(t.Context(), func(context.Context, string) (string, error) {
		renewals++
		return "new", nil
	})
	_, err := New(srv.URL, "old", "v1").CreateRealm(ctx, "3f1a6c4e-5b2d-4a91-8f77-9c0e1d2b3a45", Realm{Name: "acme"})

	var apiErr *APIError
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusUnauthorized {
		t.Fatalf("err = %v, want the 401", err)
	}
	if renewals != 1 || !slices.Equal(keys, []string{"old", "new"}) || bodies[0] == "" || bodies[0] != bodies[1] {
		t.Fatalf("renewals = %d, keys = %v, bodies = %q", renewals, keys, bodies)
	}
}

func TestATimeoutStartsNoRenewal(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer srv.Close()
	defer close(release)

	ctx := WithKeyRenewal(t.Context(), func(context.Context, string) (string, error) {
		t.Error("a renewal was asked for")
		return "", nil
	})
	c := New(srv.URL, "old", "v1", WithPerAttemptTimeout(50*time.Millisecond))
	if _, err := c.CreateRealm(ctx, "3f1a6c4e-5b2d-4a91-8f77-9c0e1d2b3a45", Realm{Name: "acme"}); err == nil {
		t.Fatal("the call succeeded")
	}
}
