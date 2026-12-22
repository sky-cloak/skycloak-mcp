package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/sky-cloak/skycloak-mcp/internal/oauth"
	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// The errors the exchanges really return when nothing answers.
func TestNoAnswerCountsAsUnreachable(t *testing.T) {
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hang.Close()
	defer close(release)
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()

	for name, address := range map[string]string{"timeout": hang.URL, "network error": gone.URL} {
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		defer cancel()
		_, err := oauth.NewExchanger(address, nil).Session(ctx, "t", "s", "w")
		if !unreachable(err) {
			t.Errorf("%s, dashboard: %v", name, err)
		}
		_, err = platform.NewExchanger(address, &http.Client{Timeout: 100 * time.Millisecond}).Session(context.Background(), "t", "s", "w")
		if !unreachable(err) {
			t.Errorf("%s, project: %v", name, err)
		}
	}
	for name, err := range map[string]error{
		"refusal":         &platform.ExchangeError{Status: http.StatusForbidden},
		"ended sign-in":   &oauth.StatusError{Status: http.StatusUnauthorized, Err: oauth.ErrNotPermitted},
		"other workspace": oauth.ErrExchangeFailed,
		"no scopes":       errNoScopes,
	} {
		if unreachable(err) {
			t.Errorf("%s counts as unreachable", name)
		}
	}
}
