package main

import (
	"context"
	"log"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/sky-cloak/skycloak-mcp/internal/oauth"
	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// A project exchange that outlasts the request's budget leaves only the bare
// context error.
func TestAHangingProjectExchangeIsSaid(t *testing.T) {
	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	st := &oauthStack{
		realm:    newFakeRealm(t),
		dash:     newFakeSessionKeyAPI(t, writeSessionScopes),
		upstream: newFakeUpstream(t),
		logs:     &safeBuffer{},
	}
	st.ts = httptest.NewServer(newHTTPHandler(httpConfig{
		endpoint: st.upstream.srv.URL, apiVersion: "v1", userAgent: "test", allowWrites: true,
		brokerURL: st.realm.srv.URL, brokerMode: true, dashboardURL: st.dash.srv.URL,
		publicURL: brokerResource, platformEndpoint: slow.URL, resolveBudget: time.Second, logger: log.New(st.logs, "", 0),
	}))
	t.Cleanup(st.ts.Close)

	token := pickedToken(t, &modeStack{oauthStack: st}, bothPicks(managedWorkspace, projectWorkspace))
	names, session := signedInTools(t, st.ts.URL+"/mcp", token)
	if !slices.Contains(names, clusterTool) || slices.Contains(names, projectTool) {
		t.Fatalf("tools = %v", names)
	}
	wantAll(t, "instructions", session.InitializeResult().Instructions, "could not be reached just now")
}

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
