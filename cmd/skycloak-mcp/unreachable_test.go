package main

import (
	"log"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// A project exchange that outlasts the request's budget leaves only the bare
// context error.
func TestAHangingProjectExchangeReturns502(t *testing.T) {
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

	token := singlePick(t, &modeStack{oauthStack: st}, "platform", projectWorkspace)
	status, _, _ := postStatus(t, st.ts.URL+"/mcp", token)
	if status != http.StatusBadGateway {
		t.Fatalf("status = %d, want 502", status)
	}
}
