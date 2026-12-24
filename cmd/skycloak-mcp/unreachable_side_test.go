package main

import (
	"net/http"
	"testing"
)

func TestSingleSideExchangeFailure(t *testing.T) {
	for _, tt := range []struct {
		side   string
		status int
	}{
		{"platform", http.StatusInternalServerError},
		{"platform", http.StatusBadGateway},
		{"platform", http.StatusServiceUnavailable},
		{"platform", http.StatusTooManyRequests},
		{"managed_keycloak", http.StatusInternalServerError},
		{"managed_keycloak", http.StatusBadGateway},
		{"managed_keycloak", http.StatusServiceUnavailable},
		{"managed_keycloak", http.StatusTooManyRequests},
	} {
		t.Run(tt.side+" "+http.StatusText(tt.status), func(t *testing.T) {
			st := newModeStack(t, true)
			body := map[string]any{"error": "exchange failed"}
			if tt.side == "platform" {
				st.api.set(func(a *fakeSecondAPI) { a.status, a.body = tt.status, body })
			} else {
				st.dash.mu.Lock()
				st.dash.status, st.dash.body = tt.status, body
				st.dash.mu.Unlock()
			}
			status, _, _ := postStatus(t, st.ts.URL+"/mcp", sidesToken(t, st, tt.side))
			want := http.StatusBadGateway
			if tt.side == "platform" && tt.status == http.StatusTooManyRequests {
				want = http.StatusTooManyRequests
			}
			if status != want {
				t.Fatalf("status = %d, want %d", status, want)
			}
		})
	}
}
