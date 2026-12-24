package main

import (
	"net/http"
	"strings"
	"testing"
)

var bothSides = []string{"managed_keycloak", "platform"}

const (
	managedWorkspace = "11111111-0000-4000-8000-000000000001"
	projectWorkspace = "22222222-0000-4000-8000-000000000002"
)

func TestBrokerModeRefusesBothSidesWithoutExchanging(t *testing.T) {
	for _, tt := range []struct {
		name  string
		path  string
		picks map[string]string
	}{
		{"one pick", "/mcp", map[string]string{"managed_keycloak": managedWorkspace}},
		{"both picks", "/mcp", bothPicks(managedWorkspace, projectWorkspace)},
		{"named workspace", "/mcp?workspace=" + managedWorkspace, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			st := newModeStack(t, true)
			var token string
			if tt.picks == nil {
				token = sidesToken(t, st, bothSides...)
			} else {
				token = pickedToken(t, st, tt.picks)
			}
			status, body, _ := postStatus(t, st.ts.URL+tt.path, token)
			if status != http.StatusForbidden || !strings.Contains(body, "Sign in again with one account") {
				t.Errorf("status = %d, want 403 asking to sign in again with one account", status)
			}
			dashCalls, _, _ := st.dash.snapshot()
			if apiCalls, _, _, _ := st.api.snapshot(); dashCalls+apiCalls != 0 {
				t.Errorf("exchanges = %d and %d, want none", dashCalls, apiCalls)
			}
			if strings.Contains(st.logs.String(), token) {
				t.Fatal("the log carries a credential")
			}
		})
	}
}
