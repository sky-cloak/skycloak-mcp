package main

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	clusterTool = "skycloak_list_clusters"
	projectTool = "skycloak_list_projects"
)

// failSide makes one side's exchange answer status, or succeed again on 0.
func failSide(st *modeStack, side string, status int) {
	body := map[string]any{"error": "internal-detail db-7.internal"}
	if side == "platform" {
		st.api.set(func(a *fakeSecondAPI) { a.status, a.body = status, body })
		return
	}
	st.dash.mu.Lock()
	defer st.dash.mu.Unlock()
	st.dash.status, st.dash.body = status, body
}

func listedTools(t *testing.T, session *mcp.ClientSession) []string {
	t.Helper()
	var names []string
	for tool, err := range session.Tools(context.Background(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, tool.Name)
	}
	return names
}

func TestAnUnreachablePickedSideIsSaidAndNotKept(t *testing.T) {
	for _, tt := range []struct {
		side, missing, served, product string
	}{
		{"platform", projectTool, clusterTool, "Skycloak Platform"},
		{"managed_keycloak", clusterTool, projectTool, "Managed Keycloak"},
	} {
		for _, status := range []int{http.StatusInternalServerError, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
			t.Run(tt.side+" "+http.StatusText(status), func(t *testing.T) {
				st := newModeStack(t, true)
				token := pickedToken(t, st, bothPicks(managedWorkspace, projectWorkspace))
				failSide(st, tt.side, status)

				names, session := signedInTools(t, st.ts.URL+"/mcp", token)
				if slices.Contains(names, tt.missing) || !slices.Contains(names, tt.served) {
					t.Fatalf("degraded tools = %v", names)
				}
				got := askWorkspace(t, session)
				for what, text := range map[string]string{
					"instructions": session.InitializeResult().Instructions,
					"text":         got.text,
					"description":  got.description,
				} {
					wantAll(t, what, text, tt.product+" workspace was also picked", "could not be reached just now", "reconnect this server in a moment")
					for _, never := range []string{"internal", "db-7", http.StatusText(status), "no access", "permission"} {
						if strings.Contains(text, never) {
							t.Errorf("%s says %q: %s", what, never, text)
						}
					}
				}

				failSide(st, tt.side, 0)
				for what, names := range map[string][]string{
					"next request": listedTools(t, session),
					"reconnect": func() []string {
						names, _ := signedInTools(t, st.ts.URL+"/mcp", token)
						return names
					}(),
				} {
					if !slices.Contains(names, clusterTool) || !slices.Contains(names, projectTool) {
						t.Errorf("%s after recovery: tools = %v", what, names)
					}
				}
				if text := askWorkspace(t, session).text; strings.Contains(text, "could not be reached") {
					t.Errorf("after recovery: %s", text)
				}
			})
		}
	}
}

func TestOnlyAFailureOfAPickedSideIsSaid(t *testing.T) {
	for name, tt := range map[string]struct {
		status int
		picked bool
	}{
		"refused pick":  {http.StatusForbidden, true},
		"without picks": {http.StatusBadGateway, false},
	} {
		for _, side := range []string{"platform", "managed_keycloak"} {
			t.Run(name+" "+side, func(t *testing.T) {
				st := newModeStack(t, true)
				token := sidesToken(t, st, "managed_keycloak", "platform")
				if tt.picked {
					token = pickedToken(t, st, bothPicks(managedWorkspace, projectWorkspace))
				}
				failSide(st, side, tt.status)
				_, session := signedInTools(t, st.ts.URL+"/mcp", token)
				if text := session.InitializeResult().Instructions; strings.Contains(text, "could not be reached") {
					t.Errorf("instructions = %s", text)
				}
			})
		}
	}
}
