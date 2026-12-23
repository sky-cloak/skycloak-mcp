package platform

import (
	"context"
	"net/http"
	"testing"
)

const (
	sessUser    = "33333333-3333-4333-8333-333333333333"
	sessID      = "44444444-4444-4444-8444-444444444444"
	sessionBody = `{"id":"` + sessID + `","device":"Desktop","browser":"Firefox","os":"Linux","ipAddress":"203.0.113.9","city":"Berlin","subdivision":"Berlin","country":"DE","signInMethod":"passkey","createdAt":"2026-12-01T09:30:00Z","lastActiveAt":"2026-12-01T10:30:00Z","clientIds":["web"],"current":true}`
)

func sessionsHandler(onRequest func(r *http.Request)) http.HandlerFunc {
	base := "/v1/workspaces/" + wsID + "/projects/" + projID
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "GET " + base + "/users/" + sessUser + "/sessions":
			onRequest(r)
			writeJSON(w, 200, `{"items":[`+sessionBody+`]}`)
		case "GET " + base + "/sessions":
			onRequest(r)
			writeJSON(w, 200, `{"items":[`+sessionBody[:len(sessionBody)-1]+`,"userId":"`+sessUser+`","email":"a@example.test"}],"total":5,"people":2,"regions":["de","unknown"],"nextCursor":"c2"}`)
		case "DELETE " + base + "/users/" + sessUser + "/sessions/" + sessID:
			onRequest(r)
			w.WriteHeader(204)
		case "POST " + base + "/users/" + sessUser + "/sign-out":
			onRequest(r)
			w.WriteHeader(204)
		default:
			http.NotFound(w, r)
		}
	}
}

func TestListUserSessions(t *testing.T) {
	c := newTestClient(t, sessionsHandler(func(*http.Request) {}))
	got, err := c.ListUserSessions(context.Background(), projID, sessUser)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("sessions = %+v", got)
	}
	s := got[0]
	if s.ID != sessID || s.Browser != "Firefox" || s.OS != "Linux" || s.IPAddress != "203.0.113.9" || s.Country != "DE" ||
		s.SignInMethod != "passkey" || !s.Current || len(s.ClientIDs) != 1 || s.LastActiveAt.Sub(s.CreatedAt).Hours() != 1 {
		t.Fatalf("session = %+v", s)
	}
	keys := marshalledKeys(t, s)
	if ids, ok := keys["client_ids"].([]any); !ok || len(ids) != 1 || ids[0] != "web" {
		t.Errorf("tool output = %v, want client_ids [web]", keys)
	}
	if _, ok := keys["oauth_ids"]; ok {
		t.Errorf("tool output still carries oauth_ids: %v", keys)
	}
}

func TestListProjectSessionsSendsFiltersAndReadsThePage(t *testing.T) {
	var query map[string][]string
	c := newTestClient(t, sessionsHandler(func(r *http.Request) { query = r.URL.Query() }))
	page, err := c.ListProjectSessions(context.Background(), projID, SessionQuery{SignInMethod: "passkey", Region: "de", Query: "a@", Limit: 10, Cursor: "c1"})
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{"signInMethod": "passkey", "region": "de", "query": "a@", "limit": "10", "cursor": "c1"} {
		if len(query[k]) != 1 || query[k][0] != v {
			t.Errorf("%s = %v, want %q", k, query[k], v)
		}
	}
	if page.Total != 5 || page.People != 2 || page.NextCursor != "c2" || len(page.Regions) != 2 || len(page.Sessions) != 1 {
		t.Fatalf("page = %+v", page)
	}
	if got := page.Sessions[0]; got.UserID != sessUser || got.Email != "a@example.test" || got.ID != sessID {
		t.Fatalf("session = %+v", got)
	}
	keys := marshalledKeys(t, page.Sessions[0])
	if ids, ok := keys["client_ids"].([]any); !ok || len(ids) != 1 || ids[0] != "web" {
		t.Errorf("tool output = %v, want client_ids [web]", keys)
	}
	if _, ok := keys["oauth_ids"]; ok {
		t.Errorf("tool output still carries oauth_ids: %v", keys)
	}
}

func TestListProjectSessionsSendsNothingForAnEmptyQuery(t *testing.T) {
	var raw string
	c := newTestClient(t, sessionsHandler(func(r *http.Request) { raw = r.URL.RawQuery }))
	if _, err := c.ListProjectSessions(context.Background(), projID, SessionQuery{}); err != nil {
		t.Fatal(err)
	}
	if raw != "" {
		t.Fatalf("query = %q", raw)
	}
}

func TestEndUserSessionAndSignOutEverywhere(t *testing.T) {
	var seen []string
	c := newTestClient(t, sessionsHandler(func(r *http.Request) { seen = append(seen, r.Method+" "+r.URL.Path) }))
	if err := c.EndUserSession(context.Background(), projID, sessUser, sessID); err != nil {
		t.Fatal(err)
	}
	if err := c.SignOutUserEverywhere(context.Background(), projID, sessUser); err != nil {
		t.Fatal(err)
	}
	base := "/v1/workspaces/" + wsID + "/projects/" + projID + "/users/" + sessUser
	want := []string{"DELETE " + base + "/sessions/" + sessID, "POST " + base + "/sign-out"}
	if len(seen) != 2 || seen[0] != want[0] || seen[1] != want[1] {
		t.Fatalf("calls = %v, want %v", seen, want)
	}
}

func TestSessionCallsRefuseABadID(t *testing.T) {
	c := newTestClient(t, sessionsHandler(func(*http.Request) { t.Error("a bad id reached the API") }))
	if _, err := c.ListUserSessions(context.Background(), projID, "not-an-id"); err == nil {
		t.Error("bad user_id accepted")
	}
	if err := c.EndUserSession(context.Background(), projID, sessUser, "nope"); err == nil {
		t.Error("bad session_id accepted")
	}
	if err := c.SignOutUserEverywhere(context.Background(), "nope", sessUser); err == nil {
		t.Error("bad project_id accepted")
	}
}

func TestEndUserSessionOfAnotherUserIsNotFound(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		w.Header().Set("Content-Type", "application/problem+json")
		writeJSON(w, 404, `{"type":"about:blank","title":"Not Found","status":404,"detail":"No such resource.","code":"not_found","message":"No such resource."}`)
	})
	if err := c.EndUserSession(context.Background(), projID, sessUser, sessID); err == nil {
		t.Fatal("a 404 was not an error")
	}
}
