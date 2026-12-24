package tools

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// stubSessions answers the session tools and records what they sent.
type stubSessions struct {
	user []platform.UserSession
	page platform.SessionPage
	err  error

	gotProject, gotUser, gotSession string
	gotQuery                        platform.SessionQuery
	endCalls, signOutCalls          int
}

func (s *stubSessions) ListUserSessions(_ context.Context, project, user string) ([]platform.UserSession, error) {
	s.gotProject, s.gotUser = project, user
	return s.user, s.err
}

func (s *stubSessions) ListProjectSessions(_ context.Context, project string, q platform.SessionQuery) (platform.SessionPage, error) {
	s.gotProject, s.gotQuery = project, q
	return s.page, s.err
}

func (s *stubSessions) EndUserSession(_ context.Context, project, user, session string) error {
	s.endCalls++
	s.gotProject, s.gotUser, s.gotSession = project, user, session
	return s.err
}

func (s *stubSessions) SignOutUserEverywhere(_ context.Context, project, user string) error {
	s.signOutCalls++
	s.gotProject, s.gotUser = project, user
	return s.err
}

func sampleSession(ip string) platform.UserSession {
	at := time.Date(2026, 12, 1, 9, 30, 0, 0, time.UTC)
	return platform.UserSession{
		ID: "s1", Device: "Desktop", Browser: "Firefox", OS: "Linux", IPAddress: ip,
		City: "Berlin", Subdivision: "Berlin", Country: "DE", SignInMethod: "passkey",
		CreatedAt: at, LastActiveAt: at.Add(time.Hour), ClientIDs: []string{"web"}, Current: true,
	}
}

func TestListUserSessionsHandler(t *testing.T) {
	s := &stubSessions{user: []platform.UserSession{sampleSession("203.0.113.9")}}
	res, out, err := listUserSessionsHandler(s)(t.Context(), nil, UserInput{ProjectID: "p1", UserID: "u1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if s.gotProject != "p1" || s.gotUser != "u1" || len(out.Sessions) != 1 {
		t.Fatalf("project=%q user=%q out=%+v", s.gotProject, s.gotUser, out)
	}
	txt := resultText(res)
	for _, want := range []string{"1 live session(s)", "Firefox on Linux (Desktop)", "address 203.0.113.9", "Berlin, Berlin, DE", "signed in by passkey", "apps web", "most recently active"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestListUserSessionsLeavesOutAnAddressTheAPIHidAndNeedsIDs(t *testing.T) {
	s := &stubSessions{user: []platform.UserSession{sampleSession("")}}
	res, _, _ := listUserSessionsHandler(s)(t.Context(), nil, UserInput{ProjectID: "p1", UserID: "u1"})
	if strings.Contains(resultText(res), "address") {
		t.Errorf("text shows an address: %q", resultText(res))
	}
	if r, _, _ := listUserSessionsHandler(s)(t.Context(), nil, UserInput{UserID: "u1"}); !r.IsError {
		t.Error("list without project_id was accepted")
	}
	if r, _, _ := listUserSessionsHandler(s)(t.Context(), nil, UserInput{ProjectID: "p1"}); !r.IsError {
		t.Error("list without user_id was accepted")
	}
}

func TestListProjectSessionsHandler(t *testing.T) {
	s := &stubSessions{page: platform.SessionPage{
		Sessions:   []platform.ProjectSession{{UserSession: sampleSession(""), UserID: "u1", Email: "a@example.test"}},
		Total:      7,
		People:     3,
		Regions:    []string{"de"},
		NextCursor: "c2",
	}}
	in := ListProjectSessionsInput{ProjectID: "p1", SignInMethod: "passkey", Region: s.page.Regions[0], Query: "a@", Limit: 10, Cursor: "c1"}
	res, out, err := listProjectSessionsHandler(s)(t.Context(), nil, in)
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	want := platform.SessionQuery{SignInMethod: "passkey", Region: "de", Query: "a@", Limit: 10, Cursor: "c1"}
	if s.gotProject != "p1" || s.gotQuery != want {
		t.Fatalf("project=%q query=%+v", s.gotProject, s.gotQuery)
	}
	if out.Total != 7 || out.NextCursor != "c2" {
		t.Fatalf("out = %+v", out)
	}
	txt := resultText(res)
	for _, w := range []string{"7 live session(s) of 3 person(s); 1 on this page.", "a@example.test (user u1): s1", "pass next_cursor back as cursor"} {
		if !strings.Contains(txt, w) {
			t.Errorf("text %q lacks %q", txt, w)
		}
	}
}

func TestListProjectSessionsRefusesBadInput(t *testing.T) {
	s := &stubSessions{}
	if r, _, _ := listProjectSessionsHandler(s)(t.Context(), nil, ListProjectSessionsInput{}); !r.IsError {
		t.Error("list without project_id was accepted")
	}
	if r, _, _ := listProjectSessionsHandler(s)(t.Context(), nil, ListProjectSessionsInput{ProjectID: "p1", Limit: 101}); !r.IsError {
		t.Error("a limit over 100 was accepted")
	}
}

func TestEndUserSessionNeedsConfirm(t *testing.T) {
	s := &stubSessions{}
	in := EndUserSessionInput{ProjectID: "p1", UserID: "u1", SessionID: "s1"}
	res, _, _ := endUserSessionHandler(s)(t.Context(), nil, in)
	if !res.IsError || s.endCalls != 0 {
		t.Fatalf("ended without confirm: res=%+v calls=%d", res, s.endCalls)
	}
	in.Confirm = true
	res, _, err := endUserSessionHandler(s)(t.Context(), nil, in)
	if err != nil || res.IsError || s.endCalls != 1 {
		t.Fatalf("res=%+v err=%v calls=%d", res, err, s.endCalls)
	}
	if s.gotProject != "p1" || s.gotUser != "u1" || s.gotSession != "s1" {
		t.Fatalf("sent %q %q %q", s.gotProject, s.gotUser, s.gotSession)
	}
}

func TestEndUserSessionNeedsEveryID(t *testing.T) {
	s := &stubSessions{}
	for _, in := range []EndUserSessionInput{
		{UserID: "u1", SessionID: "s1", Confirm: true},
		{ProjectID: "p1", SessionID: "s1", Confirm: true},
		{ProjectID: "p1", UserID: "u1", Confirm: true},
	} {
		if r, _, _ := endUserSessionHandler(s)(t.Context(), nil, in); !r.IsError {
			t.Errorf("accepted %+v", in)
		}
	}
	if s.endCalls != 0 {
		t.Errorf("end calls = %d", s.endCalls)
	}
}

func TestSignOutUserEverywhereNeedsConfirm(t *testing.T) {
	s := &stubSessions{}
	in := SignOutUserInput{ProjectID: "p1", UserID: "u1"}
	res, _, _ := signOutUserEverywhereHandler(s)(t.Context(), nil, in)
	if !res.IsError || s.signOutCalls != 0 {
		t.Fatalf("signed out without confirm: res=%+v calls=%d", res, s.signOutCalls)
	}
	in.Confirm = true
	res, _, err := signOutUserEverywhereHandler(s)(t.Context(), nil, in)
	if err != nil || res.IsError || s.signOutCalls != 1 || s.gotUser != "u1" {
		t.Fatalf("res=%+v err=%v calls=%d user=%q", res, err, s.signOutCalls, s.gotUser)
	}
	if r, _, _ := signOutUserEverywhereHandler(s)(t.Context(), nil, SignOutUserInput{UserID: "u1", Confirm: true}); !r.IsError {
		t.Error("sign out without project_id was accepted")
	}
}

func TestSessionToolsReportAPIFailures(t *testing.T) {
	s := &stubSessions{err: &platform.APIError{StatusCode: 404, Message: "No such resource, or the caller may not see it."}}
	if r, _, _ := listUserSessionsHandler(s)(t.Context(), nil, UserInput{ProjectID: "p1", UserID: "u1"}); !r.IsError {
		t.Error("list hid a failure")
	}
	s.gotProject = ""
	if r, _, err := listProjectSessionsHandler(s)(t.Context(), nil, ListProjectSessionsInput{ProjectID: "p1"}); err != nil || !r.IsError || s.gotProject != "p1" {
		t.Errorf("list project sessions: res=%+v err=%v project=%q", r, err, s.gotProject)
	}
	if r, _, _ := endUserSessionHandler(s)(t.Context(), nil, EndUserSessionInput{ProjectID: "p1", UserID: "u1", SessionID: "s1", Confirm: true}); !r.IsError {
		t.Error("end hid a failure")
	}
	if r, _, err := signOutUserEverywhereHandler(s)(t.Context(), nil, SignOutUserInput{ProjectID: "p1", UserID: "u1", Confirm: true}); err != nil || !r.IsError || s.signOutCalls != 1 {
		t.Errorf("sign out everywhere: res=%+v err=%v calls=%d", r, err, s.signOutCalls)
	}
}

func TestListProjectSessionsWithoutEmail(t *testing.T) {
	s := &stubSessions{page: platform.SessionPage{
		Sessions: []platform.ProjectSession{{UserSession: sampleSession(""), UserID: "u1"}},
		Total:    1,
		People:   1,
	}}
	res, _, err := listProjectSessionsHandler(s)(t.Context(), nil, ListProjectSessionsInput{ProjectID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "- user u1: s1") || strings.Count(txt, "u1") != 1 {
		t.Errorf("expected the user ID once before the session ID, got %q", txt)
	}
}
