package platform

import (
	"net/http"
	"testing"
)

func TestForgetDropsTheKeysOfOneGrant(t *testing.T) {
	s := newStubExchange(t)
	e := NewExchanger(s.srv.URL, s.srv.Client())
	exchange := func(token, subject, workspace string) int {
		t.Helper()
		if _, err := e.Session(t.Context(), token, subject, workspace); err != nil {
			t.Fatal(err)
		}
		return s.calls
	}
	const named = "3f1c2a7e-0000-4000-8000-000000000001"
	ended, kept := grantToken("grant-1", 1), grantToken("grant-2", 1)
	exchange(ended, "person-1", "")
	exchange(ended, "person-1", named)
	exchange(kept, "person-1", "")
	before := exchange(ended, "person-2", "")

	e.Forget(grantToken("grant-1", 2), "person-1")

	if got := exchange(kept, "person-1", ""); got != before {
		t.Error("another grant of the same person lost its key")
	}
	if got := exchange(ended, "person-2", ""); got != before {
		t.Error("another person lost their key")
	}
	if got := exchange(ended, "person-1", ""); got != before+1 {
		t.Errorf("%d exchanges, want %d: the ended grant kept its key", got, before+1)
	}
	if got := exchange(ended, "person-1", named); got != before+2 {
		t.Errorf("%d exchanges, want %d: the ended grant kept a key of a named workspace", got, before+2)
	}
}

// hold makes the exchange wait: it tells arrived of each call and answers once
// release is closed.
func (s *stubExchange) hold() (arrived, release chan struct{}) {
	arrived, release = make(chan struct{}, 4), make(chan struct{})
	next := s.srv.Config.Handler
	s.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-release
		next.ServeHTTP(w, r)
	})
	return arrived, release
}

// A key whose exchange was still running when the sign-in ended is not kept.
func TestForgetReachesAnExchangeInFlight(t *testing.T) {
	s := newStubExchange(t)
	arrived, release := s.hold()
	e := NewExchanger(s.srv.URL, s.srv.Client())
	over, kept := grantToken("grant-1", 1), grantToken("grant-2", 1)
	done := make(chan error, 2)
	for _, token := range []string{over, kept} {
		go func() {
			_, err := e.Session(t.Context(), token, "person-1", "")
			done <- err
		}()
	}
	<-arrived
	<-arrived
	e.Forget(over, "person-1")
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		what, token string
		want        int
	}{
		{"a sign-in that had not ended", kept, 2},
		{"the one that ended", over, 3},
		{"the one that ended, the next time", over, 3},
	} {
		if _, err := e.Session(t.Context(), tc.token, "person-1", ""); err != nil {
			t.Fatal(err)
		}
		if s.calls != tc.want {
			t.Errorf("%s: %d exchanges, want %d", tc.what, s.calls, tc.want)
		}
	}
}

func TestForgetReachesARenewalInFlight(t *testing.T) {
	s := newStubExchange(t)
	s.keys = []string{"sk_plt_revoked", "sk_plt_renewed", "sk_plt_next"}
	e := NewExchanger(s.srv.URL, s.srv.Client())
	token := grantToken("grant-1", 1)
	const workspace = "3f1c2a7e-0000-4000-8000-000000000001"
	for _, named := range []string{"", workspace} {
		if _, err := e.Session(t.Context(), token, "person-1", named); err != nil {
			t.Fatal(err)
		}
	}
	s.mu.Lock()
	s.keys, s.calls = []string{"sk_plt_renewed", "sk_plt_next"}, 0
	s.mu.Unlock()
	e.mu.Lock()
	for _, held := range e.sessions {
		held.APIKey = "sk_plt_revoked"
	}
	e.mu.Unlock()

	arrived, release := s.hold()
	done := make(chan error, 1)
	go func() {
		_, err := e.Renew(t.Context(), token, "person-1", workspace, "sk_plt_revoked")
		done <- err
	}()
	<-arrived
	e.Forget(token, "person-1")
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := e.Session(t.Context(), token, "person-1", ""); err != nil {
		t.Fatal(err)
	}
	if s.calls != 2 {
		t.Errorf("%d exchanges, want 2: the renewed key of the ended sign-in was kept", s.calls)
	}
}
