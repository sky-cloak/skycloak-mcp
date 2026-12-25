package oauth

import (
	"fmt"
	"net/http"
	"testing"
	"time"
)

func TestForgetDropsTheKeysOfOneGrant(t *testing.T) {
	d := newFakeDashboard(t)
	e := NewExchanger(d.srv.URL, nil)
	exchange := func(token, subject, workspace string) int {
		t.Helper()
		if _, err := e.Session(t.Context(), token, subject, workspace); err != nil {
			t.Fatal(err)
		}
		calls, _, _ := d.snapshot()
		return calls
	}
	ended, kept := grantToken("grant-1", 1), grantToken("grant-2", 1)
	exchange(ended, "user-1", "")
	exchange(ended, "user-1", "ws-9")
	exchange(kept, "user-1", "")
	before := exchange(ended, "user-2", "")

	e.Forget(grantToken("grant-1", 2), "user-1")

	if got := exchange(kept, "user-1", ""); got != before {
		t.Error("another grant of the same person lost its key")
	}
	if got := exchange(ended, "user-2", ""); got != before {
		t.Error("another person lost their key")
	}
	if got := exchange(ended, "user-1", ""); got != before+1 {
		t.Errorf("%d exchanges, want %d: the ended grant kept its key", got, before+1)
	}
	if got := exchange(ended, "user-1", "ws-9"); got != before+2 {
		t.Errorf("%d exchanges, want %d: the ended grant kept a key of a named workspace", got, before+2)
	}
}

// A key whose exchange was still running when the sign-in ended is not kept.
func TestForgetReachesAnExchangeInFlight(t *testing.T) {
	d := newFakeDashboard(t)
	arrived, release := make(chan struct{}, 2), make(chan struct{})
	d.keyFor = func(n int) map[string]any {
		if n <= 2 {
			arrived <- struct{}{}
			<-release
		}
		return map[string]any{
			"api_key": fmt.Sprintf("sk_sc_minted_%d", n), "workspace_id": "11111111-1111-1111-1111-111111111111",
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "scopes": []string{"clusters:read"},
		}
	}
	e := NewExchanger(d.srv.URL, &http.Client{Timeout: time.Minute})
	e.SetTimeout(time.Minute)
	over, kept := grantToken("grant-1", 1), grantToken("grant-2", 1)
	done := make(chan error, 2)
	for _, token := range []string{over, kept} {
		go func() {
			_, err := e.Session(t.Context(), token, "user-1", "")
			done <- err
		}()
	}
	<-arrived
	<-arrived
	e.Forget(over, "user-1")
	close(release)
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}

	for _, workspace := range []string{"", "11111111-1111-1111-1111-111111111111"} {
		if _, err := e.Session(t.Context(), kept, "user-1", workspace); err != nil {
			t.Fatal(err)
		}
	}
	if calls, _, _ := d.snapshot(); calls != 2 {
		t.Errorf("%d exchanges, want 2: a sign-in that had not ended lost its key", calls)
	}
	for _, want := range []int{3, 3} { // the next exchange is kept again
		if _, err := e.Session(t.Context(), over, "user-1", ""); err != nil {
			t.Fatal(err)
		}
		if calls, _, _ := d.snapshot(); calls != want {
			t.Errorf("%d exchanges, want %d: the key of the ended sign-in was kept", calls, want)
		}
	}
}
