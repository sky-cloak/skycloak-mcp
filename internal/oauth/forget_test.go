package oauth

import "testing"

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
