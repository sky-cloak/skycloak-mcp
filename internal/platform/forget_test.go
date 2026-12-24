package platform

import "testing"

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
