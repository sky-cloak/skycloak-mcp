package grant

import "testing"

func TestMintingTellsTheExchangesAForgetOvertook(t *testing.T) {
	m := Minting{}
	first, second := m.Start("a"), m.Start("a")
	other := m.Start("b")
	m.Forget("a")
	after := m.Start("a")

	for name, tc := range map[string]struct {
		done func() bool
		want bool
	}{
		"begun before":            {first, false},
		"another begun before":    {second, false},
		"of another sign-in":      {other, true},
		"begun after the sign-in": {after, true},
	} {
		if got := tc.done(); got != tc.want {
			t.Errorf("an exchange %s: may be kept %t, want %t", name, got, tc.want)
		}
	}
	if len(m) != 0 {
		t.Errorf("%d entries held once nothing runs, want 0", len(m))
	}
	m.Forget("nobody")
	if len(m) != 0 {
		t.Error("a sign-in with no exchange running is remembered")
	}
}
