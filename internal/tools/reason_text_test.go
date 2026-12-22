package tools

import "testing"

// The two products name the same reasons differently.
func TestReasonsReadTheSameForBothProducts(t *testing.T) {
	for project, managed := range map[string]string{"only_workspace": "only_membership", "named": "requested"} {
		if got, want := reasonText(project), reasonText(managed); got != want {
			t.Errorf("%s reads %q, want %q", project, got, want)
		}
	}
}
