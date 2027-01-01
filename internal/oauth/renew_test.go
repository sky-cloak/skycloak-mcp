package oauth

import (
	"strconv"
	"sync"
	"testing"
	"time"
)

const renewWorkspace = "11111111-1111-1111-1111-111111111111"

// numberedKeys is a dashboard handing out key 1, then key 2, and so on.
func numberedKeys(t *testing.T) (*fakeDashboard, *Exchanger) {
	t.Helper()
	dash := newFakeDashboard(t)
	dash.keyFor = func(n int) map[string]any {
		return map[string]any{
			"api_key":      "sk_sc_" + strconv.Itoa(n),
			"workspace_id": renewWorkspace,
			"expires_at":   time.Now().Add(time.Hour).UTC().Format(time.RFC3339),
			"scopes":       []string{"clusters:read"},
		}
	}
	return dash, NewExchanger(dash.srv.URL, dash.srv.Client())
}

func TestRenewsAtOnceAskForOneKey(t *testing.T) {
	dash, ex := numberedKeys(t)
	// One caller named no workspace and the other named it: the same session.
	if _, err := ex.Session(t.Context(), "token", "user-1", ""); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := range 20 {
		workspace := ""
		if i%2 == 0 {
			workspace = renewWorkspace
		}
		wg.Go(func() {
			s, err := ex.Renew(t.Context(), "token", "user-1", workspace, "", "sk_sc_1")
			if err != nil || s.APIKey != "sk_sc_2" {
				t.Errorf("Renew = %+v, %v", s, err)
			}
		})
	}
	wg.Wait()
	if calls, _, _ := dash.snapshot(); calls != 2 {
		t.Fatalf("exchanges = %d, want 2", calls)
	}
}

func TestALate401NeverDropsTheNewerKey(t *testing.T) {
	dash, ex := numberedKeys(t)
	for _, workspace := range []string{"", renewWorkspace} {
		if _, err := ex.Session(t.Context(), "token", "user-1", workspace); err != nil {
			t.Fatal(err)
		}
	}
	for _, workspace := range []string{"", renewWorkspace, ""} {
		s, err := ex.Renew(t.Context(), "token", "user-1", workspace, "", "sk_sc_1")
		if err != nil || s.APIKey != "sk_sc_2" {
			t.Fatalf("Renew = %+v, %v", s, err)
		}
	}
	for _, workspace := range []string{"", renewWorkspace} {
		s, err := ex.Session(t.Context(), "token", "user-1", workspace)
		if err != nil || s.APIKey != "sk_sc_2" {
			t.Fatalf("Session = %+v, %v", s, err)
		}
	}
	if calls, _, _ := dash.snapshot(); calls != 2 {
		t.Fatalf("exchanges = %d, want 2", calls)
	}
}
