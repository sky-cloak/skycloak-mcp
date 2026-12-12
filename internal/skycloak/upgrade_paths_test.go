package skycloak

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

const upgradePathID = "7f1c2d3e-4a5b-4c6d-8e7f-0a1b2c3d4e5f"

const upgradeRunBody = `{"id":"` + upgradePathID + `","cluster_id":"` + cuid + `","status":"running","force":true,` +
	`"from_version":"24.0.0","target_version":"26.0.0","reached_version":"24.0.0","in_progress_version":"25.0.0","timing":"now",` +
	`"created_at":"2026-01-02T03:04:05Z","steps":[{"version":"25.0.0","state":"running","has_breaking_changes":false,"is_major_change":true},` +
	`{"version":"26.0.0","state":"pending","has_breaking_changes":true,"is_major_change":false}]}`

func TestPreviewClusterUpgradePath(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Query().Get("to") != "26.0.0" || r.URL.Query().Has("force") {
			t.Errorf("request = %s %s", r.Method, r.URL.String())
		}
		writeJSON(w, 200, `{"allowed":false,"force":false,"from_version":"24.0.0","target_version":"26.0.0",`+
			`"steps":[{"version":"25.0.0","state":"pending","has_breaking_changes":false,"is_major_change":true}],`+
			`"blockers":[{"version":"25.0.0","kind":"major_jump","detail":"major","overridable":true,"extensions":["ext-a"]}]}`)
	}))
	defer srv.Close()

	p, err := newTestClient(srv.URL).PreviewClusterUpgradePath(context.Background(), cuid, "26.0.0")
	if err != nil {
		t.Fatalf("PreviewClusterUpgradePath: %v", err)
	}
	if p.Allowed || len(p.Steps) != 1 || len(p.Blockers) != 1 || !p.Blockers[0].Overridable || p.Blockers[0].Extensions[0] != "ext-a" {
		t.Fatalf("unexpected preview: %+v", p)
	}
}

func TestStartClusterUpgradePathSendsForceOnlyWhenSet(t *testing.T) {
	var bodies []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		bodies = append(bodies, b)
		writeJSON(w, 202, upgradeRunBody)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL)

	run, err := c.StartClusterUpgradePath(context.Background(), cuid, "26.0.0", "now", false)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if _, has := bodies[0]["force"]; has || bodies[0]["timing"] != "now" || bodies[0]["target_version"] != "26.0.0" {
		t.Errorf("unforced body: %v", bodies[0])
	}
	if run.ID != upgradePathID || !run.Forced || len(run.Steps) != 2 || run.InProgress != "25.0.0" {
		t.Errorf("unexpected run: %+v", run)
	}
	if _, err := c.StartClusterUpgradePath(context.Background(), cuid, "26.0.0", "maintenance_window", true); err != nil {
		t.Fatalf("forced start: %v", err)
	}
	if bodies[1]["force"] != true {
		t.Errorf("forced body: %v", bodies[1])
	}
}

func TestStartClusterUpgradePathRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(422)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"Unprocessable","status":422,"detail":"blocked",` +
			`"blockers":[{"version":"25.0.0","kind":"inactive_version","detail":"inactive","overridable":false}]}`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).StartClusterUpgradePath(context.Background(), cuid, "26.0.0", "now", false)
	refused, ok := AsUpgradePathRefused(err)
	if !ok || len(refused.Blockers) != 1 || refused.Blockers[0].Kind != "inactive_version" {
		t.Fatalf("expected a refusal with blockers, got %v", err)
	}
	if apiErr, ok := AsAPIError(err); !ok || apiErr.StatusCode != 422 {
		t.Errorf("the refusal should unwrap to the 422 APIError, got %v", err)
	}
}

func TestStartClusterUpgradePathConflictIsPlainAPIError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 409, `{"title":"Conflict","status":409,"detail":"a path is already active"}`)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).StartClusterUpgradePath(context.Background(), cuid, "26.0.0", "now", false)
	if _, ok := AsUpgradePathRefused(err); ok {
		t.Fatal("a 409 is not a refusal with blockers")
	}
	if apiErr, ok := AsAPIError(err); !ok || apiErr.StatusCode != 409 {
		t.Fatalf("expected a 409 APIError, got %v", err)
	}
}

func TestGetAndCancelClusterUpgradePath(t *testing.T) {
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = append(got, r.Method+" "+r.URL.Path)
		writeJSON(w, 200, upgradeRunBody)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL)

	if run, err := c.GetClusterUpgradePathRun(context.Background(), cuid, upgradePathID); err != nil || run.Status != "running" || run.Steps[1].State != "pending" {
		t.Fatalf("get: run=%+v err=%v", run, err)
	}
	if run, err := c.CancelClusterUpgradePath(context.Background(), cuid, upgradePathID); err != nil || run.ID != upgradePathID {
		t.Fatalf("cancel: run=%+v err=%v", run, err)
	}
	want := "/clusters/" + cuid + "/upgrade-paths/" + upgradePathID
	if len(got) != 2 || got[0] != "GET "+want || got[1] != "POST "+want+"/cancel" {
		t.Errorf("requests = %v", got)
	}
}
