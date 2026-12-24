package tools

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

func (s stubAPI) PreviewClusterUpgradePath(context.Context, string, string) (*skycloak.UpgradePathPreview, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.UpgradePathPreview{}, nil
}

func (s stubAPI) StartClusterUpgradePath(context.Context, string, string, string, bool) (*skycloak.UpgradePathRun, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.UpgradePathRun{}, nil
}

func (s stubAPI) GetClusterUpgradePathRun(context.Context, string, string) (*skycloak.UpgradePathRun, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.UpgradePathRun{}, nil
}

func (s stubAPI) CancelClusterUpgradePath(context.Context, string, string) (*skycloak.UpgradePathRun, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.UpgradePathRun{}, nil
}

// pathAPI records the calls a path tool makes and answers with canned values.
type pathAPI struct {
	stubAPI
	calls   int
	timing  string
	force   bool
	preview *skycloak.UpgradePathPreview
	run     *skycloak.UpgradePathRun
	startEr error
	cancel  error
}

func (p *pathAPI) PreviewClusterUpgradePath(context.Context, string, string) (*skycloak.UpgradePathPreview, error) {
	p.calls++
	return p.preview, nil
}

func (p *pathAPI) StartClusterUpgradePath(_ context.Context, _, _, timing string, force bool) (*skycloak.UpgradePathRun, error) {
	p.calls++
	p.timing, p.force = timing, force
	if p.startEr != nil {
		return nil, p.startEr
	}
	r := *p.run
	r.Forced = force
	return &r, nil
}

func (p *pathAPI) GetClusterUpgradePathRun(context.Context, string, string) (*skycloak.UpgradePathRun, error) {
	p.calls++
	return p.run, nil
}

func (p *pathAPI) CancelClusterUpgradePath(context.Context, string, string) (*skycloak.UpgradePathRun, error) {
	p.calls++
	if p.cancel != nil {
		return nil, p.cancel
	}
	return p.run, nil
}

func sampleRun() *skycloak.UpgradePathRun {
	return &skycloak.UpgradePathRun{
		ID: "p1", ClusterID: "c1", Status: "running", FromVersion: "24.0.0", TargetVersion: "26.0.0", ReachedVersion: "24.0.0", Timing: "now",
		Steps: []skycloak.UpgradePathRunStep{
			{Version: "25.0.0", State: "running", IsMajorChange: true},
			{Version: "26.0.0", State: "pending", HasBreakingChanges: true},
		},
	}
}

func TestPreviewClusterUpgradePath(t *testing.T) {
	api := &pathAPI{preview: &skycloak.UpgradePathPreview{
		FromVersion: "24.0.0", TargetVersion: "26.0.0", Allowed: false,
		Steps:    []skycloak.UpgradePathRunStep{{Version: "25.0.0", IsMajorChange: true}, {Version: "26.0.0"}},
		Blockers: []skycloak.UpgradePathBlocker{{Version: "25.0.0", Kind: "major_jump", Detail: "crosses a major version", Overridable: true}},
	}}
	h := previewClusterUpgradePathHandler(api)
	res, out, err := h(context.Background(), nil, PreviewUpgradePathInput{ClusterID: "c1", TargetVersion: "26.0.0"})
	if err != nil || res.IsError {
		t.Fatalf("preview: err=%v res=%v", err, res.IsError)
	}
	text := resultText(res)
	for _, want := range []string{"1. 25.0.0", "2. 26.0.0", "Blockers (1)", "25.0.0: major_jump", "force accepts it"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q lacks %q", text, want)
		}
	}
	if len(out.Steps) != 2 || len(out.Blockers) != 1 {
		t.Errorf("structured output: %+v", out)
	}
	if res, _, _ := h(context.Background(), nil, PreviewUpgradePathInput{ClusterID: "c1"}); !res.IsError {
		t.Error("missing target_version should be an error result")
	}
}

func TestStartClusterUpgradePath(t *testing.T) {
	api := &pathAPI{run: sampleRun()}
	h := startClusterUpgradePathHandler(api)
	res, out, err := h(context.Background(), nil, StartUpgradePathInput{ClusterID: "c1", TargetVersion: "26.0.0", Timing: "NOW"})
	if err != nil || res.IsError {
		t.Fatalf("start: err=%v res=%v", err, res.IsError)
	}
	if api.timing != "now" || api.force {
		t.Errorf("sent timing=%q force=%v, want now and false", api.timing, api.force)
	}
	if out.ID != "p1" || len(out.Steps) != 2 || out.Forced {
		t.Errorf("structured output: %+v", out)
	}
	text := resultText(res)
	if !strings.Contains(text, "p1") || !strings.Contains(text, "25.0.0") || strings.Contains(text, "forced") {
		t.Errorf("unforced text: %q", text)
	}
}

func TestStartClusterUpgradePathRejectsBadTiming(t *testing.T) {
	api := &pathAPI{run: sampleRun()}
	res, _, _ := startClusterUpgradePathHandler(api)(context.Background(), nil, StartUpgradePathInput{ClusterID: "c1", TargetVersion: "26.0.0", Timing: "later"})
	if !res.IsError || api.calls != 0 {
		t.Fatalf("bad timing: isError=%v calls=%d", res.IsError, api.calls)
	}
}

func TestStartClusterUpgradePathForceNeedsConfirm(t *testing.T) {
	api := &pathAPI{run: sampleRun()}
	res, _, err := startClusterUpgradePathHandler(api)(context.Background(), nil, StartUpgradePathInput{ClusterID: "c1", TargetVersion: "26.0.0", Timing: "now", Force: true})
	if err != nil || !res.IsError {
		t.Fatalf("force without confirm should be refused: err=%v res=%+v", err, res)
	}
	if api.calls != 0 {
		t.Fatalf("the API was called %d times before the refusal", api.calls)
	}
	text := resultText(res)
	if !strings.Contains(text, "breaking changes") || !strings.Contains(text, "major version jumps") || !strings.Contains(text, "confirm=true") {
		t.Errorf("refusal does not name what force bypasses: %q", text)
	}
}

func TestStartClusterUpgradePathForced(t *testing.T) {
	api := &pathAPI{run: sampleRun()}
	res, out, err := startClusterUpgradePathHandler(api)(context.Background(), nil, StartUpgradePathInput{ClusterID: "c1", TargetVersion: "26.0.0", Timing: "maintenance_window", Force: true, Confirm: true})
	if err != nil || res.IsError {
		t.Fatalf("forced start: err=%v res=%v", err, res.IsError)
	}
	if !api.force || api.timing != "maintenance_window" {
		t.Errorf("sent timing=%q force=%v", api.timing, api.force)
	}
	if !out.Forced {
		t.Error("structured output does not say the path was forced")
	}
	if text := resultText(res); !strings.Contains(text, "was forced") {
		t.Errorf("text does not say the path was forced: %q", text)
	}
}

func TestStartClusterUpgradePathRefusedListsBlockers(t *testing.T) {
	refused := &skycloak.UpgradePathRefusedError{
		APIError: &skycloak.APIError{StatusCode: 422, Problem: skycloak.Problem{Detail: "blocked"}},
		Blockers: []skycloak.UpgradePathBlocker{
			{Version: "25.0.0", Kind: "extension", Detail: "no compatible build for acme-ext", Overridable: false},
			{Version: "26.0.0", Kind: "breaking_change", Detail: "removes a feature", Overridable: true},
		},
	}
	api := &pathAPI{run: sampleRun(), startEr: refused}
	res, _, err := startClusterUpgradePathHandler(api)(context.Background(), nil, StartUpgradePathInput{ClusterID: "c1", TargetVersion: "26.0.0", Timing: "now"})
	if err != nil || !res.IsError {
		t.Fatalf("refused start should be an error result: err=%v res=%+v", err, res)
	}
	text := resultText(res)
	for _, want := range []string{"Blockers (2)", "1. 25.0.0: extension, no compatible build for acme-ext (force does not override it)", "2. 26.0.0: breaking_change, removes a feature (force accepts it)"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q lacks %q", text, want)
		}
	}
}

func TestStartClusterUpgradePathOtherErrors(t *testing.T) {
	api := &pathAPI{run: sampleRun(), startEr: &skycloak.APIError{StatusCode: 409, Problem: skycloak.Problem{Detail: "path active"}}}
	res, _, _ := startClusterUpgradePathHandler(api)(context.Background(), nil, StartUpgradePathInput{ClusterID: "c1", TargetVersion: "26.0.0", Timing: "now"})
	if !res.IsError || !strings.Contains(resultText(res), "Conflict") {
		t.Fatalf("409 should be an error result with the conflict hint: %+v", res)
	}
}

func TestGetClusterUpgradePathStatus(t *testing.T) {
	api := &pathAPI{run: sampleRun()}
	h := getClusterUpgradePathStatusHandler(api)
	res, out, err := h(context.Background(), nil, UpgradePathRunInput{ClusterID: "c1", PathID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("status: err=%v res=%v", err, res.IsError)
	}
	text := resultText(res)
	for _, want := range []string{"status running", "1. 25.0.0 (running, major change)", "2. 26.0.0 (pending, breaking changes)"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q lacks %q", text, want)
		}
	}
	if out.Status != "running" || len(out.Steps) != 2 {
		t.Errorf("structured output: %+v", out)
	}
	if res, _, _ := h(context.Background(), nil, UpgradePathRunInput{ClusterID: "c1"}); !res.IsError {
		t.Error("missing path_id should be an error result")
	}
}

func TestCancelClusterUpgradePath(t *testing.T) {
	api := &pathAPI{run: sampleRun()}
	h := cancelClusterUpgradePathHandler(api)
	if res, _, _ := h(context.Background(), nil, CancelUpgradePathInput{ClusterID: "c1", PathID: "p1"}); !res.IsError || api.calls != 0 {
		t.Fatalf("cancel without confirm: isError=%v calls=%d", res.IsError, api.calls)
	}
	cancelled := sampleRun()
	cancelled.Status = "cancelled"
	api.run = cancelled
	res, out, err := h(context.Background(), nil, CancelUpgradePathInput{ClusterID: "c1", PathID: "p1", Confirm: true})
	if err != nil || res.IsError || out.Status != "cancelled" {
		t.Fatalf("cancel: err=%v res=%v out=%+v", err, res.IsError, out)
	}
	if text := resultText(res); !strings.Contains(text, "status cancelled") {
		t.Errorf("text: %q", text)
	}

	api.cancel = &skycloak.APIError{StatusCode: 409, Problem: skycloak.Problem{Detail: "path already ended"}}
	res, _, err = h(context.Background(), nil, CancelUpgradePathInput{ClusterID: "c1", PathID: "p1", Confirm: true})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "already ended") {
		t.Fatalf("a refused cancel should be an error result: err=%v res=%+v", err, res)
	}
	api.cancel = errors.New("boom")
	if res, _, _ := h(context.Background(), nil, CancelUpgradePathInput{ClusterID: "c1", PathID: "p1", Confirm: true}); !res.IsError {
		t.Error("a failed cancel should be an error result")
	}
}

func TestUpgradePathToolAnnotations(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	Register(s, stubAPI{}, true, nil)
	ct, st := mcp.NewInMemoryTransports()
	ctx := t.Context()
	ss, err := s.Connect(ctx, st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(ctx, ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()

	readOnly := map[string]bool{
		"skycloak_preview_cluster_upgrade_path":    true,
		"skycloak_get_cluster_upgrade_path_status": true,
		"skycloak_start_cluster_upgrade_path":      false,
		"skycloak_cancel_cluster_upgrade_path":     false,
	}
	seen := map[string]bool{}
	for tool, err := range cs.Tools(ctx, nil) {
		if err != nil {
			t.Fatal(err)
		}
		want, ok := readOnly[tool.Name]
		if !ok {
			continue
		}
		seen[tool.Name] = true
		if tool.Annotations == nil || tool.Annotations.ReadOnlyHint != want {
			t.Errorf("%s: readOnlyHint want %v, got %+v", tool.Name, want, tool.Annotations)
		}
		if tool.Name == "skycloak_start_cluster_upgrade_path" {
			for _, word := range []string{"breaking changes", "major version jumps", "defaults to false", "confirm=true"} {
				if !strings.Contains(tool.Description, word) {
					t.Errorf("start description lacks %q", word)
				}
			}
		}
	}
	if len(seen) != len(readOnly) {
		t.Errorf("registered %v of %v", seen, readOnly)
	}
}
