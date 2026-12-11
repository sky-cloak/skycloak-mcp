package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

// forceBypasses names what force accepts, so the start tool's description and
// its refusal say the same thing. An incompatible extension or an inactive
// version is never accepted, so force is not a way past every blocker.
const forceBypasses = "force accepts breaking changes and major version jumps along the path; it does not override an incompatible extension or an inactive version"

func registerUpgradePathReadTools(s *mcp.Server, api API) {
	addTool(s, &mcp.Tool{
		Name: "skycloak_preview_cluster_upgrade_path",
		Description: "Walk the stepwise upgrade of one cluster to a target Keycloak version without starting it. Returns every version the cluster would move through, in order, and every blocker with whether force would accept it. " +
			"Starts nothing and changes nothing; use it before skycloak_start_cluster_upgrade_path.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Preview cluster upgrade path"},
	}, previewClusterUpgradePathHandler(api))

	addTool(s, &mcp.Tool{
		Name: "skycloak_get_cluster_upgrade_path_status",
		Description: "Read one stepwise upgrade of a cluster: the path's status (pending, running, completed, failed or cancelled), the version it has reached and each step's state (pending, running, done, failed or skipped). " +
			"Use the path id returned by skycloak_start_cluster_upgrade_path.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get cluster upgrade path status"},
	}, getClusterUpgradePathStatusHandler(api))
}

func registerUpgradePathWriteTools(s *mcp.Server, api API) {
	addTool(s, &mcp.Tool{
		Name: "skycloak_start_cluster_upgrade_path",
		Description: "Start a stepwise upgrade of one cluster to a target Keycloak version, running every version of the path in order on live infrastructure. " +
			"timing is now (each step starts when the previous one is confirmed complete) or maintenance_window (one step per maintenance window), case-insensitive. " +
			"Returns the new path's id and steps; follow it with skycloak_get_cluster_upgrade_path_status. Run skycloak_preview_cluster_upgrade_path first. " +
			"A start with blockers is refused and the blockers are listed. force defaults to false and is only taken when the caller sets it: " + forceBypasses + ". " +
			"A forced start also needs confirm=true, and the path is recorded as forced.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(true), Title: "Start cluster upgrade path"},
	}, startClusterUpgradePathHandler(api))

	addTool(s, &mcp.Tool{
		Name: "skycloak_cancel_cluster_upgrade_path",
		Description: "Cancel an active stepwise upgrade of one cluster and return its new status. A step already in progress is not interrupted: the path stays running until it ends, and steps that had not started are skipped. " +
			"Stopping part-way can leave the cluster on an intermediate version, so check skycloak_get_cluster_upgrade_path_status afterwards. Set confirm=true to proceed.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(true), Title: "Cancel cluster upgrade path"},
	}, cancelClusterUpgradePathHandler(api))
}

// PreviewUpgradePathInput is the input for skycloak_preview_cluster_upgrade_path.
type PreviewUpgradePathInput struct {
	ClusterID     string `json:"cluster_id" jsonschema:"the cluster ID"`
	TargetVersion string `json:"target_version" jsonschema:"the Keycloak version the cluster should end on"`
}

func previewClusterUpgradePathHandler(api API) mcp.ToolHandlerFor[PreviewUpgradePathInput, skycloak.UpgradePathPreview] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in PreviewUpgradePathInput) (*mcp.CallToolResult, skycloak.UpgradePathPreview, error) {
		if in.ClusterID == "" || in.TargetVersion == "" {
			return errResult("cluster_id and target_version are required"), skycloak.UpgradePathPreview{}, nil
		}
		p, err := api.PreviewClusterUpgradePath(ctx, in.ClusterID, strings.TrimSpace(in.TargetVersion))
		if err != nil {
			return toolError(err), skycloak.UpgradePathPreview{}, nil
		}
		return okResult(formatUpgradePathPreview(*p)), *p, nil
	}
}

func formatUpgradePathPreview(p skycloak.UpgradePathPreview) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Upgrade path %s -> %s: %d steps, ", p.FromVersion, p.TargetVersion, len(p.Steps))
	if p.Allowed {
		b.WriteString("can start.\n")
	} else {
		b.WriteString("cannot start without force, and not at all if a blocker is not overridable.\n")
	}
	writeUpgradeSteps(&b, p.Steps)
	if len(p.Blockers) > 0 {
		fmt.Fprintf(&b, "Blockers (%d):\n", len(p.Blockers))
		writeUpgradeBlockers(&b, p.Blockers)
	}
	return strings.TrimRight(b.String(), "\n")
}

func writeUpgradeSteps(b *strings.Builder, steps []skycloak.UpgradePathRunStep) {
	for i, s := range steps {
		fmt.Fprintf(b, "%d. %s", i+1, s.Version)
		var notes []string
		if s.State != "" {
			notes = append(notes, s.State)
		}
		if s.IsMajorChange {
			notes = append(notes, "major change")
		}
		if s.HasBreakingChanges {
			notes = append(notes, "breaking changes")
		}
		if len(notes) > 0 {
			fmt.Fprintf(b, " (%s)", strings.Join(notes, ", "))
		}
		b.WriteString("\n")
	}
}

func writeUpgradeBlockers(b *strings.Builder, blockers []skycloak.UpgradePathBlocker) {
	for i, bl := range blockers {
		accepts := "force does not override it"
		if bl.Overridable {
			accepts = "force accepts it"
		}
		fmt.Fprintf(b, "%d. %s: %s, %s (%s)\n", i+1, bl.Version, bl.Kind, bl.Detail, accepts)
	}
}

// StartUpgradePathInput is the input for skycloak_start_cluster_upgrade_path.
type StartUpgradePathInput struct {
	ClusterID     string `json:"cluster_id" jsonschema:"the cluster ID"`
	TargetVersion string `json:"target_version" jsonschema:"the Keycloak version the cluster should end on"`
	Timing        string `json:"timing" jsonschema:"when each step runs: now or maintenance_window (case-insensitive)"`
	Force         bool   `json:"force,omitempty" jsonschema:"accept breaking changes and major version jumps; defaults to false and must be set explicitly, and needs confirm=true"`
	Confirm       bool   `json:"confirm,omitempty" jsonschema:"must be true together with force=true; not needed without force"`
}

func startClusterUpgradePathHandler(api API) mcp.ToolHandlerFor[StartUpgradePathInput, skycloak.UpgradePathRun] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in StartUpgradePathInput) (*mcp.CallToolResult, skycloak.UpgradePathRun, error) {
		if in.ClusterID == "" || in.TargetVersion == "" || in.Timing == "" {
			return errResult("cluster_id, target_version and timing are required"), skycloak.UpgradePathRun{}, nil
		}
		if !enumUpgradePathTiming.has(in.Timing) {
			return errResult("timing must be one of: " + enumUpgradePathTiming.list()), skycloak.UpgradePathRun{}, nil
		}
		if in.Force && !in.Confirm {
			return errResult("Refusing to force the upgrade path: " + forceBypasses + ". Set confirm=true together with force=true to proceed, or drop force."), skycloak.UpgradePathRun{}, nil
		}
		run, err := api.StartClusterUpgradePath(ctx, in.ClusterID, strings.TrimSpace(in.TargetVersion), enumUpgradePathTiming.canonical(in.Timing), in.Force)
		if err != nil {
			if refused, ok := skycloak.AsUpgradePathRefused(err); ok && len(refused.Blockers) > 0 {
				var b strings.Builder
				fmt.Fprintf(&b, "The upgrade path was refused, nothing was started. Blockers (%d):\n", len(refused.Blockers))
				writeUpgradeBlockers(&b, refused.Blockers)
				return errResult(strings.TrimRight(b.String(), "\n")), skycloak.UpgradePathRun{}, nil
			}
			return toolError(err), skycloak.UpgradePathRun{}, nil
		}
		return okResult(formatUpgradePathRun("Started upgrade path", *run)), *run, nil
	}
}

func formatUpgradePathRun(lead string, r skycloak.UpgradePathRun) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s: %s -> %s, status %s, timing %s, reached %s.\n", lead, r.ID, r.FromVersion, r.TargetVersion, r.Status, r.Timing, r.ReachedVersion)
	if r.Forced {
		b.WriteString("This path was forced: breaking changes and major version jumps were accepted.\n")
	}
	if r.InProgress != "" {
		fmt.Fprintf(&b, "In progress: %s.\n", r.InProgress)
	}
	if r.CancelRequested {
		b.WriteString("A cancel was requested; the step in progress finishes first.\n")
	}
	if r.FailureReason != "" {
		fmt.Fprintf(&b, "Failure: %s\n", r.FailureReason)
	}
	writeUpgradeSteps(&b, r.Steps)
	return strings.TrimRight(b.String(), "\n")
}

// UpgradePathRunInput identifies one upgrade path of a cluster.
type UpgradePathRunInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	PathID    string `json:"path_id" jsonschema:"the upgrade path ID returned by skycloak_start_cluster_upgrade_path"`
}

func getClusterUpgradePathStatusHandler(api API) mcp.ToolHandlerFor[UpgradePathRunInput, skycloak.UpgradePathRun] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in UpgradePathRunInput) (*mcp.CallToolResult, skycloak.UpgradePathRun, error) {
		if in.ClusterID == "" || in.PathID == "" {
			return errResult("cluster_id and path_id are required"), skycloak.UpgradePathRun{}, nil
		}
		run, err := api.GetClusterUpgradePathRun(ctx, in.ClusterID, in.PathID)
		if err != nil {
			return toolError(err), skycloak.UpgradePathRun{}, nil
		}
		return okResult(formatUpgradePathRun("Upgrade path", *run)), *run, nil
	}
}

// CancelUpgradePathInput is the input for skycloak_cancel_cluster_upgrade_path.
type CancelUpgradePathInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	PathID    string `json:"path_id" jsonschema:"the upgrade path ID returned by skycloak_start_cluster_upgrade_path"`
	Confirm   bool   `json:"confirm" jsonschema:"must be true to confirm cancellation"`
}

func cancelClusterUpgradePathHandler(api API) mcp.ToolHandlerFor[CancelUpgradePathInput, skycloak.UpgradePathRun] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CancelUpgradePathInput) (*mcp.CallToolResult, skycloak.UpgradePathRun, error) {
		if in.ClusterID == "" || in.PathID == "" {
			return errResult("cluster_id and path_id are required"), skycloak.UpgradePathRun{}, nil
		}
		if !in.Confirm {
			return errResult("Refusing to cancel the upgrade path: set confirm=true."), skycloak.UpgradePathRun{}, nil
		}
		run, err := api.CancelClusterUpgradePath(ctx, in.ClusterID, in.PathID)
		if err != nil {
			return toolError(err), skycloak.UpgradePathRun{}, nil
		}
		return okResult(formatUpgradePathRun("Cancelled upgrade path", *run)), *run, nil
	}
}
