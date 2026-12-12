package skycloak

import (
	"context"
	"errors"

	"github.com/sky-cloak/skycloak-mcp/internal/apiclient"
)

// UpgradePathBlocker is one reason a version on a stepwise upgrade cannot be
// taken. Overridable says whether force accepts it: breaking changes and major
// jumps are, an incompatible extension or an inactive version never are.
type UpgradePathBlocker struct {
	Version         string   `json:"version"`
	Kind            string   `json:"kind"`
	Detail          string   `json:"detail"`
	Overridable     bool     `json:"overridable"`
	BreakingChanges []string `json:"breaking_changes,omitempty"`
	Extensions      []string `json:"extensions,omitempty"`
}

// UpgradePathRunStep is one version a cluster moves through on a stepwise
// upgrade. State is empty in a preview, where nothing has run.
type UpgradePathRunStep struct {
	Version            string `json:"version"`
	State              string `json:"state,omitempty"`
	HasBreakingChanges bool   `json:"has_breaking_changes"`
	IsMajorChange      bool   `json:"is_major_change"`
}

// UpgradePathPreview is a stepwise upgrade walked without starting it.
type UpgradePathPreview struct {
	FromVersion   string               `json:"from_version"`
	TargetVersion string               `json:"target_version"`
	Allowed       bool                 `json:"allowed"`
	Steps         []UpgradePathRunStep `json:"steps"`
	Blockers      []UpgradePathBlocker `json:"blockers"`
}

// UpgradePathRun is a stepwise upgrade of a cluster that was started.
type UpgradePathRun struct {
	ID              string               `json:"id"`
	ClusterID       string               `json:"cluster_id"`
	Status          string               `json:"status"`
	FromVersion     string               `json:"from_version"`
	TargetVersion   string               `json:"target_version"`
	ReachedVersion  string               `json:"reached_version"`
	InProgress      string               `json:"in_progress_version,omitempty"`
	Timing          string               `json:"timing"`
	Forced          bool                 `json:"forced"`
	CancelRequested bool                 `json:"cancel_requested,omitempty"`
	FailureReason   string               `json:"failure_reason,omitempty"`
	CreatedAt       string               `json:"created_at,omitempty"`
	FinishedAt      string               `json:"finished_at,omitempty"`
	Steps           []UpgradePathRunStep `json:"steps"`
}

// UpgradePathRefusedError is a start the API refused with 422 because the path
// has blockers. It unwraps to the *APIError so toolError's status handling
// still applies, and carries the blockers so a caller can list them.
type UpgradePathRefusedError struct {
	*APIError
	Blockers []UpgradePathBlocker
}

func (e *UpgradePathRefusedError) Unwrap() error { return e.APIError }

// AsUpgradePathRefused returns the refusal an error wraps, if any.
func AsUpgradePathRefused(err error) (*UpgradePathRefusedError, bool) {
	var e *UpgradePathRefusedError
	if errors.As(err, &e) {
		return e, true
	}
	return nil, false
}

func upgradePathBlockers(in []apiclient.ClusterUpgradePathBlocker) []UpgradePathBlocker {
	out := make([]UpgradePathBlocker, 0, len(in))
	for _, b := range in {
		blocker := UpgradePathBlocker{Version: b.Version, Kind: b.Kind, Detail: b.Detail, Overridable: b.Overridable}
		if b.BreakingChanges != nil {
			blocker.BreakingChanges = *b.BreakingChanges
		}
		if b.Extensions != nil {
			blocker.Extensions = *b.Extensions
		}
		out = append(out, blocker)
	}
	return out
}

func upgradePathSteps(in []apiclient.ClusterUpgradePathStep) []UpgradePathRunStep {
	out := make([]UpgradePathRunStep, 0, len(in))
	for _, s := range in {
		out = append(out, UpgradePathRunStep{Version: s.Version, State: s.State, HasBreakingChanges: s.HasBreakingChanges, IsMajorChange: s.IsMajorChange})
	}
	return out
}

func upgradePathRun(r *apiclient.ClusterUpgradePathRun) *UpgradePathRun {
	run := &UpgradePathRun{
		ID:             r.Id,
		ClusterID:      r.ClusterId.String(),
		Status:         r.Status,
		FromVersion:    r.FromVersion,
		TargetVersion:  r.TargetVersion,
		ReachedVersion: r.ReachedVersion,
		Timing:         string(r.Timing),
		Forced:         r.Force,
		CreatedAt:      fmtTime(r.CreatedAt),
		Steps:          upgradePathSteps(r.Steps),
	}
	if r.InProgressVersion != nil {
		run.InProgress = *r.InProgressVersion
	}
	if r.CancelRequested != nil {
		run.CancelRequested = *r.CancelRequested
	}
	if r.FailureReason != nil {
		run.FailureReason = *r.FailureReason
	}
	if r.FinishedAt != nil {
		run.FinishedAt = fmtTime(*r.FinishedAt)
	}
	return run
}

// PreviewClusterUpgradePath walks the stepwise upgrade to targetVersion without
// starting it, returning every step and everything that would block it.
func (c *Client) PreviewClusterUpgradePath(ctx context.Context, clusterID, targetVersion string) (*UpgradePathPreview, error) {
	resp, err := c.gen.PreviewClusterUpgradePathWithResponse(ctx, cid(clusterID), &apiclient.PreviewClusterUpgradePathParams{To: targetVersion})
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, statusError(resp.HTTPResponse, resp.Body)
	}
	p := resp.JSON200
	return &UpgradePathPreview{
		FromVersion:   p.FromVersion,
		TargetVersion: p.TargetVersion,
		Allowed:       p.Allowed,
		Steps:         upgradePathSteps(p.Steps),
		Blockers:      upgradePathBlockers(p.Blockers),
	}, nil
}

// StartClusterUpgradePath starts a stepwise upgrade. force is sent only when
// true, so the API's own default of false applies otherwise. A 422 comes back
// as an *UpgradePathRefusedError listing the blockers.
func (c *Client) StartClusterUpgradePath(ctx context.Context, clusterID, targetVersion, timing string, force bool) (*UpgradePathRun, error) {
	body := apiclient.ClusterUpgradePathRequest{TargetVersion: targetVersion, Timing: apiclient.ClusterUpgradePathTiming(timing)}
	if force {
		body.Force = &force
	}
	resp, err := c.gen.StartClusterUpgradePathWithResponse(ctx, cid(clusterID), nil, body)
	if err != nil {
		return nil, err
	}
	if resp.JSON202 == nil {
		serr := statusError(resp.HTTPResponse, resp.Body)
		if resp.ApplicationproblemJSON422 != nil {
			if apiErr, ok := serr.(*APIError); ok {
				return nil, &UpgradePathRefusedError{APIError: apiErr, Blockers: upgradePathBlockers(resp.ApplicationproblemJSON422.Blockers)}
			}
		}
		return nil, serr
	}
	return upgradePathRun(resp.JSON202), nil
}

// GetClusterUpgradePathRun reads one stepwise upgrade with each step's state.
func (c *Client) GetClusterUpgradePathRun(ctx context.Context, clusterID, pathID string) (*UpgradePathRun, error) {
	resp, err := c.gen.GetClusterUpgradePathRunWithResponse(ctx, cid(clusterID), cid(pathID), nil)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, statusError(resp.HTTPResponse, resp.Body)
	}
	return upgradePathRun(resp.JSON200), nil
}

// CancelClusterUpgradePath cancels an active stepwise upgrade and returns it
// as it stands after the cancel.
func (c *Client) CancelClusterUpgradePath(ctx context.Context, clusterID, pathID string) (*UpgradePathRun, error) {
	resp, err := c.gen.CancelClusterUpgradePathWithResponse(ctx, cid(clusterID), cid(pathID), nil)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, statusError(resp.HTTPResponse, resp.Body)
	}
	return upgradePathRun(resp.JSON200), nil
}
