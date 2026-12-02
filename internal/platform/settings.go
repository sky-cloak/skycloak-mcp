package platform

import (
	"context"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// LinkOptions are the two links of a project's hosted sign-in page that its
// settings can hide. They hide the link only: the page behind each link still
// works at its address.
type LinkOptions struct {
	PasswordResetLink   bool `json:"password_reset_link" jsonschema:"whether the sign-in page shows its Forgot password link"`
	PasskeyRecoveryLink bool `json:"passkey_recovery_link" jsonschema:"whether the sign-in page shows its passkey recovery link"`
}

func linkOptionsFromAPI(s *platformclient.Settings) LinkOptions {
	return LinkOptions{PasswordResetLink: s.PasswordResetLink, PasskeyRecoveryLink: s.PasskeyRecoveryLink}
}

func (c *Client) readSettings(ctx context.Context, ws, pid platformclient.Id) (*platformclient.Settings, error) {
	resp, err := c.gen.ProjectSettingsReadWithResponse(ctx, ws, pid)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return resp.JSON200, nil
}

// GetLinkOptions returns whether a project's sign-in page shows its password
// reset and passkey recovery links.
func (c *Client) GetLinkOptions(ctx context.Context, projectID string) (LinkOptions, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return LinkOptions{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return LinkOptions{}, err
	}
	s, err := c.readSettings(ctx, ws, pid)
	if err != nil {
		return LinkOptions{}, err
	}
	return linkOptionsFromAPI(s), nil
}

// SetLinkOptions changes the link options a caller names and keeps the other.
// The API replaces a project's settings as a whole, so the current settings
// are read first and sent back unchanged; the SMS and assurance level names are
// left out, which keeps them as they are.
func (c *Client) SetLinkOptions(ctx context.Context, projectID string, passwordResetLink, passkeyRecoveryLink *bool) (LinkOptions, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return LinkOptions{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return LinkOptions{}, err
	}
	cur, err := c.readSettings(ctx, ws, pid)
	if err != nil {
		return LinkOptions{}, err
	}
	body := platformclient.SettingsUpdate{
		AccessTokenLifetime:  cur.AccessTokenLifetime,
		DynamicRegistration:  cur.DynamicRegistration,
		EmailCodeEnabled:     cur.EmailCodeEnabled,
		EmailSignUp:          cur.EmailSignUp,
		HostedSignUp:         &cur.HostedSignUp,
		IdTokenLifetime:      cur.IdTokenLifetime,
		PasskeyEnabled:       cur.PasskeyEnabled,
		PasskeyOfferEnabled:  cur.PasskeyOfferEnabled,
		PasskeyRecoveryLink:  passkeyRecoveryLink,
		PasswordEnabled:      cur.PasswordEnabled,
		PasswordResetLink:    passwordResetLink,
		RefreshTokenLifetime: cur.RefreshTokenLifetime,
		SessionIdleLifetime:  cur.SessionIdleLifetime,
		SessionMaxLifetime:   cur.SessionMaxLifetime,
		TwoStep:              cur.TwoStep,
	}
	resp, err := c.gen.ProjectSettingsUpdateWithResponse(ctx, ws, pid, body)
	if err != nil {
		return LinkOptions{}, err
	}
	if resp.JSON200 == nil {
		return LinkOptions{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return linkOptionsFromAPI(resp.JSON200), nil
}
