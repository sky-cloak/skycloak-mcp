package platform

import (
	"context"
	"time"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// UserSession is one live sign-in session of a project's user. It never carries a
// token or a cookie. IPAddress is set only when the API answers it, which it
// does for a caller that may manage the project's users.
type UserSession struct {
	ID           string    `json:"id" jsonschema:"the session ID"`
	Device       string    `json:"device" jsonschema:"Desktop, Mobile or Tablet, or unknown"`
	Browser      string    `json:"browser" jsonschema:"the browser, or unknown"`
	OS           string    `json:"os" jsonschema:"the operating system, or unknown"`
	IPAddress    string    `json:"ip_address,omitempty" jsonschema:"the address the user signed in from; left out when the caller may not see it or none is kept"`
	City         string    `json:"city" jsonschema:"the city, or unknown"`
	Subdivision  string    `json:"subdivision" jsonschema:"the state or province, or unknown"`
	Country      string    `json:"country" jsonschema:"the country as an uppercase two-letter code, or unknown"`
	SignInMethod string    `json:"sign_in_method" jsonschema:"password, passkey, federated or recovery_code, or unknown"`
	CreatedAt    time.Time `json:"created_at" jsonschema:"when the user signed in"`
	LastActiveAt time.Time `json:"last_active_at" jsonschema:"when the session was last used, to the minute"`
	ClientIDs    []string  `json:"client_ids" jsonschema:"the apps, by client ID, that hold refresh tokens in the session"`
	Current      bool      `json:"current" jsonschema:"true for the user's most recently active session"`
}

// ProjectSession is a live session of a project with the user who holds it.
type ProjectSession struct {
	UserSession
	UserID string `json:"user_id" jsonschema:"the user the session belongs to"`
	Email  string `json:"email,omitempty" jsonschema:"the user's email address, left out for a user without one"`
}

// SessionPage is one page of a project's live sessions.
type SessionPage struct {
	Sessions   []ProjectSession `json:"sessions" jsonschema:"the sessions on this page, most recently active first"`
	Total      int              `json:"total" jsonschema:"how many live sessions match the filters and search, on every page"`
	People     int              `json:"people" jsonschema:"how many different users hold the matching sessions"`
	Regions    []string         `json:"regions" jsonschema:"countries across all live sessions regardless of filters, as lowercase two-letter codes or unknown. Each session's country code is uppercase. The region filter accepts codes in either case or lowercase unknown"`
	NextCursor string           `json:"next_cursor,omitempty" jsonschema:"pass back as cursor to read the next page; left out on the last page"`
}

// SessionQuery narrows and pages a project's session list. Empty fields
// are not sent.
type SessionQuery struct {
	SignInMethod string
	Region       string
	Query        string
	Limit        int
	Cursor       string
}

func sessionFromAPI(s *platformclient.UserSession) UserSession {
	out := UserSession{
		ID:           s.Id.String(),
		Device:       s.Device,
		Browser:      s.Browser,
		OS:           s.Os,
		City:         s.City,
		Subdivision:  s.Subdivision,
		Country:      s.Country,
		SignInMethod: s.SignInMethod,
		CreatedAt:    s.CreatedAt,
		LastActiveAt: s.LastActiveAt,
		ClientIDs:    s.ClientIds,
		Current:      s.Current,
	}
	if out.ClientIDs == nil {
		out.ClientIDs = []string{}
	}
	if s.IpAddress != nil {
		out.IPAddress = *s.IpAddress
	}
	return out
}

func projectSessionFromAPI(s *platformclient.ProjectSession) ProjectSession {
	base := sessionFromAPI(&platformclient.UserSession{
		Browser: s.Browser, City: s.City, Country: s.Country, CreatedAt: s.CreatedAt,
		Current: s.Current, Device: s.Device, Id: s.Id, IpAddress: s.IpAddress,
		LastActiveAt: s.LastActiveAt, ClientIds: s.ClientIds, Os: s.Os,
		SignInMethod: s.SignInMethod, Subdivision: s.Subdivision,
	})
	out := ProjectSession{UserSession: base, UserID: s.UserId.String()}
	if s.Email != nil {
		out.Email = *s.Email
	}
	return out
}

// ListUserSessions returns a user's live sessions, most recently active first.
func (c *Client) ListUserSessions(ctx context.Context, projectID, userID string) ([]UserSession, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return nil, err
	}
	uid, err := parseID("user_id", userID)
	if err != nil {
		return nil, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := c.gen.UserSessionsListWithResponse(ctx, ws, pid, uid)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, c.statusError(resp.HTTPResponse, resp.Body)
	}
	out := make([]UserSession, 0, len(resp.JSON200.Items))
	for i := range resp.JSON200.Items {
		out = append(out, sessionFromAPI(&resp.JSON200.Items[i]))
	}
	return out, nil
}

// ListProjectSessions returns one page of a project's live sessions.
func (c *Client) ListProjectSessions(ctx context.Context, projectID string, q SessionQuery) (SessionPage, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return SessionPage{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return SessionPage{}, err
	}
	params := &platformclient.ProjectSessionsListParams{}
	if q.SignInMethod != "" {
		params.SignInMethod = &q.SignInMethod
	}
	if q.Region != "" {
		params.Region = &q.Region
	}
	if q.Query != "" {
		params.Query = &q.Query
	}
	if q.Limit > 0 {
		limit := platformclient.PageParametersLimit(q.Limit)
		params.Limit = &limit
	}
	if q.Cursor != "" {
		cursor := q.Cursor
		params.Cursor = &cursor
	}
	resp, err := c.gen.ProjectSessionsListWithResponse(ctx, ws, pid, params)
	if err != nil {
		return SessionPage{}, err
	}
	if resp.JSON200 == nil {
		return SessionPage{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	body := resp.JSON200
	page := SessionPage{
		Sessions: make([]ProjectSession, 0, len(body.Items)),
		Total:    int(body.Total),
		People:   int(body.People),
		Regions:  body.Regions,
	}
	if page.Regions == nil {
		page.Regions = []string{}
	}
	for i := range body.Items {
		page.Sessions = append(page.Sessions, projectSessionFromAPI(&body.Items[i]))
	}
	if body.NextCursor != nil {
		page.NextCursor = *body.NextCursor
	}
	return page, nil
}

// EndUserSession ends one session of a user and the refresh tokens in it.
func (c *Client) EndUserSession(ctx context.Context, projectID, userID, sessionID string) error {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return err
	}
	uid, err := parseID("user_id", userID)
	if err != nil {
		return err
	}
	sid, err := parseID("session_id", sessionID)
	if err != nil {
		return err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return err
	}
	resp, err := c.gen.UserSessionsEndWithResponse(ctx, ws, pid, uid, sid)
	if err != nil {
		return err
	}
	if resp.StatusCode() != 204 {
		return c.statusError(resp.HTTPResponse, resp.Body)
	}
	return nil
}

// SignOutUserEverywhere ends every session and token of a user.
func (c *Client) SignOutUserEverywhere(ctx context.Context, projectID, userID string) error {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return err
	}
	uid, err := parseID("user_id", userID)
	if err != nil {
		return err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return err
	}
	resp, err := c.gen.UsersSignOutEverywhereWithResponse(ctx, ws, pid, uid)
	if err != nil {
		return err
	}
	if resp.StatusCode() != 204 {
		return c.statusError(resp.HTTPResponse, resp.Body)
	}
	return nil
}
