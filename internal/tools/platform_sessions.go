package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// SessionsAPI is the part of the Platform client the session tools use.
type SessionsAPI interface {
	ListUserSessions(ctx context.Context, projectID, userID string) ([]platform.UserSession, error)
	ListProjectSessions(ctx context.Context, projectID string, q platform.SessionQuery) (platform.SessionPage, error)
	EndUserSession(ctx context.Context, projectID, userID, sessionID string) error
	SignOutUserEverywhere(ctx context.Context, projectID, userID string) error
}

func registerPlatformSessions(s *mcp.Server, api SessionsAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_user_sessions",
		Description: "List a user's live sessions in a project, most recently active first. Each has an id, device, browser, operating system, the address it signed in from (shown only when the caller may manage the project's users), city, subdivision, country, sign-in method, when it began, when it was last active, the apps (client IDs) that hold refresh tokens in it, and a marker on the most recently active one. Ended and expired sessions are not listed, and no token is returned.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List user sessions"},
	}, listUserSessionsHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_project_sessions",
		Description: "List the live sessions of every user of a project, most recently active first, one page at a time, with the total, the number of people and the countries the sessions are from. Narrow it with sign_in_method (password, passkey, federated, recovery_code or unknown), region (a two-letter country code in either case, or unknown) and query (part of the user's email address). Pass next_cursor back as cursor for the next page. Only callers who may manage the project's users can see the sign-in IP address.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List project sessions"},
	}, listProjectSessionsHandler(api))
	if !allowWrites {
		return
	}
	addTool(s, &mcp.Tool{
		Name:        "skycloak_end_user_session",
		Description: "End one session of a user, and the refresh tokens in it, at once: the next refresh is refused. The user's other sessions are left as they are. A session of another user or project is not found. Ask the person first; requires confirm=true.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), IdempotentHint: true, Title: "End user session"},
	}, endUserSessionHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_sign_out_user_everywhere",
		Description: "Sign a user out everywhere: end every session of theirs and every token issued to them, offline ones included. Their credentials stay, so they can sign in again. Ask the person first; requires confirm=true.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), IdempotentHint: true, Title: "Sign user out everywhere"},
	}, signOutUserEverywhereHandler(api))
}

// UserInput names a user of a project.
type UserInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	UserID    string `json:"user_id" jsonschema:"the user ID"`
}

// UserSessionsOutput is the structured list of a user's sessions.
type UserSessionsOutput struct {
	Sessions []platform.UserSession `json:"sessions"`
}

func listUserSessionsHandler(api SessionsAPI) mcp.ToolHandlerFor[UserInput, UserSessionsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in UserInput) (*mcp.CallToolResult, UserSessionsOutput, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), UserSessionsOutput{}, nil
		case in.UserID == "":
			return errResult("user_id is required"), UserSessionsOutput{}, nil
		}
		list, err := api.ListUserSessions(ctx, in.ProjectID, in.UserID)
		if err != nil {
			return platformToolError(err), UserSessionsOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d live session(s).", len(list))
		for _, s := range list {
			b.WriteString("\n- ")
			b.WriteString(sessionLine(s))
		}
		return okResult(b.String()), UserSessionsOutput{Sessions: list}, nil
	}
}

// ListProjectSessionsInput is the input for skycloak_list_project_sessions.
type ListProjectSessionsInput struct {
	ProjectID    string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	SignInMethod string `json:"sign_in_method,omitempty" jsonschema:"only sessions that began with this sign-in method: password, passkey, federated, recovery_code or unknown"`
	Region       string `json:"region,omitempty" jsonschema:"filter by a two-letter country code in either case (lowercase in regions, uppercase in each session's country), or use lowercase unknown"`
	Query        string `json:"query,omitempty" jsonschema:"only sessions of users whose email address contains this, in any case"`
	Limit        int    `json:"limit,omitempty" jsonschema:"the most sessions to return, 1 to 100; 50 when left out"`
	Cursor       string `json:"cursor,omitempty" jsonschema:"the next_cursor of the previous page; leave out for the first page"`
}

func listProjectSessionsHandler(api SessionsAPI) mcp.ToolHandlerFor[ListProjectSessionsInput, platform.SessionPage] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ListProjectSessionsInput) (*mcp.CallToolResult, platform.SessionPage, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.SessionPage{}, nil
		case in.Limit < 0 || in.Limit > 100:
			return errResult("limit must be between 1 and 100"), platform.SessionPage{}, nil
		}
		page, err := api.ListProjectSessions(ctx, in.ProjectID, platform.SessionQuery{
			SignInMethod: in.SignInMethod,
			Region:       in.Region,
			Query:        in.Query,
			Limit:        in.Limit,
			Cursor:       in.Cursor,
		})
		if err != nil {
			return platformToolError(err), platform.SessionPage{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d live session(s) of %d person(s); %d on this page.", page.Total, page.People, len(page.Sessions))
		for _, s := range page.Sessions {
			who := "user " + s.UserID
			if s.Email != "" {
				who = fmt.Sprintf("%s (%s)", s.Email, who)
			}
			fmt.Fprintf(&b, "\n- %s: %s", who, sessionLine(s.UserSession))
		}
		if page.NextCursor != "" {
			b.WriteString("\nMore follow: pass next_cursor back as cursor.")
		}
		return okResult(b.String()), page, nil
	}
}

// EndUserSessionInput is the input for skycloak_end_user_session.
type EndUserSessionInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	UserID    string `json:"user_id" jsonschema:"the user ID the session belongs to"`
	SessionID string `json:"session_id" jsonschema:"the session ID, as shown by skycloak_list_user_sessions"`
	Confirm   bool   `json:"confirm" jsonschema:"must be true to confirm ending the session"`
}

func endUserSessionHandler(api SessionsAPI) mcp.ToolHandlerFor[EndUserSessionInput, struct{}] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in EndUserSessionInput) (*mcp.CallToolResult, struct{}, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), struct{}{}, nil
		case in.UserID == "":
			return errResult("user_id is required"), struct{}{}, nil
		case in.SessionID == "":
			return errResult("session_id is required"), struct{}{}, nil
		case !in.Confirm:
			return errResult("Refusing to end the session: set confirm=true. The user is signed out of it at once and its refresh tokens stop working."), struct{}{}, nil
		}
		if err := api.EndUserSession(ctx, in.ProjectID, in.UserID, in.SessionID); err != nil {
			return platformToolError(err), struct{}{}, nil
		}
		return okResult("Ended session " + in.SessionID + ". The user's other sessions are unchanged."), struct{}{}, nil
	}
}

func signOutUserEverywhereHandler(api SessionsAPI) mcp.ToolHandlerFor[SignOutUserInput, struct{}] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SignOutUserInput) (*mcp.CallToolResult, struct{}, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), struct{}{}, nil
		case in.UserID == "":
			return errResult("user_id is required"), struct{}{}, nil
		case !in.Confirm:
			return errResult("Refusing to sign the user out everywhere: set confirm=true. Every session and token of the user ends at once; their credentials stay."), struct{}{}, nil
		}
		if err := api.SignOutUserEverywhere(ctx, in.ProjectID, in.UserID); err != nil {
			return platformToolError(err), struct{}{}, nil
		}
		return okResult("Signed user " + in.UserID + " out everywhere. They can sign in again."), struct{}{}, nil
	}
}

// SignOutUserInput is the input for skycloak_sign_out_user_everywhere.
type SignOutUserInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	UserID    string `json:"user_id" jsonschema:"the user ID"`
	Confirm   bool   `json:"confirm" jsonschema:"must be true to confirm signing the user out everywhere"`
}

// sessionLine is one session as a line of text. The address is shown only when
// the API answered one.
func sessionLine(s platform.UserSession) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s, %s on %s (%s)", s.ID, s.Browser, s.OS, s.Device)
	if s.IPAddress != "" {
		fmt.Fprintf(&b, ", address %s", s.IPAddress)
	}
	fmt.Fprintf(&b, ", %s, %s, %s", s.City, s.Subdivision, s.Country)
	fmt.Fprintf(&b, ", signed in by %s at %s, last active %s",
		s.SignInMethod, s.CreatedAt.UTC().Format("2006-01-02 15:04Z"), s.LastActiveAt.UTC().Format("2006-01-02 15:04Z"))
	if len(s.ClientIDs) > 0 {
		fmt.Fprintf(&b, ", apps %s", strings.Join(s.ClientIDs, " "))
	}
	if s.Current {
		b.WriteString(", most recently active")
	}
	return b.String()
}
