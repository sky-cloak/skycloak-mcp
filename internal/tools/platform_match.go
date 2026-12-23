package tools

import (
	"context"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// MatchAPI is the part of the Platform client the match tool uses.
type MatchAPI interface {
	MatchLook(ctx context.Context, projectID, address string) (platform.LookSuggestion, error)
}

// MatchLookInput is the input for skycloak_match_look.
type MatchLookInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	URL       string `json:"url" jsonschema:"the address of the website to read: https, with a host, no user name or password, at most 2048 characters"`
}

func registerPlatformMatch(s *mcp.Server, api MatchAPI) {
	addTool(s, &mcp.Tool{
		Name: "skycloak_match_look",
		Description: "Read a website and suggest a logo, colors and a bundled font for a project's look. The address must be https. " +
			"The API reads the page without running its scripts and sends the site nothing of the project. " +
			"Nothing is saved and the look draft does not change: the suggestion is for the person to review, and the color and font fields can then be set with skycloak_save_look_draft. " +
			"A part the site did not give is named in missing. A site that cannot be read, or that gave nothing to suggest, is an error. A project may match 10 times an hour.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(true), ReadOnlyHint: true, Title: "Match look to a website"},
	}, matchLookHandler(api))
}

func matchLookHandler(api MatchAPI) mcp.ToolHandlerFor[MatchLookInput, platform.LookSuggestion] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in MatchLookInput) (*mcp.CallToolResult, platform.LookSuggestion, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.LookSuggestion{}, nil
		case strings.TrimSpace(in.URL) == "":
			return errResult("url is required"), platform.LookSuggestion{}, nil
		}
		sug, err := api.MatchLook(ctx, in.ProjectID, in.URL)
		if err != nil {
			return matchToolError(err), platform.LookSuggestion{}, nil
		}
		return okResult(suggestionText(sug)), sug, nil
	}
}

// matchToolError adds what the two failures of a match mean to the API's own
// message: neither changed anything, and only another address can help.
func matchToolError(err error) *mcp.CallToolResult {
	res := platformToolError(err)
	apiErr, ok := platform.AsAPIError(err)
	if !ok {
		return res
	}
	var hint string
	switch {
	case apiErr.StatusCode == 502 && apiErr.Code == "site_unreachable":
		hint = "The site could not be read. Nothing was changed. Try another address."
	case apiErr.StatusCode == 422 && apiErr.Code == "nothing_found":
		hint = "The site gave no logo, color or font to suggest. Nothing was changed. Try another address."
	default:
		return res
	}
	return errResult(hint + " " + apiErr.Message)
}

// suggestionText says what was found and what was missing, once. The logo's
// bytes stay in the structured result.
func suggestionText(s platform.LookSuggestion) string {
	var b strings.Builder
	b.WriteString("Suggestion from the site. Nothing was saved.")
	if s.Logo != nil {
		size := base64.StdEncoding.DecodedLen(len(s.Logo.File)) - strings.Count(s.Logo.File[max(0, len(s.Logo.File)-2):], "=")
		fmt.Fprintf(&b, "\nLogo: %s, about %d KB, in the structured result.", s.Logo.Type, (size+1023)/1024)
	}
	if s.Colors != nil {
		fmt.Fprintf(&b, "\nPrimary color: %s.", s.Colors.Primary)
		if s.Colors.Background != "" {
			fmt.Fprintf(&b, " Background: %s.", s.Colors.Background)
		}
		if s.Colors.Text != "" {
			fmt.Fprintf(&b, " Text: %s.", s.Colors.Text)
		}
		if len(s.Colors.Candidates) > 0 {
			fmt.Fprintf(&b, " Candidates: %s.", strings.Join(s.Colors.Candidates, ", "))
		}
	}
	if s.Font != "" {
		fmt.Fprintf(&b, "\nFont: %s.", s.Font)
	}
	if len(s.Missing) > 0 {
		fmt.Fprintf(&b, "\nNot found: %s.", strings.Join(s.Missing, ", "))
	}
	return b.String()
}
