package platform

import (
	"context"
	"strings"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// SuggestedLogo is a logo found on a site, which passes the checks of a logo upload.
type SuggestedLogo struct {
	Type string `json:"type" jsonschema:"the file's type: image/png, image/jpeg or image/svg+xml"`
	File string `json:"file" jsonschema:"the file, in base64, at most 512 KB"`
}

// SuggestedColors are the colors found on a site, each as # and six hex digits.
type SuggestedColors struct {
	Primary    string   `json:"primary" jsonschema:"the suggested primary color"`
	Background string   `json:"background,omitempty" jsonschema:"the site's background color, when it names one"`
	Text       string   `json:"text,omitempty" jsonschema:"the site's text color, when it names one"`
	Candidates []string `json:"candidates" jsonschema:"up to 8 colors the site uses, the primary first"`
}

// LookSuggestion is what a site suggests for a project's look. Nothing is saved.
type LookSuggestion struct {
	Logo    *SuggestedLogo   `json:"logo,omitempty" jsonschema:"the logo, when the site gave one that passes the upload's checks"`
	Colors  *SuggestedColors `json:"colors,omitempty" jsonschema:"the colors, when the site gave some"`
	Font    string           `json:"font,omitempty" jsonschema:"the bundled font the site names first in its font stack, when it names one"`
	Missing []string         `json:"missing" jsonschema:"the parts the site did not give, in the order logo, colors, font"`
}

func suggestionFromAPI(s *platformclient.BrandingSuggestion) LookSuggestion {
	out := LookSuggestion{Missing: []string{}}
	for _, m := range s.Missing {
		out.Missing = append(out.Missing, string(m))
	}
	if s.Logo != nil {
		out.Logo = &SuggestedLogo{Type: string(s.Logo.Type), File: s.Logo.File}
	}
	if s.Colors != nil {
		c := &SuggestedColors{Primary: s.Colors.Primary, Candidates: append([]string{}, s.Colors.Candidates...)}
		if s.Colors.Background != nil {
			c.Background = *s.Colors.Background
		}
		if s.Colors.Text != nil {
			c.Text = *s.Colors.Text
		}
		out.Colors = c
	}
	if s.Font != nil {
		out.Font = string(*s.Font)
	}
	return out
}

// MatchLook reads the website at address and returns what it suggests for the
// project's look. The API reads the site and saves nothing.
func (c *Client) MatchLook(ctx context.Context, projectID, address string) (LookSuggestion, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookSuggestion{}, err
	}
	resp, err := c.gen.ProjectBrandingMatchWithResponse(ctx, ws, pid, platformclient.BrandingMatch{Url: strings.TrimSpace(address)})
	if err != nil {
		return LookSuggestion{}, err
	}
	if resp.JSON200 == nil {
		return LookSuggestion{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return suggestionFromAPI(resp.JSON200), nil
}
