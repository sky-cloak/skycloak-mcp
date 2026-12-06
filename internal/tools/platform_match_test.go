package tools

import (
	"context"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

const projectIDForTest = "0a1b2c3d-0000-4000-8000-000000000001"

// stubMatch records what the match tool sends and answers what the test set.
type stubMatch struct {
	suggestion platform.LookSuggestion
	err        error
	project    string
	address    string
	calls      int
}

func (s *stubMatch) MatchLook(_ context.Context, p, a string) (platform.LookSuggestion, error) {
	s.calls++
	s.project, s.address = p, a
	return s.suggestion, s.err
}

func textOf(res *mcp.CallToolResult) string {
	var b strings.Builder
	for _, c := range res.Content {
		if t, ok := c.(*mcp.TextContent); ok {
			b.WriteString(t.Text)
		}
	}
	return b.String()
}

func TestMatchLookReturnsSuggestionAndSaysItOnce(t *testing.T) {
	logo := base64.StdEncoding.EncodeToString(make([]byte, 2048))
	api := &stubMatch{suggestion: platform.LookSuggestion{
		Logo:    &platform.SuggestedLogo{Type: "image/png", File: logo},
		Colors:  &platform.SuggestedColors{Primary: "#112233", Background: "#ffffff", Candidates: []string{"#112233", "#abcdef"}},
		Missing: []string{"font"},
	}}
	res, out, err := matchLookHandler(api)(t.Context(), nil, MatchLookInput{ProjectID: projectIDForTest, URL: " https://example.test "})
	if err != nil || res.IsError {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if api.project != projectIDForTest || api.address != " https://example.test " || api.calls != 1 {
		t.Fatalf("sent %q %q, %d call(s)", api.project, api.address, api.calls)
	}
	if out.Logo == nil || out.Logo.File != logo || out.Colors.Primary != "#112233" {
		t.Fatalf("structured result lost data: %+v", out)
	}
	text := textOf(res)
	for _, want := range []string{"Nothing was saved", "image/png", "about 2 KB", "#112233", "#abcdef", "Not found: font."} {
		if !strings.Contains(text, want) {
			t.Errorf("text missing %q: %s", want, text)
		}
	}
	if strings.Contains(text, logo) {
		t.Error("the logo's bytes are in the text")
	}
}

func TestMatchLookNeedsProjectAndAddress(t *testing.T) {
	api := &stubMatch{}
	for _, in := range []MatchLookInput{{URL: "https://example.test"}, {ProjectID: projectIDForTest, URL: "  "}} {
		res, _, _ := matchLookHandler(api)(t.Context(), nil, in)
		if !res.IsError {
			t.Errorf("%+v was not refused", in)
		}
	}
	if api.calls != 0 {
		t.Fatalf("the API was called %d time(s)", api.calls)
	}
}

func TestMatchLookFailures(t *testing.T) {
	cases := []struct {
		name string
		err  *platform.APIError
		want string
	}{
		{"unreachable", &platform.APIError{StatusCode: 502, Code: "site_unreachable", Message: "The site could not be read."}, "Try another address"},
		{"nothing found", &platform.APIError{StatusCode: 422, Code: "nothing_found", Message: "No logo, color or font found."}, "Try another address"},
		{"bad address", &platform.APIError{StatusCode: 400, Code: "invalid_field", Message: "url must be https.", Field: "url"}, "url must be https."},
		{"rate limited", &platform.APIError{StatusCode: 429, Code: "rate_limited", Message: "Too many matches."}, "wait and retry"},
		{"no such project", &platform.APIError{StatusCode: 404, Code: "not_found", Message: "No such project."}, "Not found."},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res, _, err := matchLookHandler(&stubMatch{err: tc.err})(t.Context(), nil, MatchLookInput{ProjectID: projectIDForTest, URL: "https://example.test"})
			if err != nil || !res.IsError {
				t.Fatalf("err=%v res=%+v", err, res)
			}
			text := textOf(res)
			if !strings.Contains(text, tc.want) || !strings.Contains(text, tc.err.Message) {
				t.Errorf("text %q lacks %q or the API's message", text, tc.want)
			}
			if strings.Contains(strings.ToLower(text), "tenant") {
				t.Errorf("text says tenant: %s", text)
			}
		})
	}
}

// The match tool saves nothing, so it is offered read-only, and it is marked
// as reaching outside the Platform.
func TestMatchLookIsReadOnlyAndOpenWorld(t *testing.T) {
	if !slices.Contains(platformToolNames(t, stubPlatform{}, false), "skycloak_match_look") {
		t.Fatal("skycloak_match_look missing in read-only mode")
	}
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	registerPlatformMatch(s, &stubMatch{})
	ct, st := mcp.NewInMemoryTransports()
	if _, err := s.Connect(t.Context(), st, nil); err != nil {
		t.Fatal(err)
	}
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	list, err := cs.ListTools(t.Context(), nil)
	if err != nil || len(list.Tools) != 1 {
		t.Fatalf("tools=%v err=%v", list, err)
	}
	a := list.Tools[0].Annotations
	if !a.ReadOnlyHint || a.OpenWorldHint == nil || !*a.OpenWorldHint {
		t.Errorf("annotations = %+v", a)
	}
	for _, w := range []string{"tenant", "plan", "price", "$"} {
		if strings.Contains(strings.ToLower(list.Tools[0].Description), w) {
			t.Errorf("description names %q", w)
		}
	}
}
