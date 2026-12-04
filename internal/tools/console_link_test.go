package tools

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

func TestParseConsoleURL(t *testing.T) {
	for _, tc := range []struct {
		in, want string
		bad      bool
	}{
		{in: "", want: ""},
		{in: "  ", want: ""},
		{in: "https://console.example.test", want: "https://console.example.test"},
		{in: "https://console.example.test/", want: "https://console.example.test"},
		{in: "https://console.example.test///", want: "https://console.example.test"},
		{in: "http://localhost:5173/", want: "http://localhost:5173"},
		{in: "console.example.test", bad: true},
		{in: "/projects", bad: true},
		{in: "ftp://console.example.test", bad: true},
		{in: "https://", bad: true},
		{in: "https://console.example.test/?a=b", bad: true},
		{in: "https://console.example.test/#x", bad: true},
		{in: "https://user:pw@console.example.test", bad: true},
		{in: "https://console .example.test", bad: true},
	} {
		got, err := ParseConsoleURL(tc.in)
		if (err != nil) != tc.bad || got != tc.want {
			t.Errorf("ParseConsoleURL(%q) = %q, %v; want %q, bad=%t", tc.in, got, err, tc.want, tc.bad)
		}
	}
}

func TestLookTabLink(t *testing.T) {
	for _, tc := range []struct{ base, id, want string }{
		{"https://console.example.test", "p1", "https://console.example.test/projects/p1/sign-in/look"},
		{"https://console.example.test/", "p1", "https://console.example.test/projects/p1/sign-in/look"},
		{"https://console.example.test/app", "a/b?c#d", "https://console.example.test/app/projects/a%2Fb%3Fc%23d/sign-in/look"},
		{"", "p1", ""},
	} {
		if got := lookTabLink(tc.base, tc.id); got != tc.want {
			t.Errorf("lookTabLink(%q, %q) = %q, want %q", tc.base, tc.id, got, tc.want)
		}
	}
}

// noDocument fails when s holds an HTML document or page markup.
func noDocument(t *testing.T, what, s string) {
	t.Helper()
	low := strings.ToLower(s)
	for _, m := range []string{"<!doctype", "<html", "<body", "<head", "<title", "<div"} {
		if strings.Contains(low, m) {
			t.Errorf("%s holds page markup %q: %s", what, m, s)
		}
	}
}

func TestPreviewLookLinksToTheLookTabForEveryTarget(t *testing.T) {
	const link = "https://console.example.test/projects/p%201/sign-in/look"
	for _, target := range append([]string{""}, platform.LookPreviewTargets...) {
		l := newStubLook()
		l.draft.Look.Layout = "split"
		l.draft.Contrast = []platform.LookContrast{{Mode: "light", Passes: true}, {Mode: "dark", Passes: false}}
		res, out, err := previewLookHandler(l, "https://console.example.test")(t.Context(), nil, PreviewLookInput{ProjectID: "p 1", Target: target})
		if err != nil || res.IsError {
			t.Fatalf("target %q: res=%q err=%v", target, resultText(res), err)
		}
		if out.ConsoleURL != link || len(res.Content) != 1 || !strings.Contains(resultText(res), link) {
			t.Fatalf("target %q: out=%+v text=%q", target, out, resultText(res))
		}
		if out.Status != "draft" || out.Layout != "split" || out.Contrast != "fail" || out.ChangeCount != 2 {
			t.Fatalf("target %q: summary fields = %+v", target, out)
		}
		for _, w := range []string{"draft", "layout split", "contrast fail"} {
			if !strings.Contains(out.Summary, w) || !strings.Contains(resultText(res), w) {
				t.Errorf("target %q: summary %q lacks %q", target, out.Summary, w)
			}
		}
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		noDocument(t, "text of "+target, resultText(res))
		noDocument(t, "structured output of "+target, string(raw))
		if strings.Contains(link, "token") || strings.Contains(link, "?") {
			t.Fatalf("link %q is not plain", link)
		}
		if len(l.calls) != 1 || l.calls[0] != "draft p 1" {
			t.Fatalf("target %q: calls = %v", target, l.calls)
		}
	}
}

func TestPreviewLookSaysLiveWhenTheDraftMatches(t *testing.T) {
	l := newStubLook()
	l.draft.ChangeCount = 0
	l.draft.Contrast = []platform.LookContrast{{Passes: true}}
	_, out, _ := previewLookHandler(l, "https://console.example.test")(t.Context(), nil, PreviewLookInput{ProjectID: "p1"})
	if out.Status != "live" || out.Contrast != "pass" || out.Layout != "card" {
		t.Fatalf("out = %+v", out)
	}
}

// With no console address the result still has the summary, and no link.
func TestPreviewLookWithoutConsoleAddressHasNoLink(t *testing.T) {
	l := newStubLook()
	res, out, err := previewLookHandler(l, "")(t.Context(), nil, PreviewLookInput{ProjectID: "p1"})
	if err != nil || res.IsError || len(res.Content) != 1 || out.ConsoleURL != "" || out.Summary == "" {
		t.Fatalf("res=%+v out=%+v err=%v", res, out, err)
	}
	if strings.Contains(resultText(res), "http") {
		t.Fatalf("text = %q", resultText(res))
	}
}

func TestRegisterPlatformPassesTheConsoleAddress(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, stubPlatform{stubLook: newStubLook()}, true, WithConsoleURL("https://console.example.test"))
	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(t.Context(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: "skycloak_preview_look", Arguments: map[string]any{"project_id": "p1"}})
	if err != nil || res.IsError || !strings.Contains(resultText(res), "https://console.example.test/projects/p1/sign-in/look") {
		t.Fatalf("res=%v err=%v", res, err)
	}
}
