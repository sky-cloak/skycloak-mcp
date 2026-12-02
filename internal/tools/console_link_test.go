package tools

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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

func TestPreviewLookLinksToTheLookTab(t *testing.T) {
	l := newStubLook()
	res, out, err := previewLookHandler(l, "https://console.example.test")(t.Context(), nil, PreviewLookInput{ProjectID: "p 1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%q err=%v", resultText(res), err)
	}
	const link = "https://console.example.test/projects/p%201/sign-in/look"
	if out.ConsoleURL != link || len(res.Content) != 2 {
		t.Fatalf("out=%+v content=%d", out, len(res.Content))
	}
	if txt := res.Content[1].(*mcp.TextContent).Text; !strings.Contains(txt, link) || strings.Contains(txt, l.html) {
		t.Fatalf("link text = %q", txt)
	}
	if !strings.Contains(res.Content[0].(*mcp.TextContent).Text, l.html) || out.HTML != l.html {
		t.Fatal("the HTML changed")
	}
}

// With no console address the result is what it was before the setting existed.
func TestPreviewLookWithoutConsoleAddressHasNoLink(t *testing.T) {
	l := newStubLook()
	res, out, err := previewLookHandler(l, "")(t.Context(), nil, PreviewLookInput{ProjectID: "p1"})
	if err != nil || res.IsError || len(res.Content) != 1 || out.ConsoleURL != "" {
		t.Fatalf("res=%+v out=%+v err=%v", res, out, err)
	}
	if strings.Contains(resultText(res), "console") {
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
