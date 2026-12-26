package tools

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

func TestSetLookImage(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(onePixelPNG(t))
	for _, kind := range platform.LookImageKinds {
		t.Run(kind, func(t *testing.T) {
			l := newStubLook()

			res, out, _ := setLookImageHandler(l)(t.Context(), nil, SetLookImageInput{ProjectID: "p1", Image: kind, ImageBase64: b64, Confirm: true})
			if res.IsError || !slices.Equal(l.calls, []string{"set-image p1 " + kind}) || l.sentType != "image/png" || out.LogoIconDarkURL == "" {
				t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
			}
			if txt := strings.ToLower(resultText(res)); strings.Contains(txt, "tenant") || !strings.Contains(txt, strings.ReplaceAll(kind, "_", " ")) {
				t.Fatalf("text=%q", txt)
			}
		})
	}
}

func TestSetLookImageSVG(t *testing.T) {
	l := newStubLook()
	svg := base64.StdEncoding.EncodeToString([]byte(`<?xml version="1.0"?><!--` + strings.Repeat("x", 2048) + `--><!DOCTYPE svg><svg xmlns="http://www.w3.org/2000/svg"></svg>`))
	res, _, _ := setLookImageHandler(l)(t.Context(), nil, SetLookImageInput{ProjectID: "p1", Image: "favicon", ImageBase64: svg, Confirm: true})
	if res.IsError || l.sentType != "image/svg+xml" {
		t.Fatalf("res=%q type=%q", resultText(res), l.sentType)
	}
}

// Nothing reaches the API for a call the tool can refuse itself.
func TestSetLookImageRefusals(t *testing.T) {
	b64 := base64.StdEncoding.EncodeToString(onePixelPNG(t))
	big := base64.StdEncoding.EncodeToString(make([]byte, 600<<10))
	cases := map[string]SetLookImageInput{
		"no project":      {Image: "logo", ImageBase64: b64, Confirm: true},
		"unknown image":   {ProjectID: "p1", Image: "banner", ImageBase64: b64, Confirm: true},
		"no confirm":      {ProjectID: "p1", Image: "logo", ImageBase64: b64},
		"no file":         {ProjectID: "p1", Image: "logo", Confirm: true},
		"bad base64":      {ProjectID: "p1", Image: "logo", ImageBase64: "!!!", Confirm: true},
		"embedded SVG":    {ProjectID: "p1", Image: "logo", ImageBase64: base64.StdEncoding.EncodeToString([]byte("<html><svg/></html>")), Confirm: true},
		"text before SVG": {ProjectID: "p1", Image: "logo", ImageBase64: base64.StdEncoding.EncodeToString([]byte("hello <svg/>")), Confirm: true},
		"not an image":    {ProjectID: "p1", Image: "logo", ImageBase64: base64.StdEncoding.EncodeToString([]byte("hello")), Confirm: true},
		"over 512 KB":     {ProjectID: "p1", Image: "logo", ImageBase64: big, Confirm: true},
	}
	for name, in := range cases {
		l := newStubLook()
		res, _, _ := setLookImageHandler(l)(t.Context(), nil, in)
		if !res.IsError || len(l.calls) != 0 {
			t.Errorf("%s: res=%q calls=%v", name, resultText(res), l.calls)
		}
	}
}

func TestRemoveLookImage(t *testing.T) {
	for _, kind := range platform.LookImageKinds {
		t.Run(kind, func(t *testing.T) {
			l := newStubLook()
			res, _, _ := removeLookImageHandler(l)(t.Context(), nil, RemoveLookImageInput{ProjectID: "p1", Image: kind, Confirm: true})
			if res.IsError || !slices.Equal(l.calls, []string{"remove-image p1 " + kind}) {
				t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
			}
		})
	}
	for name, in := range map[string]RemoveLookImageInput{
		"no project":    {Image: "logo", Confirm: true},
		"unknown image": {ProjectID: "p1", Image: "banner", Confirm: true},
		"no confirm":    {ProjectID: "p1", Image: "logo"},
	} {
		l := newStubLook()
		res, _, _ := removeLookImageHandler(l)(t.Context(), nil, in)
		if !res.IsError || len(l.calls) != 0 {
			t.Errorf("%s: res=%q calls=%v", name, resultText(res), l.calls)
		}
	}
}

// Through a server, the live look, the draft and the answers to setting and
// removing logo_dark carry the dark logo and the contrast next to the logo.
func TestLookToolsReportTheDarkLogoAndItsContrast(t *testing.T) {
	l := newStubLook()
	l.look.LogoURL = "https://id.example.test/logo"
	l.look.LogoDarkURL = "https://id.example.test/logo-dark"
	l.look.DarkPageLogoContrast = &platform.LookContrast{Mode: "dark", Foreground: "logo", Background: "page", Ratio: 1.25, Minimum: 3}
	l.draft.Look = l.look
	cs := lookSession(t, l)
	for _, tc := range []struct {
		tool, call string
		args       map[string]any
	}{
		{"skycloak_get_look", "get p1", map[string]any{}},
		{"skycloak_get_look_draft", "draft p1", map[string]any{}},
		{"skycloak_set_look_image", "set-image p1 logo_dark", map[string]any{"image": "logo_dark", "image_base64": pngBase64, "confirm": true}},
		{"skycloak_remove_look_image", "remove-image p1 logo_dark", map[string]any{"image": "logo_dark", "confirm": true}},
	} {
		l.calls = nil
		tc.args["project_id"] = "p1"
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
		if err != nil {
			t.Fatalf("%s: %v", tc.tool, err)
		}
		if res.IsError || !slices.Equal(l.calls, []string{tc.call}) {
			t.Fatalf("%s: res=%q calls=%v", tc.tool, resultText(res), l.calls)
		}
		want := "logo https://id.example.test/logo, dark logo https://id.example.test/logo-dark, dark logo contrast on the dark page 1.25 (needs 3.0, fails)"
		if txt := resultText(res); !strings.Contains(txt, want) {
			t.Errorf("%s: text %q lacks %q", tc.tool, txt, want)
		}
		out := res.StructuredContent.(map[string]any)
		if look, ok := out["look"].(map[string]any); ok {
			out = look
		}
		c, _ := out["dark_page_logo_contrast"].(map[string]any)
		if out["logo_url"] != l.look.LogoURL || out["logo_dark_url"] != l.look.LogoDarkURL || c["ratio"] != 1.25 || c["minimum"] != 3.0 || c["passes"] != false {
			t.Errorf("%s: structured = %v", tc.tool, out)
		}
	}
}

// With no result from the API the tools leave the contrast out.
func TestLookToolsLeaveOutAMissingLogoContrast(t *testing.T) {
	res, err := lookSession(t, newStubLook()).CallTool(t.Context(), &mcp.CallToolParams{Name: "skycloak_get_look", Arguments: map[string]any{"project_id": "p1"}})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if _, ok := res.StructuredContent.(map[string]any)["dark_page_logo_contrast"]; ok || strings.Contains(resultText(res), "contrast") {
		t.Fatalf("structured=%v text=%q", res.StructuredContent, resultText(res))
	}
}

// Emails keep the logo, so asking to change the dark logo names the sign-in page only.
func TestDarkLogoRefusalLeavesOutEmails(t *testing.T) {
	for kind, emails := range map[string]bool{"logo": true, "logo_dark": false} {
		l := newStubLook()
		set, _, _ := setLookImageHandler(l)(t.Context(), nil, SetLookImageInput{ProjectID: "p1", Image: kind})
		removed, _, _ := removeLookImageHandler(l)(t.Context(), nil, RemoveLookImageInput{ProjectID: "p1", Image: kind})
		for name, res := range map[string]*mcp.CallToolResult{"set": set, "remove": removed} {
			txt := resultText(res)
			if !res.IsError || len(l.calls) != 0 || !strings.Contains(txt, "sign-in page") || !strings.Contains(txt, "confirm=true") || strings.Contains(txt, "emails") != emails {
				t.Errorf("%s %s: text %q", name, kind, txt)
			}
		}
	}
}
