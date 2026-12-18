package tools

import (
	"encoding/base64"
	"slices"
	"strings"
	"testing"
)

func TestSetLookImage(t *testing.T) {
	l := newStubLook()
	data := onePixelPNG(t)
	b64 := base64.StdEncoding.EncodeToString(data)
	res, out, _ := setLookImageHandler(l)(t.Context(), nil, SetLookImageInput{ProjectID: "p1", Image: "logo_icon_dark", ImageBase64: b64, Confirm: true})
	if res.IsError || !slices.Equal(l.calls, []string{"set-image p1 logo_icon_dark"}) || l.sentType != "image/png" || out.LogoIconDarkURL == "" {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
	if txt := strings.ToLower(resultText(res)); strings.Contains(txt, "tenant") || strings.Contains(txt, "logo icon dark") == false {
		t.Fatalf("text=%q", txt)
	}
}

func TestSetLookImageSVG(t *testing.T) {
	l := newStubLook()
	svg := base64.StdEncoding.EncodeToString([]byte(`<?xml version="1.0"?><svg xmlns="http://www.w3.org/2000/svg"></svg>`))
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
		"no project":    {Image: "logo", ImageBase64: b64, Confirm: true},
		"unknown image": {ProjectID: "p1", Image: "banner", ImageBase64: b64, Confirm: true},
		"no confirm":    {ProjectID: "p1", Image: "logo", ImageBase64: b64},
		"no file":       {ProjectID: "p1", Image: "logo", Confirm: true},
		"bad base64":    {ProjectID: "p1", Image: "logo", ImageBase64: "!!!", Confirm: true},
		"not an image":  {ProjectID: "p1", Image: "logo", ImageBase64: base64.StdEncoding.EncodeToString([]byte("hello")), Confirm: true},
		"over 512 KB":   {ProjectID: "p1", Image: "logo", ImageBase64: big, Confirm: true},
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
	l := newStubLook()
	res, _, _ := removeLookImageHandler(l)(t.Context(), nil, RemoveLookImageInput{ProjectID: "p1", Image: "favicon", Confirm: true})
	if res.IsError || !slices.Equal(l.calls, []string{"remove-image p1 favicon"}) {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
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
