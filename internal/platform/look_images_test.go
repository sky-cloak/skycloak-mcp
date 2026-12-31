package platform

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
)

const imagesLookBody = `{"primaryColor":"#112233","accentColor":"#1d64f2","backgroundColor":"#ffffff","textColor":"#18181b","font":"inter","layout":"card","corners":"rounded","links":[],"logoUrl":"https://acme.example.test/logo","logoDarkUrl":null,"logoIconUrl":"https://acme.example.test/icon","logoIconDarkUrl":null,"faviconUrl":null,"faviconDarkUrl":"https://acme.example.test/favicon-dark"}`

var lookImageRoutes = map[string]string{
	"logo":           "/branding/logo",
	"logo_dark":      "/branding/logo-dark",
	"logo_icon":      "/branding/logo-icon",
	"logo_icon_dark": "/branding/logo-icon-dark",
	"favicon":        "/branding/favicon",
	"favicon_dark":   "/branding/favicon-dark",
}

func TestLookImageRoutes(t *testing.T) {
	for _, kind := range LookImageKinds {
		t.Run(kind, func(t *testing.T) {
			var sent []string
			var types []string
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/v1/workspaces" {
					writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
					return
				}
				b, _ := io.ReadAll(r.Body)
				sent = append(sent, r.Method+" "+r.URL.Path+" "+string(b))
				types = append(types, r.Header.Get("Content-Type"))
				writeJSON(w, 200, imagesLookBody)
			})
			prefix := "/v1/workspaces/" + wsID + "/projects/" + projID
			look, err := c.SetLookImage(context.Background(), projID, kind, "image/png", []byte("file"))
			if err != nil || look.LogoIconURL != "https://acme.example.test/icon" || look.LogoDarkURL != "" || look.FaviconDarkURL != "https://acme.example.test/favicon-dark" {
				t.Fatalf("look=%+v err=%v", look, err)
			}
			if _, err := c.RemoveLookImage(context.Background(), projID, kind); err != nil {
				t.Fatal(err)
			}
			route := prefix + lookImageRoutes[kind]
			if len(sent) != 2 || sent[0] != "PUT "+route+" file" || sent[1] != "DELETE "+route+" " || types[0] != "image/png" {
				t.Fatalf("sent=%q types=%v", sent, types)
			}
		})
	}
}

func TestLookImageRefusals(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 413, `{"code":"image_too_large","message":"The file is larger than 512 KB.","field":"logoIcon"}`)
	})
	_, err := c.SetLookImage(context.Background(), projID, "logo_icon", "image/png", []byte("file"))
	if e, ok := AsAPIError(err); !ok || e.StatusCode != 413 || e.Message != "The file is larger than 512 KB." {
		t.Fatalf("err = %v", err)
	}
	if _, err := c.SetLookImage(context.Background(), projID, "banner", "image/png", nil); err == nil {
		t.Fatal("an unknown image was sent")
	}
	if _, err := c.RemoveLookImage(context.Background(), projID, "banner"); err == nil {
		t.Fatal("an unknown image was removed")
	}
}

func TestListLookPresetsKeepsLightAndDark(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeJSON(w, 200, `{"presets":[{"id":"ink","name":"Ink","primaryColor":"#111111","accentColor":"#222222","backgroundColor":"#ffffff","textColor":"#000000","font":"inter","light":{"page":"#ffffff","card":"#fafafa","text":"#000000","link":"#111111","focus":"#111111","button":"#111111","hover":"#222222"},"dark":{"page":"#050505","card":"#101010","text":"#eeeeee","link":"#cccccc","focus":"#cccccc","button":"#dddddd","hover":"#ffffff"}}]}`)
	})
	ps, err := c.ListLookPresets(context.Background(), projID)
	if err != nil || len(ps) != 1 || ps[0].Light.Card != "#fafafa" || ps[0].Dark.Page != "#050505" {
		t.Fatalf("ps=%+v err=%v", ps, err)
	}
}

// Every read of a look carries the API's contrast of the logo the dark page
// shows, and none when the API says null or leaves it out.
func TestLookKeepsTheDarkPageLogoContrast(t *testing.T) {
	const failing = `{"mode":"dark","foreground":"logo","background":"page","ratio":1.25,"minimum":3,"passes":false}`
	const passing = `{"mode":"dark","foreground":"logo","background":"page","ratio":18.1,"minimum":3,"passes":true}`
	cases := []struct {
		name, fields, text string
		want               *LookContrast
	}{
		{
			"dark logo", `"logoDarkUrl":"https://acme.example.test/logo-dark","darkPageLogoContrast":` + passing,
			"dark logo https://acme.example.test/logo-dark, dark logo contrast on the dark page 18.10 (needs 3.0, passes)",
			&LookContrast{Mode: "dark", Foreground: "logo", Background: "page", Ratio: 18.1, Minimum: 3, Passes: true},
		},
		{
			"logo only", `"logoDarkUrl":null,"darkPageLogoContrast":` + failing,
			"logo https://acme.example.test/logo, logo contrast on the dark page 1.25 (needs 3.0, fails)",
			&LookContrast{Mode: "dark", Foreground: "logo", Background: "page", Ratio: 1.25, Minimum: 3},
		},
		{"null", `"logoDarkUrl":null,"darkPageLogoContrast":null`, "", nil},
		{"absent", `"logoDarkUrl":null`, "", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			branding := `{"primaryColor":"#112233","accentColor":"#1d64f2","backgroundColor":"#ffffff","textColor":"#18181b","font":"inter","layout":"card","corners":"rounded","links":[],"logoUrl":"https://acme.example.test/logo",` + tc.fields + `}`
			c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/v1/workspaces":
					writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
				case strings.HasSuffix(r.URL.Path, "/branding/draft"):
					writeJSON(w, 200, `{"branding":`+branding+`,"changeCount":0,"palette":{"light":{},"dark":{}},"contrast":[]}`)
				default:
					writeJSON(w, 200, branding)
				}
			})
			ctx := context.Background()
			live, liveErr := c.GetLook(ctx, projID)
			draft, draftErr := c.GetLookDraft(ctx, projID)
			set, setErr := c.SetLookImage(ctx, projID, "logo_dark", "image/png", []byte("file"))
			removed, removeErr := c.RemoveLookImage(ctx, projID, "logo_dark")
			if err := errors.Join(liveErr, draftErr, setErr, removeErr); err != nil {
				t.Fatal(err)
			}
			for name, l := range map[string]Look{"live": live, "draft": draft.Look, "set": set, "removed": removed} {
				got := l.DarkPageLogoContrast
				if (got == nil) != (tc.want == nil) || got != nil && *got != *tc.want {
					t.Errorf("%s: contrast = %+v, want %+v", name, got, tc.want)
				}
				if s := l.String(); !strings.Contains(s, tc.text) || tc.want == nil && strings.Contains(s, "contrast") {
					t.Errorf("%s: text = %q", name, s)
				}
			}
		})
	}
}
