package platform

import (
	"bytes"
	"context"
	"image"
	"image/jpeg"
	"image/png"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

const draftBody = `{"branding":{"primaryColor":"#112233","accentColor":"#1d64f2","backgroundColor":"#ffffff","textColor":"#18181b","font":"inter","layout":"card","corners":"rounded","links":[{"label":"Terms","url":"https://example.test/terms"}],"logoUrl":"https://acme.example.test/logo"},"changeCount":1,"palette":{"light":{"page":"#ffffff","card":"#ffffff","text":"#18181b","link":"#112233","focus":"#112233","button":"#112233","hover":"#0f1f2f"},"dark":{"page":"#000000","card":"#111111","text":"#eeeeee","link":"#99aabb","focus":"#99aabb","button":"#112233","hover":"#0f1f2f"}},"contrast":[{"mode":"light","foreground":"text","background":"page","ratio":17.5,"minimum":4.5,"passes":true}]}`

const lookBody = `{"primaryColor":"#112233","accentColor":"#1d64f2","backgroundColor":"#ffffff","textColor":"#18181b","font":"inter","layout":"card","corners":"rounded","links":[],"updatedAt":"2026-12-01T10:00:00Z"}`

// lookHandler answers the look routes and records each request's method, path and body.
func lookHandler(sent *[]string) http.HandlerFunc {
	base := "/v1/workspaces/" + wsID + "/projects/" + projID + "/branding"
	return func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		route := r.Method + " " + r.URL.Path
		if route != "GET /v1/workspaces" {
			*sent = append(*sent, route+" "+string(b))
		}
		switch route {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "GET " + base, "POST " + base + "/publish", "POST " + base + "/restore":
			writeJSON(w, 200, lookBody)
		case "GET " + base + "/draft", "PUT " + base + "/draft", "DELETE " + base + "/draft", "POST " + base + "/draft/revert", "POST " + base + "/presets/apply":
			writeJSON(w, 200, draftBody)
		case "GET " + base + "/draft/changes":
			writeJSON(w, 200, `{"changeCount":2,"changes":[{"field":"primaryColor","live":"#1d64f2","draft":"#112233"},{"field":"productName","live":null,"draft":"Acme"}]}`)
		case "GET " + base + "/presets":
			writeJSON(w, 200, `{"presets":[{"id":"ink","name":"Ink","primaryColor":"#111111","accentColor":"#222222","backgroundColor":"#ffffff","textColor":"#000000","font":"inter"}]}`)
		case "POST " + base + "/preview":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<!doctype html><title>preview</title>"))
		default:
			http.NotFound(w, r)
		}
	}
}

func TestLookReadsAndWrites(t *testing.T) {
	var sent []string
	c := newTestClient(t, lookHandler(&sent))
	ctx := context.Background()

	look, err := c.GetLook(ctx, projID)
	if err != nil || look.PrimaryColor != "#112233" || look.Font != "inter" || look.UpdatedAt != "2026-12-01T10:00:00Z" {
		t.Fatalf("look=%+v err=%v", look, err)
	}
	d, err := c.GetLookDraft(ctx, projID)
	if err != nil || d.ChangeCount != 1 || d.Look.LogoURL == "" || len(d.Look.Links) != 1 || d.Palette.Dark.Page != "#000000" || len(d.Contrast) != 1 {
		t.Fatalf("draft=%+v err=%v", d, err)
	}
	if _, err := c.SaveLookDraft(ctx, projID, Look{PrimaryColor: "#112233", Font: "inter", ProductName: "Acme"}); err != nil {
		t.Fatal(err)
	}
	ch, err := c.ListLookChanges(ctx, projID)
	if err != nil || ch.ChangeCount != 2 || ch.Changes[0].Live != "#1d64f2" || ch.Changes[1].Live != nil || ch.Changes[1].Draft != "Acme" {
		t.Fatalf("changes=%+v err=%v", ch, err)
	}
	if _, err := c.RevertLookField(ctx, projID, "font"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.DiscardLookDraft(ctx, projID); err != nil {
		t.Fatal(err)
	}
	ps, err := c.ListLookPresets(ctx, projID)
	if err != nil || len(ps) != 1 || ps[0].ID != "ink" {
		t.Fatalf("presets=%+v err=%v", ps, err)
	}
	if _, err := c.ApplyLookPreset(ctx, projID, "ink"); err != nil {
		t.Fatal(err)
	}
	html, err := c.PreviewLook(ctx, projID, d.Look, "page", "dark")
	if err != nil || !strings.HasPrefix(html, "<!doctype html>") {
		t.Fatalf("html=%q err=%v", html, err)
	}
	if _, err := c.PublishLook(ctx, projID); err != nil {
		t.Fatal(err)
	}
	if _, err := c.RestorePreviousLook(ctx, projID); err != nil {
		t.Fatal(err)
	}

	joined := strings.Join(sent, "\n")
	for _, want := range []string{
		`PUT /v1/workspaces/` + wsID + `/projects/` + projID + `/branding/draft {`,
		`"productName":"Acme"`,
		`/draft/revert {"field":"font"}`,
		`/presets/apply {"presetId":"ink"}`,
		`"target":"page"`, `"scheme":"dark"`,
		`POST /v1/workspaces/` + wsID + `/projects/` + projID + `/branding/publish`,
		`/branding/restore`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("requests lack %s:\n%s", want, joined)
		}
	}
	// A save leaves out the colors it was not given, so they stay derived.
	for _, s := range sent {
		if strings.HasPrefix(s, "PUT ") && strings.Contains(s, "accentColor") {
			t.Errorf("save sent an accent it was not given: %s", s)
		}
	}
}

func TestLookPreviewRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 503, `{"code":"engine_unavailable","message":"The preview could not be rendered."}`)
	})
	_, err := c.PreviewLook(context.Background(), projID, Look{PrimaryColor: "#112233", Font: "system"}, "page", "")
	e, ok := AsAPIError(err)
	if !ok || e.StatusCode != 503 || e.Code != "engine_unavailable" {
		t.Fatalf("err = %v", err)
	}
}

func TestLookRefusesBadProjectID(t *testing.T) {
	var sent []string
	c := newTestClient(t, lookHandler(&sent))
	if _, err := c.GetLook(context.Background(), "nope"); err == nil || len(sent) != 0 {
		t.Fatalf("err=%v sent=%v", err, sent)
	}
}

func TestRemoveLogo(t *testing.T) {
	var sent []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		sent = append(sent, r.Method+" "+r.URL.Path)
		writeJSON(w, 200, lookBody)
	})
	look, err := c.RemoveLogo(context.Background(), projID)
	if err != nil || look.LogoURL != "" || look.PrimaryColor != "#112233" {
		t.Fatalf("look=%+v err=%v", look, err)
	}
	want := "DELETE /v1/workspaces/" + wsID + "/projects/" + projID + "/branding/logo"
	if len(sent) != 1 || sent[0] != want {
		t.Fatalf("sent = %v", sent)
	}
}

func TestRemoveLogoRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 404, `{"code":"not_found","message":"No such project."}`)
	})
	_, err := c.RemoveLogo(context.Background(), projID)
	e, ok := AsAPIError(err)
	if !ok || e.StatusCode != 404 || e.Message != "No such project." {
		t.Fatalf("err = %v", err)
	}
}

func TestBackgroundImageRoutes(t *testing.T) {
	var sent []string
	var ct string
	var body []byte
	base := "/v1/workspaces/" + wsID + "/projects/" + projID + "/branding/draft/background-image"
	png := []byte("\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x02\x00\x00\x00\x03\x08\x02\x00\x00\x00\x00\x00\x00\x00")
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		sent = append(sent, r.Method+" "+r.URL.Path)
		switch r.Method {
		case http.MethodPut:
			ct = r.Header.Get("Content-Type")
			body, _ = io.ReadAll(r.Body)
			writeJSON(w, 200, `{"contentType":"image/png","width":2,"height":3,"size":33}`)
		case http.MethodGet:
			w.Header().Set("Content-Type", "image/png")
			_, _ = w.Write(png)
		default:
			w.WriteHeader(204)
		}
	})
	img, err := c.UploadBackgroundImage(context.Background(), projID, "image/png", png)
	if err != nil || img.ContentType != "image/png" || img.Width != 2 || img.Height != 3 || ct != "image/png" || string(body) != string(png) {
		t.Fatalf("img=%+v ct=%q err=%v", img, ct, err)
	}
	if _, err := c.GetBackgroundImage(context.Background(), projID); err == nil {
		t.Fatal("a file with no pixels data should not decode as a whole image")
	}
	if err := c.DeleteBackgroundImage(context.Background(), projID); err != nil {
		t.Fatal(err)
	}
	want := []string{"PUT " + base, "GET " + base, "DELETE " + base}
	if strings.Join(sent, "|") != strings.Join(want, "|") {
		t.Fatalf("sent = %v", sent)
	}
}

func TestBackgroundImageRefusals(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		switch r.Method {
		case http.MethodPut:
			writeProblem(w, 413, `{"code":"too_large","message":"The image is larger than 2 MB.","field":"backgroundImage"}`)
		default:
			writeProblem(w, 404, `{"code":"not_found","message":"The draft has no background image."}`)
		}
	})
	_, err := c.UploadBackgroundImage(context.Background(), projID, "image/png", []byte("x"))
	if e, ok := AsAPIError(err); !ok || e.StatusCode != 413 || e.Field != "backgroundImage" {
		t.Fatalf("upload err = %v", err)
	}
	if _, err := c.GetBackgroundImage(context.Background(), projID); err == nil {
		t.Fatal("missing image read without error")
	}
	if e, ok := AsAPIError(c.DeleteBackgroundImage(context.Background(), projID)); !ok || e.StatusCode != 404 {
		t.Fatal("delete refusal not passed through")
	}
}

func TestGetBackgroundImageReadsPNGAndJPEG(t *testing.T) {
	var pngBuf, jpgBuf bytes.Buffer
	if err := png.Encode(&pngBuf, image.NewRGBA(image.Rect(0, 0, 4, 3))); err != nil {
		t.Fatal(err)
	}
	if err := jpeg.Encode(&jpgBuf, image.NewRGBA(image.Rect(0, 0, 6, 5)), nil); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		ct   string
		body []byte
		w, h int
	}{
		{"image/png", pngBuf.Bytes(), 4, 3},
		{"image/jpeg", jpgBuf.Bytes(), 6, 5},
	}
	for _, tc := range cases {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/workspaces" {
				writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
				return
			}
			w.Header().Set("Content-Type", tc.ct)
			_, _ = w.Write(tc.body)
		})
		img, err := c.GetBackgroundImage(context.Background(), projID)
		if err != nil || img.ContentType != tc.ct || img.Width != tc.w || img.Height != tc.h || img.Size != len(tc.body) {
			t.Fatalf("%s: img=%+v err=%v", tc.ct, img, err)
		}
	}
}

func TestLookBadge(t *testing.T) {
	var sent []string
	body := `{"primaryColor":"#112233","font":"inter","links":[],"showBadge":false,"mayRemoveBadge":true}`
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if r.Method == "PUT" {
			sent = append(sent, string(b))
		}
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeJSON(w, 200, `{"branding":`+body+`,"changeCount":1,"palette":{"light":{},"dark":{}},"contrast":[]}`)
	})
	d, err := c.SaveLookDraft(context.Background(), projID, Look{PrimaryColor: "#112233", Font: "inter"})
	if err != nil || len(sent) != 1 || !strings.Contains(sent[0], `"showBadge":false`) {
		t.Fatalf("sent=%v err=%v", sent, err)
	}
	if d.Look.ShowBadge || !d.Look.MayRemoveBadge {
		t.Fatalf("look = %+v", d.Look)
	}
	// An answer with no badge field is a badge that shows.
	l := lookFromAPI(&platformclient.Branding{})
	if !l.ShowBadge || l.MayRemoveBadge {
		t.Fatalf("look = %+v", l)
	}
}

func TestLookPreviewLink(t *testing.T) {
	var sent []string
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		route := r.Method + " " + r.URL.Path
		if route == "GET /v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		sent = append(sent, route+" "+string(b))
		writeJSON(w, 200, `{"url":"https://api.example.test/v1/preview-link/signed","expiresAt":"2026-12-16T10:15:00Z"}`)
	})
	link, err := c.CreateLookPreviewLink(context.Background(), projID, Look{PrimaryColor: "#112233", Font: "inter", ProductName: "Acme"}, "sign_up")
	if err != nil || link.URL != "https://api.example.test/v1/preview-link/signed" || link.ExpiresAt != "2026-12-16T10:15:00Z" {
		t.Fatalf("link=%+v err=%v", link, err)
	}
	if len(sent) != 1 || !strings.HasPrefix(sent[0], "POST /v1/workspaces/"+wsID+"/projects/"+projID+"/branding/preview-link {") {
		t.Fatalf("sent = %v", sent)
	}
	for _, want := range []string{`"screen":"sign_up"`, `"primaryColor":"#112233"`, `"productName":"Acme"`} {
		if !strings.Contains(sent[0], want) {
			t.Errorf("request lacks %s: %s", want, sent[0])
		}
	}
}

func TestLookPreviewLinkRefusal(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeProblem(w, 400, `{"code":"invalid_request","message":"screen is not one of the screens."}`)
	})
	_, err := c.CreateLookPreviewLink(context.Background(), projID, Look{PrimaryColor: "#112233", Font: "system"}, "home")
	if e, ok := AsAPIError(err); !ok || e.StatusCode != 400 {
		t.Fatalf("err = %v", err)
	}
}

func TestLookLogoPosition(t *testing.T) {
	if lookToDraftInput(Look{}).LogoPosition != nil || lookToAPI(Look{}).LogoPosition != nil {
		t.Fatal("unset logo position should be omitted")
	}
	for _, layout := range []string{"card", "split", "full"} {
		for _, position := range []string{"inside", "outside"} {
			l := Look{Layout: layout, LogoPosition: position}
			b := lookToAPI(l)
			if got := lookFromAPI(&b); got.LogoPosition != position || got.Layout != layout {
				t.Errorf("preview for %s %s = %+v", layout, position, got)
			}
			in := lookToDraftInput(l)
			if in.LogoPosition == nil || string(*in.LogoPosition) != position || in.Layout == nil || string(*in.Layout) != layout {
				t.Errorf("draft for %s %s = %+v", layout, position, in)
			}
		}
	}
}
