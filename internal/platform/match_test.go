package platform

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

const suggestionBody = `{"logo":{"type":"image/svg+xml","file":"PHN2Zy8+"},"colors":{"primary":"#112233","background":"#ffffff","candidates":["#112233","#abcdef"]},"missing":["font"]}`

func TestMatchLookSendsAddressAndReadsSuggestion(t *testing.T) {
	var sent string
	base := "/v1/workspaces/" + wsID + "/projects/" + projID + "/branding/match"
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "POST " + base:
			b, _ := io.ReadAll(r.Body)
			sent = string(b)
			writeJSON(w, 200, suggestionBody)
		default:
			http.NotFound(w, r)
		}
	})
	got, err := c.MatchLook(context.Background(), projID, " https://example.test ")
	if err != nil {
		t.Fatal(err)
	}
	if sent != `{"url":"https://example.test"}` {
		t.Errorf("sent %s", sent)
	}
	if got.Logo == nil || got.Logo.Type != "image/svg+xml" || got.Logo.File != "PHN2Zy8+" {
		t.Errorf("logo = %+v", got.Logo)
	}
	if got.Colors == nil || got.Colors.Primary != "#112233" || got.Colors.Background != "#ffffff" || got.Colors.Text != "" || len(got.Colors.Candidates) != 2 {
		t.Errorf("colors = %+v", got.Colors)
	}
	if got.Font != "" || strings.Join(got.Missing, ",") != "font" {
		t.Errorf("font=%q missing=%v", got.Font, got.Missing)
	}
}

func TestMatchLookRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		code   string
	}{
		{502, `{"code":"site_unreachable","message":"The site could not be read."}`, "site_unreachable"},
		{422, `{"code":"nothing_found","message":"Nothing found."}`, "nothing_found"},
		{400, `{"code":"invalid_field","message":"url must be https.","field":"url"}`, "invalid_field"},
	} {
		c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/workspaces" {
				writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
				return
			}
			writeProblem(w, tc.status, tc.body)
		})
		_, err := c.MatchLook(context.Background(), projID, "https://example.test")
		apiErr, ok := AsAPIError(err)
		if !ok || apiErr.StatusCode != tc.status || apiErr.Code != tc.code {
			t.Errorf("status %d: err = %v", tc.status, err)
		}
	}
}
