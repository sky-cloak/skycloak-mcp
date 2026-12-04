package platformclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	openapi_types "github.com/oapi-codegen/runtime/types"
)

const imageBranding = `{"primaryColor":"#112233","accentColor":"#1d64f2","backgroundColor":"#ffffff","textColor":"#18181b","font":"inter","layout":"card","corners":"rounded","links":[],"updatedAt":"2026-12-01T10:00:00Z"}`

type recorded struct{ method, path, contentType, body string }

func imageClient(t *testing.T, status int, contentType, body string) (*ClientWithResponses, *recorded) {
	t.Helper()
	got := &recorded{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*got = recorded{r.Method, r.URL.Path, r.Header.Get("Content-Type"), string(b)}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	c, err := NewClientWithResponses(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	return c, got
}

var (
	wsID   = openapi_types.UUID{1}
	projID = openapi_types.UUID{2}
	base   = "/v1/workspaces/" + wsID.String() + "/projects/" + projID.String() + "/branding"
)

func TestLookImageUploadsAndDeletes(t *testing.T) {
	ctx := context.Background()
	type op struct {
		name   string
		method string
		path   string
		call   func(c *ClientWithResponses) (int, *Branding, error)
	}
	ops := []op{
		{"upload logo", "PUT", "/logo", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingUploadLogoWithBodyWithResponse(ctx, wsID, projID, "image/png", strings.NewReader("png-bytes"))
			return code(r, err), jsonOf(r, err), err
		}},
		{"upload dark logo", "PUT", "/logo-dark", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingUploadLogoDarkWithBodyWithResponse(ctx, wsID, projID, "image/png", strings.NewReader("png-bytes"))
			return code(r, err), jsonOf(r, err), err
		}},
		{"upload logo icon", "PUT", "/logo-icon", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingUploadLogoIconWithBodyWithResponse(ctx, wsID, projID, "image/png", strings.NewReader("png-bytes"))
			return code(r, err), jsonOf(r, err), err
		}},
		{"upload dark logo icon", "PUT", "/logo-icon-dark", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingUploadLogoIconDarkWithBodyWithResponse(ctx, wsID, projID, "image/png", strings.NewReader("png-bytes"))
			return code(r, err), jsonOf(r, err), err
		}},
		{"upload favicon", "PUT", "/favicon", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingUploadFaviconWithBodyWithResponse(ctx, wsID, projID, "image/png", strings.NewReader("png-bytes"))
			return code(r, err), jsonOf(r, err), err
		}},
		{"upload dark favicon", "PUT", "/favicon-dark", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingUploadFaviconDarkWithBodyWithResponse(ctx, wsID, projID, "image/png", strings.NewReader("png-bytes"))
			return code(r, err), jsonOf(r, err), err
		}},
		{"delete logo", "DELETE", "/logo", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingDeleteLogoWithResponse(ctx, wsID, projID)
			return code(r, err), jsonOf(r, err), err
		}},
		{"delete dark logo", "DELETE", "/logo-dark", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingDeleteLogoDarkWithResponse(ctx, wsID, projID)
			return code(r, err), jsonOf(r, err), err
		}},
		{"delete logo icon", "DELETE", "/logo-icon", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingDeleteLogoIconWithResponse(ctx, wsID, projID)
			return code(r, err), jsonOf(r, err), err
		}},
		{"delete dark logo icon", "DELETE", "/logo-icon-dark", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingDeleteLogoIconDarkWithResponse(ctx, wsID, projID)
			return code(r, err), jsonOf(r, err), err
		}},
		{"delete favicon", "DELETE", "/favicon", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingDeleteFaviconWithResponse(ctx, wsID, projID)
			return code(r, err), jsonOf(r, err), err
		}},
		{"delete dark favicon", "DELETE", "/favicon-dark", func(c *ClientWithResponses) (int, *Branding, error) {
			r, err := c.ProjectBrandingDeleteFaviconDarkWithResponse(ctx, wsID, projID)
			return code(r, err), jsonOf(r, err), err
		}},
	}
	for _, o := range ops {
		t.Run(o.name, func(t *testing.T) {
			c, got := imageClient(t, 200, "application/json", imageBranding)
			status, branding, err := o.call(c)
			if err != nil {
				t.Fatal(err)
			}
			if status != 200 || branding == nil || branding.PrimaryColor != "#112233" {
				t.Fatalf("status %d, branding %+v", status, branding)
			}
			if got.method != o.method || got.path != base+o.path {
				t.Errorf("sent %s %s, want %s %s", got.method, got.path, o.method, base+o.path)
			}
			if o.method == "PUT" && (got.contentType != "image/png" || got.body != "png-bytes") {
				t.Errorf("upload sent type %q body %q", got.contentType, got.body)
			}
		})
	}
}

func code[R interface{ StatusCode() int }](r R, err error) int {
	if err != nil {
		return 0
	}
	return r.StatusCode()
}

func jsonOf[R any](r R, err error) *Branding {
	if err != nil {
		return nil
	}
	switch v := any(r).(type) {
	case *ProjectBrandingUploadLogoResponse:
		return v.JSON200
	case *ProjectBrandingUploadLogoDarkResponse:
		return v.JSON200
	case *ProjectBrandingUploadLogoIconResponse:
		return v.JSON200
	case *ProjectBrandingUploadLogoIconDarkResponse:
		return v.JSON200
	case *ProjectBrandingUploadFaviconResponse:
		return v.JSON200
	case *ProjectBrandingUploadFaviconDarkResponse:
		return v.JSON200
	case *ProjectBrandingDeleteLogoResponse:
		return v.JSON200
	case *ProjectBrandingDeleteLogoDarkResponse:
		return v.JSON200
	case *ProjectBrandingDeleteLogoIconResponse:
		return v.JSON200
	case *ProjectBrandingDeleteLogoIconDarkResponse:
		return v.JSON200
	case *ProjectBrandingDeleteFaviconResponse:
		return v.JSON200
	case *ProjectBrandingDeleteFaviconDarkResponse:
		return v.JSON200
	}
	return nil
}

func TestBackgroundImageRead(t *testing.T) {
	c, got := imageClient(t, 200, "image/png", "png-bytes")
	r, err := c.ProjectBrandingBackgroundImageReadWithResponse(context.Background(), wsID, projID)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode() != 200 || string(r.Body) != "png-bytes" {
		t.Errorf("status %d body %q", r.StatusCode(), r.Body)
	}
	if got.method != "GET" || got.path != base+"/draft/background-image" {
		t.Errorf("sent %s %s", got.method, got.path)
	}
}

func TestBackgroundImageUpload(t *testing.T) {
	c, got := imageClient(t, 200, "application/json", `{"contentType":"image/png","height":10,"size":9,"width":20}`)
	r, err := c.ProjectBrandingBackgroundImageUploadWithBodyWithResponse(context.Background(), wsID, projID, "image/png", strings.NewReader("png-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if r.JSON200 == nil || r.JSON200.Width != 20 || r.JSON200.Height != 10 || r.JSON200.Size != 9 {
		t.Fatalf("image %+v", r.JSON200)
	}
	if got.method != "PUT" || got.path != base+"/draft/background-image" || got.contentType != "image/png" || got.body != "png-bytes" {
		t.Errorf("sent %+v", *got)
	}
}

func TestBackgroundImageDelete(t *testing.T) {
	c, got := imageClient(t, 204, "application/json", "")
	r, err := c.ProjectBrandingBackgroundImageDeleteWithResponse(context.Background(), wsID, projID)
	if err != nil {
		t.Fatal(err)
	}
	if r.StatusCode() != 204 {
		t.Errorf("status %d", r.StatusCode())
	}
	if got.method != "DELETE" || got.path != base+"/draft/background-image" {
		t.Errorf("sent %s %s", got.method, got.path)
	}
}

// The upload's 503 is a named union, so callers read either cause by type.
func TestBackgroundImageUploadUnavailableIsANamedUnion(t *testing.T) {
	c, _ := imageClient(t, 503, "application/problem+json", `{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"d","message":"m","code":"logo_storage_not_set_up"}`)
	r, err := c.ProjectBrandingBackgroundImageUploadWithBodyWithResponse(context.Background(), wsID, projID, "image/png", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	named := r.ApplicationproblemJSON503 // *ProjectBrandingBackgroundImageUpload503Error
	if named == nil {
		t.Fatal("no 503 body")
	}
	notSetUp, err := named.AsLogoStorageNotSetUpError()
	if err != nil {
		t.Fatal(err)
	}
	if notSetUp.Code != LogoStorageNotSetUpErrorCodeLogoStorageNotSetUp {
		t.Errorf("code %q", notSetUp.Code)
	}
}

// Each cause in the 503 union is read back as its own member.
func TestBackgroundImageUploadUnavailableCoversBothMembers(t *testing.T) {
	cases := []struct {
		code  string
		check func(t *testing.T, u ProjectBrandingBackgroundImageUpload503Error)
	}{
		{"logo_storage_not_set_up", func(t *testing.T, u ProjectBrandingBackgroundImageUpload503Error) {
			m, err := u.AsLogoStorageNotSetUpError()
			if err != nil {
				t.Fatal(err)
			}
			if m.Code != LogoStorageNotSetUpErrorCodeLogoStorageNotSetUp {
				t.Errorf("code %q", m.Code)
			}
		}},
		{"background_upload_busy", func(t *testing.T, u ProjectBrandingBackgroundImageUpload503Error) {
			m, err := u.AsBackgroundImageUnavailableError()
			if err != nil {
				t.Fatal(err)
			}
			if m.Code != BackgroundImageUnavailableErrorCodeBackgroundUploadBusy {
				t.Errorf("code %q", m.Code)
			}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.code, func(t *testing.T) {
			body := `{"type":"about:blank","title":"Service Unavailable","status":503,"detail":"d","message":"m","code":"` + tc.code + `"}`
			c, _ := imageClient(t, 503, "application/problem+json", body)
			r, err := c.ProjectBrandingBackgroundImageUploadWithBodyWithResponse(context.Background(), wsID, projID, "image/png", strings.NewReader("x"))
			if err != nil {
				t.Fatal(err)
			}
			if r.ApplicationproblemJSON503 == nil {
				t.Fatal("no 503 body")
			}
			tc.check(t, *r.ApplicationproblemJSON503)
		})
	}
}
