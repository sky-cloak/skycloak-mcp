package platform

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"

	"github.com/oapi-codegen/nullable"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// LookImageKinds are the images a project's look holds: the logo, the square
// logo icon and the favicon, each for light and dark mode.
var LookImageKinds = []string{"logo", "logo_dark", "logo_icon", "logo_icon_dark", "favicon", "favicon_dark"}

// MaxLookImageBytes is the largest logo, logo icon or favicon file the API takes.
const MaxLookImageBytes = 512 << 10

func nullableString(n nullable.Nullable[string]) string {
	if v, err := n.Get(); err == nil {
		return v
	}
	return ""
}

// imageAnswer is what an image call answered: the branding on success, and the
// raw response for an error.
type imageAnswer struct {
	branding *platformclient.Branding
	http     *http.Response
	body     []byte
}

type (
	uploadCall func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, contentType string, body io.Reader) (imageAnswer, error)
	removeCall func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error)
)

// The generated upload responses have the same fields for every image kind.
func uploadImageCall[T platformclient.ProjectBrandingUploadLogoResponse |
	platformclient.ProjectBrandingUploadLogoDarkResponse |
	platformclient.ProjectBrandingUploadLogoIconResponse |
	platformclient.ProjectBrandingUploadLogoIconDarkResponse |
	platformclient.ProjectBrandingUploadFaviconResponse |
	platformclient.ProjectBrandingUploadFaviconDarkResponse](
	call func(*platformclient.ClientWithResponses, context.Context, platformclient.Id, platformclient.Id, string, io.Reader, ...platformclient.RequestEditorFn) (*T, error),
) uploadCall {
	return func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, ct string, body io.Reader) (imageAnswer, error) {
		resp, err := call(g, ctx, ws, pid, ct, body)
		if err != nil {
			return imageAnswer{}, err
		}
		r := platformclient.ProjectBrandingUploadLogoResponse(*resp)
		return imageAnswer{r.JSON200, r.HTTPResponse, r.Body}, nil
	}
}

var lookImageUploads = map[string]uploadCall{
	"logo":           uploadImageCall((*platformclient.ClientWithResponses).ProjectBrandingUploadLogoWithBodyWithResponse),
	"logo_dark":      uploadImageCall((*platformclient.ClientWithResponses).ProjectBrandingUploadLogoDarkWithBodyWithResponse),
	"logo_icon":      uploadImageCall((*platformclient.ClientWithResponses).ProjectBrandingUploadLogoIconWithBodyWithResponse),
	"logo_icon_dark": uploadImageCall((*platformclient.ClientWithResponses).ProjectBrandingUploadLogoIconDarkWithBodyWithResponse),
	"favicon":        uploadImageCall((*platformclient.ClientWithResponses).ProjectBrandingUploadFaviconWithBodyWithResponse),
	"favicon_dark":   uploadImageCall((*platformclient.ClientWithResponses).ProjectBrandingUploadFaviconDarkWithBodyWithResponse),
}

// The generated removal responses have the same fields for every image kind.
func removeImageCall[T platformclient.ProjectBrandingDeleteLogoResponse |
	platformclient.ProjectBrandingDeleteLogoDarkResponse |
	platformclient.ProjectBrandingDeleteLogoIconResponse |
	platformclient.ProjectBrandingDeleteLogoIconDarkResponse |
	platformclient.ProjectBrandingDeleteFaviconResponse |
	platformclient.ProjectBrandingDeleteFaviconDarkResponse](
	call func(*platformclient.ClientWithResponses, context.Context, platformclient.Id, platformclient.Id, ...platformclient.RequestEditorFn) (*T, error),
) removeCall {
	return func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error) {
		resp, err := call(g, ctx, ws, pid)
		if err != nil {
			return imageAnswer{}, err
		}
		r := platformclient.ProjectBrandingDeleteLogoResponse(*resp)
		return imageAnswer{r.JSON200, r.HTTPResponse, r.Body}, nil
	}
}

var lookImageRemovals = map[string]removeCall{
	"logo":           removeImageCall((*platformclient.ClientWithResponses).ProjectBrandingDeleteLogoWithResponse),
	"logo_dark":      removeImageCall((*platformclient.ClientWithResponses).ProjectBrandingDeleteLogoDarkWithResponse),
	"logo_icon":      removeImageCall((*platformclient.ClientWithResponses).ProjectBrandingDeleteLogoIconWithResponse),
	"logo_icon_dark": removeImageCall((*platformclient.ClientWithResponses).ProjectBrandingDeleteLogoIconDarkWithResponse),
	"favicon":        removeImageCall((*platformclient.ClientWithResponses).ProjectBrandingDeleteFaviconWithResponse),
	"favicon_dark":   removeImageCall((*platformclient.ClientWithResponses).ProjectBrandingDeleteFaviconDarkWithResponse),
}

// SetLookImage stores data, a PNG, JPEG or SVG of the given content type, as one
// image of the live look. It is live at once, and every other image is left as it is.
func (c *Client) SetLookImage(ctx context.Context, projectID, kind, contentType string, data []byte) (Look, error) {
	call, ok := lookImageUploads[kind]
	if !ok {
		return Look{}, fmt.Errorf("image must be one of %v", LookImageKinds)
	}
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	a, err := call(ctx, c.gen, ws, pid, contentType, bytes.NewReader(data))
	return c.imageLook(a, err)
}

// RemoveLookImage clears one image of the live look at once. The stored file is
// kept, and every other image is left as it is. A project with none answers the same.
func (c *Client) RemoveLookImage(ctx context.Context, projectID, kind string) (Look, error) {
	call, ok := lookImageRemovals[kind]
	if !ok {
		return Look{}, fmt.Errorf("image must be one of %v", LookImageKinds)
	}
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	a, err := call(ctx, c.gen, ws, pid)
	return c.imageLook(a, err)
}

func (c *Client) imageLook(a imageAnswer, err error) (Look, error) {
	if err != nil {
		return Look{}, err
	}
	if a.branding == nil {
		return Look{}, c.statusError(a.http, a.body)
	}
	return lookFromAPI(a.branding), nil
}
