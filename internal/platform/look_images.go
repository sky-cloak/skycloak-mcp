package platform

import (
	"bytes"
	"context"
	"fmt"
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

// SetLookImage stores data, a PNG, JPEG or SVG of the given content type, as one
// image of the live look. It is live at once, and every other image is left as it is.
func (c *Client) SetLookImage(ctx context.Context, projectID, kind, contentType string, data []byte) (Look, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	g, r := c.gen, bytes.NewReader(data)
	var a imageAnswer
	switch kind {
	case "logo":
		x, e := g.ProjectBrandingUploadLogoWithBodyWithResponse(ctx, ws, pid, contentType, r)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "logo_dark":
		x, e := g.ProjectBrandingUploadLogoDarkWithBodyWithResponse(ctx, ws, pid, contentType, r)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "logo_icon":
		x, e := g.ProjectBrandingUploadLogoIconWithBodyWithResponse(ctx, ws, pid, contentType, r)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "logo_icon_dark":
		x, e := g.ProjectBrandingUploadLogoIconDarkWithBodyWithResponse(ctx, ws, pid, contentType, r)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "favicon":
		x, e := g.ProjectBrandingUploadFaviconWithBodyWithResponse(ctx, ws, pid, contentType, r)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "favicon_dark":
		x, e := g.ProjectBrandingUploadFaviconDarkWithBodyWithResponse(ctx, ws, pid, contentType, r)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	default:
		return Look{}, fmt.Errorf("image must be one of %v", LookImageKinds)
	}
	return c.imageLook(a, err)
}

// RemoveLookImage clears one image of the live look at once. The stored file is
// kept, and every other image is left as it is. A project with none answers the same.
func (c *Client) RemoveLookImage(ctx context.Context, projectID, kind string) (Look, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	g := c.gen
	var a imageAnswer
	switch kind {
	case "logo":
		x, e := g.ProjectBrandingDeleteLogoWithResponse(ctx, ws, pid)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "logo_dark":
		x, e := g.ProjectBrandingDeleteLogoDarkWithResponse(ctx, ws, pid)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "logo_icon":
		x, e := g.ProjectBrandingDeleteLogoIconWithResponse(ctx, ws, pid)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "logo_icon_dark":
		x, e := g.ProjectBrandingDeleteLogoIconDarkWithResponse(ctx, ws, pid)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "favicon":
		x, e := g.ProjectBrandingDeleteFaviconWithResponse(ctx, ws, pid)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	case "favicon_dark":
		x, e := g.ProjectBrandingDeleteFaviconDarkWithResponse(ctx, ws, pid)
		err = e
		if x != nil {
			a = imageAnswer{x.JSON200, x.HTTPResponse, x.Body}
		}
	default:
		return Look{}, fmt.Errorf("image must be one of %v", LookImageKinds)
	}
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
