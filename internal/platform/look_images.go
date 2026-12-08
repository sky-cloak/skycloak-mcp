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

// lookImageUploads holds the upload call of each image kind.
var lookImageUploads = map[string]uploadCall{
	"logo": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, ct string, r io.Reader) (imageAnswer, error) {
		x, e := g.ProjectBrandingUploadLogoWithBodyWithResponse(ctx, ws, pid, ct, r)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"logo_dark": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, ct string, r io.Reader) (imageAnswer, error) {
		x, e := g.ProjectBrandingUploadLogoDarkWithBodyWithResponse(ctx, ws, pid, ct, r)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"logo_icon": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, ct string, r io.Reader) (imageAnswer, error) {
		x, e := g.ProjectBrandingUploadLogoIconWithBodyWithResponse(ctx, ws, pid, ct, r)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"logo_icon_dark": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, ct string, r io.Reader) (imageAnswer, error) {
		x, e := g.ProjectBrandingUploadLogoIconDarkWithBodyWithResponse(ctx, ws, pid, ct, r)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"favicon": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, ct string, r io.Reader) (imageAnswer, error) {
		x, e := g.ProjectBrandingUploadFaviconWithBodyWithResponse(ctx, ws, pid, ct, r)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"favicon_dark": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id, ct string, r io.Reader) (imageAnswer, error) {
		x, e := g.ProjectBrandingUploadFaviconDarkWithBodyWithResponse(ctx, ws, pid, ct, r)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
}

// lookImageRemovals holds the removal call of each image kind.
var lookImageRemovals = map[string]removeCall{
	"logo": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error) {
		x, e := g.ProjectBrandingDeleteLogoWithResponse(ctx, ws, pid)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"logo_dark": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error) {
		x, e := g.ProjectBrandingDeleteLogoDarkWithResponse(ctx, ws, pid)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"logo_icon": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error) {
		x, e := g.ProjectBrandingDeleteLogoIconWithResponse(ctx, ws, pid)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"logo_icon_dark": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error) {
		x, e := g.ProjectBrandingDeleteLogoIconDarkWithResponse(ctx, ws, pid)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"favicon": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error) {
		x, e := g.ProjectBrandingDeleteFaviconWithResponse(ctx, ws, pid)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
	"favicon_dark": func(ctx context.Context, g *platformclient.ClientWithResponses, ws, pid platformclient.Id) (imageAnswer, error) {
		x, e := g.ProjectBrandingDeleteFaviconDarkWithResponse(ctx, ws, pid)
		if x == nil {
			return imageAnswer{}, e
		}
		return imageAnswer{x.JSON200, x.HTTPResponse, x.Body}, e
	},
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
