package tools

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

const lookImageKindsText = "logo, logo_dark, logo_icon, logo_icon_dark, favicon or favicon_dark"

// lookImageEffect says what a change to an image reaches: emails never show the dark logo.
func lookImageEffect(kind string) string {
	if kind == "logo_dark" {
		return "the live sign-in page would change at once"
	}
	return "the live sign-in page and emails would change at once"
}

// SetLookImageInput is the input of skycloak_set_look_image.
type SetLookImageInput struct {
	ProjectID   string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Image       string `json:"image" jsonschema:"which image: logo, logo_dark, logo_icon, logo_icon_dark, favicon or favicon_dark"`
	ImageBase64 string `json:"image_base64" jsonschema:"the PNG, JPEG or SVG file, base64 encoded, at most 512 KB decoded"`
	Confirm     bool   `json:"confirm" jsonschema:"true only once the person has agreed to change the live look"`
}

// RemoveLookImageInput is the input of skycloak_remove_look_image.
type RemoveLookImageInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Image     string `json:"image" jsonschema:"which image: logo, logo_dark, logo_icon, logo_icon_dark, favicon or favicon_dark"`
	Confirm   bool   `json:"confirm" jsonschema:"true only once the person has agreed to change the live look"`
}

// lookImageContentType names the type of a logo or favicon file: the API
// checks the content too, so this only names it in the request.
func lookImageContentType(data []byte) string {
	if ct := http.DetectContentType(data); ct == "image/png" || ct == "image/jpeg" {
		return ct
	}

	// Only the root element identifies an SVG. Its XML prolog can be long.
	dec := xml.NewDecoder(bytes.NewReader(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))))
	for {
		tok, err := dec.Token()
		if err != nil {
			return ""
		}
		switch v := tok.(type) {
		case xml.StartElement:
			if v.Name.Local == "svg" && (v.Name.Space == "" || v.Name.Space == "http://www.w3.org/2000/svg") {
				return "image/svg+xml"
			}
			return ""
		case xml.CharData:
			if len(bytes.TrimSpace(v)) != 0 {
				return ""
			}
		}
	}
}

func setLookImageHandler(api LookAPI) mcp.ToolHandlerFor[SetLookImageInput, platform.Look] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SetLookImageInput) (*mcp.CallToolResult, platform.Look, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.Look{}, nil
		case !slices.Contains(platform.LookImageKinds, in.Image):
			return errResult("image must be " + lookImageKindsText), platform.Look{}, nil
		case !in.Confirm:
			return errResult("Refusing to set the image: " + lookImageEffect(in.Image) + ". Ask the person, then call again with confirm=true."), platform.Look{}, nil
		}
		raw := strings.Join(strings.Fields(in.ImageBase64), "")
		if strings.HasPrefix(raw, "data:") {
			if i := strings.Index(raw, ","); i >= 0 {
				raw = raw[i+1:]
			}
		}
		if raw == "" {
			return errResult("image_base64 is required"), platform.Look{}, nil
		}
		// Refuse before decoding: base64 is 4 characters for every 3 bytes.
		if len(raw) > base64.StdEncoding.EncodedLen(platform.MaxLookImageBytes)+2 {
			return errResult("The image is larger than 512 KB."), platform.Look{}, nil
		}
		data, err := decodeBase64(raw)
		if err != nil {
			return errResult("image_base64 is not valid base64: send the file bytes as standard or URL-safe base64, padded or not, with or without a data: prefix"), platform.Look{}, nil
		}
		if len(data) > platform.MaxLookImageBytes {
			return errResult("The image is larger than 512 KB."), platform.Look{}, nil
		}
		ct := lookImageContentType(data)
		if ct == "" {
			return errResult("The image must be a PNG, a JPEG or an SVG."), platform.Look{}, nil
		}
		l, err := api.SetLookImage(ctx, in.ProjectID, in.Image, ct, data)
		if err != nil {
			return platformToolError(err), platform.Look{}, nil
		}
		return lookText("Set the " + strings.ReplaceAll(in.Image, "_", " ") + ". Live look: " + l.String() + "."), l, nil
	}
}

func removeLookImageHandler(api LookAPI) mcp.ToolHandlerFor[RemoveLookImageInput, platform.Look] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in RemoveLookImageInput) (*mcp.CallToolResult, platform.Look, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.Look{}, nil
		case !slices.Contains(platform.LookImageKinds, in.Image):
			return errResult("image must be " + lookImageKindsText), platform.Look{}, nil
		case !in.Confirm:
			return errResult("Refusing to remove the image: " + lookImageEffect(in.Image) + ". Ask the person, then call again with confirm=true."), platform.Look{}, nil
		}
		l, err := api.RemoveLookImage(ctx, in.ProjectID, in.Image)
		if err != nil {
			return platformToolError(err), platform.Look{}, nil
		}
		return lookText("Removed the " + strings.ReplaceAll(in.Image, "_", " ") + ". Live look: " + l.String() + "."), l, nil
	}
}
