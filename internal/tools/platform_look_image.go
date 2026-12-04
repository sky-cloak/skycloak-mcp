package tools

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

func imageText(lead string, img platform.BackgroundImage) string {
	return fmt.Sprintf("%s %s, %dx%d pixels, %d bytes.", lead, img.ContentType, img.Width, img.Height, img.Size)
}

func getBackgroundImageHandler(api LookAPI) mcp.ToolHandlerFor[ProjectInput, platform.BackgroundImage] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, platform.BackgroundImage, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.BackgroundImage{}, nil
		}
		img, err := api.GetBackgroundImage(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.BackgroundImage{}, nil
		}
		return lookText(imageText("Background image of the look draft:", img)), img, nil
	}
}

// UploadBackgroundImageInput is the input of skycloak_upload_look_background_image.
type UploadBackgroundImageInput struct {
	ProjectID   string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	ImageBase64 string `json:"image_base64" jsonschema:"the PNG or JPEG file, base64 encoded, at most 2 MB decoded"`
}

func uploadBackgroundImageHandler(api LookAPI) mcp.ToolHandlerFor[UploadBackgroundImageInput, platform.BackgroundImage] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in UploadBackgroundImageInput) (*mcp.CallToolResult, platform.BackgroundImage, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.BackgroundImage{}, nil
		}
		raw := strings.Join(strings.Fields(in.ImageBase64), "")
		if strings.HasPrefix(raw, "data:") {
			if i := strings.Index(raw, ","); i >= 0 {
				raw = raw[i+1:]
			}
		}
		if raw == "" {
			return errResult("image_base64 is required"), platform.BackgroundImage{}, nil
		}
		// Refuse before decoding: base64 is 4 characters for every 3 bytes.
		if len(raw) > base64.StdEncoding.EncodedLen(platform.MaxBackgroundImageBytes)+2 {
			return errResult("The image is larger than 2 MB."), platform.BackgroundImage{}, nil
		}
		data, err := decodeBase64(raw)
		if err != nil {
			return errResult("image_base64 is not valid base64: send the file bytes as standard or URL-safe base64, padded or not, with or without a data: prefix"), platform.BackgroundImage{}, nil
		}
		if len(data) > platform.MaxBackgroundImageBytes {
			return errResult("The image is larger than 2 MB."), platform.BackgroundImage{}, nil
		}
		// The API checks the file's content too; the type here only names it in the request.
		ct := http.DetectContentType(data)
		if ct != "image/png" && ct != "image/jpeg" {
			return errResult("The image must be a PNG or a JPEG."), platform.BackgroundImage{}, nil
		}
		img, err := api.UploadBackgroundImage(ctx, in.ProjectID, ct, data)
		if err != nil {
			return platformToolError(err), platform.BackgroundImage{}, nil
		}
		return lookText(imageText("Set the background image of the look draft:", img) + "\n" + notLive), img, nil
	}
}

// DeleteBackgroundImageOutput is the answer of skycloak_delete_look_background_image.
type DeleteBackgroundImageOutput struct {
	ProjectID string `json:"project_id"`
	Deleted   bool   `json:"deleted"`
}

func deleteBackgroundImageHandler(api LookAPI) mcp.ToolHandlerFor[ProjectInput, DeleteBackgroundImageOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, DeleteBackgroundImageOutput, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), DeleteBackgroundImageOutput{}, nil
		}
		if err := api.DeleteBackgroundImage(ctx, in.ProjectID); err != nil {
			return platformToolError(err), DeleteBackgroundImageOutput{}, nil
		}
		return lookText("The look draft has no background image now. " + notLive), DeleteBackgroundImageOutput{ProjectID: in.ProjectID, Deleted: true}, nil
	}
}

// decodeBase64 reads standard or URL-safe base64, with or without padding.
func decodeBase64(s string) ([]byte, error) {
	s = strings.TrimRight(s, "=")
	if strings.ContainsAny(s, "-_") {
		return base64.RawURLEncoding.DecodeString(s)
	}
	return base64.RawStdEncoding.DecodeString(s)
}
