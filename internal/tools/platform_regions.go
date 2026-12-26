package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

func registerPlatformRegions(s *mcp.Server, api PlatformAPI) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_regions",
		Description: "List the regions a project can be created in, each with its name and the country its data is kept in. The code of one is the region to give skycloak_create_project.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List regions"},
	}, listRegionsHandler(api))
}

// ListRegionsOutput is the structured region list.
type ListRegionsOutput struct {
	Regions []platform.Region `json:"regions"`
}

func listRegionsHandler(api PlatformAPI) mcp.ToolHandlerFor[NoInput, ListRegionsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, _ NoInput) (*mcp.CallToolResult, ListRegionsOutput, error) {
		regions, err := api.ListRegions(ctx)
		if err != nil {
			return platformToolError(err), ListRegionsOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d region(s).", len(regions))
		for _, r := range regions {
			fmt.Fprintf(&b, "\n- %s: %s, data in %s", r.Code, r.Name, r.DataCountry)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, ListRegionsOutput{Regions: regions}, nil
	}
}

// regionCodes returns the codes of regions, in order.
func regionCodes(regions []platform.Region) []string {
	codes := make([]string, 0, len(regions))
	for _, r := range regions {
		codes = append(codes, r.Code)
	}
	return codes
}
