package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

func registerClusterMtlsReadTools(s *mcp.Server, api API) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_cluster_mtls",
		Description: "Get one cluster's mTLS settings: the stored domain choice (mtls_host, empty for the default domain), the domain the cluster uses now (host, empty until the cluster has reported), whether the cluster accepted the choice (host_valid), each realm's mTLS hostnames, and for a custom domain the wildcard DNS record to add (custom_domain_record). Needs cluster_id from skycloak_list_clusters. Only TideCloak clusters on version 0.14.46 or later have mTLS; the API answers 404 for any other cluster, and for one that does not exist.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get cluster mTLS"},
	}, getClusterMtlsHandler(api))
}

func registerClusterMtlsWriteTools(s *mcp.Server, api API) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_update_cluster_mtls",
		Description: "Choose the domain one cluster serves mTLS on and return the updated settings. mtls_host is a verified custom domain of the cluster, or an empty string to use the default domain; the value is trimmed and lowercased. Create and verify the domain first with skycloak_create_domain and skycloak_verify_domain. The API refuses with 422 when mtls_host is not a verified custom domain of this cluster, changing nothing, and with 404 when the cluster does not exist or is not a TideCloak cluster on version 0.14.46 or later. If the cluster's status cannot be read right after the change, the choice is still saved and the result has no hostnames: read it again with skycloak_get_cluster_mtls. Certificates are not issued by this call.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), IdempotentHint: true, Title: "Update cluster mTLS"},
	}, updateClusterMtlsHandler(api))
}

func getClusterMtlsHandler(api API) mcp.ToolHandlerFor[ListDomainsInput, skycloak.Mtls] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ListDomainsInput) (*mcp.CallToolResult, skycloak.Mtls, error) {
		if in.ClusterID == "" {
			return errResult("cluster_id is required"), skycloak.Mtls{}, nil
		}
		m, err := api.GetClusterMtls(ctx, in.ClusterID)
		if err != nil {
			return mtlsToolError(err), skycloak.Mtls{}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: mtlsText(m)}}}, *m, nil
	}
}

// UpdateClusterMtlsInput is the input for skycloak_update_cluster_mtls.
type UpdateClusterMtlsInput struct {
	ClusterID string  `json:"cluster_id" jsonschema:"the cluster ID"`
	MtlsHost  *string `json:"mtls_host" jsonschema:"a verified custom domain of the cluster to serve mTLS on, or an empty string for the default domain"`
}

func updateClusterMtlsHandler(api API) mcp.ToolHandlerFor[UpdateClusterMtlsInput, skycloak.Mtls] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in UpdateClusterMtlsInput) (*mcp.CallToolResult, skycloak.Mtls, error) {
		if in.ClusterID == "" {
			return errResult("cluster_id is required"), skycloak.Mtls{}, nil
		}
		// An empty string is a real choice (the default domain), so a missing
		// mtls_host must not be read as one.
		if in.MtlsHost == nil {
			return errResult("mtls_host is required: a verified custom domain, or an empty string for the default domain"), skycloak.Mtls{}, nil
		}
		m, err := api.UpdateClusterMtls(ctx, in.ClusterID, *in.MtlsHost)
		if err != nil {
			return mtlsToolError(err), skycloak.Mtls{}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Updated mTLS settings. " + mtlsText(m)}}}, *m, nil
	}
}

// mtlsToolError adds to toolError what the two refusals of the mTLS endpoints
// mean, so the model can tell a domain that is not verified from a cluster
// that cannot do mTLS.
func mtlsToolError(err error) *mcp.CallToolResult {
	res := toolError(err)
	apiErr, ok := skycloak.AsAPIError(err)
	if !ok {
		return res
	}
	var hint string
	switch apiErr.StatusCode {
	case 404:
		hint = "Not found, the cluster does not exist or does not support mTLS (only TideCloak clusters on version 0.14.46 or later do). Check cluster_id with skycloak_list_clusters."
	case 422:
		hint = "Refused, mtls_host is not a verified custom domain of this cluster. Nothing was changed. Verify the domain with skycloak_verify_domain, or pass an empty string for the default domain."
	default:
		return res
	}
	res.Content = []mcp.Content{&mcp.TextContent{Text: hint + " " + apiErr.Error()}}
	return res
}

func mtlsText(m *skycloak.Mtls) string {
	var b strings.Builder
	if m.MtlsHost == "" {
		b.WriteString("mTLS uses the default domain.")
	} else {
		fmt.Fprintf(&b, "mTLS domain choice: %s.", m.MtlsHost)
	}
	switch {
	case m.Host == "":
		b.WriteString(" The cluster has not reported its domain yet.")
	case !m.HostValid:
		fmt.Fprintf(&b, " The cluster rejected the choice and uses %s meanwhile.", m.Host)
	default:
		fmt.Fprintf(&b, " In use: %s.", m.Host)
	}
	for _, r := range m.Realms {
		fmt.Fprintf(&b, " Realm %s: %s.", r.Name, strings.Join(r.Hostnames, ", "))
	}
	if rec := m.CustomDomainRecord; rec != nil {
		fmt.Fprintf(&b, " Add DNS record %s %s %s.", rec.Type, rec.Name, rec.Value)
	}
	return b.String()
}
