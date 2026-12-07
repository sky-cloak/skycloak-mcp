package skycloak

import (
	"context"

	"github.com/sky-cloak/skycloak-mcp/internal/apiclient"
)

// MtlsRealm is one realm's mTLS hostnames.
type MtlsRealm struct {
	Name      string   `json:"name"`
	Hostnames []string `json:"hostnames"`
}

// MtlsDNSRecord is the wildcard DNS record to add when the mTLS domain is a
// custom domain.
type MtlsDNSRecord struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Mtls is a cluster's mTLS domain choice and the hostnames the cluster reports
// for it. MtlsHost is the stored choice (empty for the default domain); Host is
// the domain the cluster uses now, which differs from it while the cluster
// falls back to the default domain and is empty until the cluster has reported.
type Mtls struct {
	MtlsHost           string         `json:"mtls_host"`
	Host               string         `json:"host"`
	HostValid          bool           `json:"host_valid"`
	Realms             []MtlsRealm    `json:"realms"`
	CustomDomainRecord *MtlsDNSRecord `json:"custom_domain_record,omitempty"`
}

func mtlsFromAPI(m *apiclient.ClusterMtls) *Mtls {
	out := &Mtls{
		MtlsHost:  m.MtlsHost,
		Host:      m.Host,
		HostValid: m.HostValid,
		Realms:    make([]MtlsRealm, 0, len(m.Realms)),
	}
	for _, r := range m.Realms {
		hosts := r.Hostnames
		if hosts == nil {
			hosts = []string{}
		}
		out.Realms = append(out.Realms, MtlsRealm{Name: r.Name, Hostnames: hosts})
	}
	if m.CustomDomainRecord != nil {
		out.CustomDomainRecord = &MtlsDNSRecord{Name: m.CustomDomainRecord.Name, Type: m.CustomDomainRecord.Type, Value: m.CustomDomainRecord.Value}
	}
	return out
}

// GetClusterMtls returns a cluster's mTLS settings. The API answers 404 for a
// cluster that does not exist or does not support mTLS.
func (c *Client) GetClusterMtls(ctx context.Context, clusterID string) (*Mtls, error) {
	resp, err := c.gen.GetClusterMtlsWithResponse(ctx, cid(clusterID), nil)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, statusError(resp.HTTPResponse, resp.Body)
	}
	return mtlsFromAPI(resp.JSON200), nil
}

// UpdateClusterMtls selects the domain a cluster serves mTLS on and returns the
// updated settings. An empty mtlsHost selects the default domain. The API
// answers 422 when the host is not a verified custom domain of the cluster.
func (c *Client) UpdateClusterMtls(ctx context.Context, clusterID, mtlsHost string) (*Mtls, error) {
	resp, err := c.gen.UpdateClusterMtlsWithResponse(ctx, cid(clusterID), nil, apiclient.UpdateClusterMtlsJSONRequestBody{MtlsHost: mtlsHost})
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, statusError(resp.HTTPResponse, resp.Body)
	}
	return mtlsFromAPI(resp.JSON200), nil
}
