package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

func TestGetClusterMtlsHandler(t *testing.T) {
	res, out, err := getClusterMtlsHandler(stubAPI{})(context.Background(), nil, ListDomainsInput{ClusterID: "c1"})
	if err != nil || res.IsError {
		t.Fatalf("getClusterMtls: err=%v res=%v", err, res)
	}
	if out.MtlsHost != "auth.example.com" || !out.HostValid || len(out.Realms) != 1 || out.CustomDomainRecord == nil {
		t.Fatalf("unexpected settings: %+v", out)
	}
	text := resultText(res)
	for _, want := range []string{"auth.example.com", "acme.mtls.auth.example.com", "CNAME"} {
		if !strings.Contains(text, want) {
			t.Errorf("text %q lacks %q", text, want)
		}
	}
}

func TestGetClusterMtlsRequiresClusterID(t *testing.T) {
	res, _, err := getClusterMtlsHandler(stubAPI{})(context.Background(), nil, ListDomainsInput{})
	if err != nil || !res.IsError {
		t.Fatalf("want a tool error, got err=%v res=%v", err, res)
	}
}

func TestUpdateClusterMtlsHandler(t *testing.T) {
	host := "auth.example.com"
	res, out, err := updateClusterMtlsHandler(stubAPI{})(context.Background(), nil, UpdateClusterMtlsInput{ClusterID: "c1", MtlsHost: &host})
	if err != nil || res.IsError {
		t.Fatalf("updateClusterMtls: err=%v res=%v", err, res)
	}
	if out.MtlsHost != host {
		t.Fatalf("returned host = %q, want %q", out.MtlsHost, host)
	}
}

func TestUpdateClusterMtlsAcceptsAnEmptyHostForTheDefaultDomain(t *testing.T) {
	empty := ""
	res, out, err := updateClusterMtlsHandler(stubAPI{})(context.Background(), nil, UpdateClusterMtlsInput{ClusterID: "c1", MtlsHost: &empty})
	if err != nil || res.IsError {
		t.Fatalf("empty host: err=%v res=%v", err, res)
	}
	if out.MtlsHost != "" {
		t.Fatalf("returned host = %q, want empty", out.MtlsHost)
	}
}

func TestUpdateClusterMtlsNeedsClusterAndHost(t *testing.T) {
	host := "auth.example.com"
	res, _, err := updateClusterMtlsHandler(stubAPI{})(context.Background(), nil, UpdateClusterMtlsInput{MtlsHost: &host})
	if err != nil || !res.IsError {
		t.Fatalf("missing cluster_id: want a tool error, got err=%v res=%v", err, res)
	}
	res, _, err = updateClusterMtlsHandler(stubAPI{})(context.Background(), nil, UpdateClusterMtlsInput{ClusterID: "c1"})
	if err != nil || !res.IsError {
		t.Fatalf("missing mtls_host: want a tool error, got err=%v res=%v", err, res)
	}
}

func TestClusterMtlsRefusalsAreClearToolErrors(t *testing.T) {
	host := "other.example.com"
	for _, tc := range []struct {
		status int
		detail string
		want   []string
	}{
		{422, "mtls_host is not a verified domain", []string{"422", "verified custom domain", "Nothing was changed", "mtls_host is not a verified domain"}},
		{404, "cluster not found", []string{"404", "does not support mTLS", "0.14.46", "cluster not found"}},
	} {
		apiErr := &skycloak.APIError{StatusCode: tc.status}
		apiErr.Problem.Detail = tc.detail
		res, _, _ := updateClusterMtlsHandler(stubAPI{err: apiErr})(context.Background(), nil, UpdateClusterMtlsInput{ClusterID: "c1", MtlsHost: &host})
		if !res.IsError {
			t.Fatalf("%d: want a tool error", tc.status)
		}
		for _, w := range tc.want {
			if !strings.Contains(resultText(res), w) {
				t.Errorf("%d: %q lacks %q", tc.status, resultText(res), w)
			}
		}
	}
	apiErr := &skycloak.APIError{StatusCode: 404}
	res, _, _ := getClusterMtlsHandler(stubAPI{err: apiErr})(context.Background(), nil, ListDomainsInput{ClusterID: "c1"})
	if !res.IsError || !strings.Contains(resultText(res), "does not support mTLS") {
		t.Fatalf("get 404 not explained: %q", resultText(res))
	}
	apiErr = &skycloak.APIError{StatusCode: 403}
	res, _, _ = getClusterMtlsHandler(stubAPI{err: apiErr})(context.Background(), nil, ListDomainsInput{ClusterID: "c1"})
	if !res.IsError || !strings.Contains(resultText(res), "Forbidden") {
		t.Fatalf("other errors should keep the shared text: %q", resultText(res))
	}
}
