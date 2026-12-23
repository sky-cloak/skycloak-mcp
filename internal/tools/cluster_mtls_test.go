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
	if out.Host != "" || !strings.Contains(resultText(res), "Read the status again with skycloak_get_cluster_mtls") {
		t.Fatalf("missing status should prompt another read: %q", resultText(res))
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
		{422, "mtls_host is not a verified domain", []string{"422", "refused mtls_host", "Nothing was changed", "mtls_host is not a verified domain"}},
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

func TestMtlsText(t *testing.T) {
	for _, tc := range []struct {
		name     string
		settings skycloak.Mtls
		want     string
	}{
		{
			"default domain",
			skycloak.Mtls{Host: "default.example.com", HostValid: true},
			"mTLS uses the default domain. In use: default.example.com.",
		},
		{
			"rejected choice",
			skycloak.Mtls{MtlsHost: "auth.example.com", Host: "default.example.com", HostValid: false},
			"mTLS domain choice: auth.example.com. The cluster rejected the choice and uses default.example.com meanwhile.",
		},
		{
			"empty host",
			skycloak.Mtls{MtlsHost: "auth.example.com"},
			"mTLS domain choice: auth.example.com. The cluster has not reported its domain yet.",
		},
		{
			"realm without hostnames",
			skycloak.Mtls{Host: "default.example.com", HostValid: true, Realms: []skycloak.MtlsRealm{{Name: "acme"}}},
			"mTLS uses the default domain. In use: default.example.com. Realm acme has no mTLS hostnames.",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := mtlsText(&tc.settings); got != tc.want {
				t.Errorf("mtlsText = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClusterMtlsMalformedHost(t *testing.T) {
	apiErr := &skycloak.APIError{StatusCode: 422}
	apiErr.Problem.Detail = "Malformed hostname"
	apiErr.Problem.Errors = []skycloak.FieldProblem{
		{Field: "mtls_host", Detail: "contains spaces"},
		{Field: "mtls_host", Detail: "contains an empty label"},
	}
	api := stubAPI{err: apiErr}
	host := "bad host..example.com"
	get, _, getErr := getClusterMtlsHandler(api)(context.Background(), nil, ListDomainsInput{ClusterID: "c1"})
	update, _, updateErr := updateClusterMtlsHandler(api)(context.Background(), nil, UpdateClusterMtlsInput{ClusterID: "c1", MtlsHost: &host})
	if getErr != nil || updateErr != nil || !get.IsError || !update.IsError {
		t.Fatalf("expected tool errors, got get=%v update=%v", getErr, updateErr)
	}
	for name, text := range map[string]string{"get": resultText(get), "update": resultText(update)} {
		for _, want := range []string{"refused mtls_host", "Nothing was changed", "Malformed hostname", "mtls_host: contains spaces", "mtls_host: contains an empty label"} {
			if !strings.Contains(text, want) {
				t.Errorf("%s: %q lacks %q", name, text, want)
			}
		}
		if strings.Contains(text, "verified") {
			t.Errorf("%s: malformed host blamed on verification: %q", name, text)
		}
	}
}

type mtlsPendingAPI struct{ stubAPI }

func (mtlsPendingAPI) GetClusterMtls(context.Context, string) (*skycloak.Mtls, error) {
	return &skycloak.Mtls{}, nil
}

func TestGetClusterMtlsPending(t *testing.T) {
	res, _, err := getClusterMtlsHandler(mtlsPendingAPI{})(context.Background(), nil, ListDomainsInput{ClusterID: "c1"})
	if err != nil || res.IsError {
		t.Fatalf("getClusterMtls: err=%v res=%v", err, res)
	}
	if got := resultText(res); got != "mTLS uses the default domain. The cluster has not reported its domain yet." {
		t.Errorf("unexpected pending status: %q", got)
	}
}
