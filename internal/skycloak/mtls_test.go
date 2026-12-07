package skycloak

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

const mtlsBody = `{"mtls_host":"auth.example.com","host":"auth.example.com","host_valid":true,"realms":[{"name":"acme","hostnames":["acme.mtls.auth.example.com"]}],"custom_domain_record":{"name":"*.mtls.auth.example.com","type":"CNAME","value":"edge.example.net"}}`

func TestGetClusterMtls(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/clusters/"+cuid+"/mtls" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		writeJSON(w, 200, mtlsBody)
	}))
	defer srv.Close()

	m, err := newTestClient(srv.URL).GetClusterMtls(t.Context(), cuid)
	if err != nil {
		t.Fatal(err)
	}
	if m.MtlsHost != "auth.example.com" || m.Host != "auth.example.com" || !m.HostValid {
		t.Fatalf("unexpected settings: %+v", m)
	}
	if len(m.Realms) != 1 || m.Realms[0].Name != "acme" || len(m.Realms[0].Hostnames) != 1 {
		t.Fatalf("unexpected realms: %+v", m.Realms)
	}
	if m.CustomDomainRecord == nil || m.CustomDomainRecord.Type != "CNAME" {
		t.Fatalf("unexpected record: %+v", m.CustomDomainRecord)
	}
}

func TestGetClusterMtlsKeepsTheRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 404, `{"title":"Not Found","status":404,"detail":"cluster has no mTLS"}`)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).GetClusterMtls(t.Context(), cuid)
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 404 || apiErr.Problem.Detail != "cluster has no mTLS" {
		t.Fatalf("want the 404 problem, got %v", err)
	}
}

func TestUpdateClusterMtlsSendsTheHostEvenWhenEmpty(t *testing.T) {
	for _, host := range []string{"auth.example.com", ""} {
		var body map[string]any
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPut || r.URL.Path != "/clusters/"+cuid+"/mtls" {
				t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
			}
			raw, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(raw, &body)
			writeJSON(w, 200, mtlsBody)
		}))
		if _, err := newTestClient(srv.URL).UpdateClusterMtls(t.Context(), cuid, host); err != nil {
			t.Fatal(err)
		}
		srv.Close()
		if got, ok := body["mtls_host"]; !ok || got != host {
			t.Fatalf("body = %v, want mtls_host %q", body, host)
		}
	}
}

func TestUpdateClusterMtlsKeepsTheRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, 422, `{"title":"Validation failed","status":422,"detail":"mtls_host is not verified","errors":[{"field":"mtls_host","message":"not verified"}]}`)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).UpdateClusterMtls(t.Context(), cuid, "x.example.com")
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.StatusCode != 422 {
		t.Fatalf("want the 422 problem, got %v", err)
	}
}
