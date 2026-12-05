package skycloak

import (
	"encoding/json"

	"github.com/sky-cloak/skycloak-mcp/internal/apiclient"
	"net/http"
	"net/http/httptest"
	"testing"
)

// UpdateClusterSecurity is a read-modify-write: it reads the current config so
// the sections it does not manage, CAPTCHA in particular, survive the update.
// If the read is refused, continuing would send an empty body and wipe them.
func TestUpdateClusterSecurityRefusesToWriteWhenTheReadFails(t *testing.T) {
	var wrote bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusForbidden, `{"error":"missing scope clusters:security:read"}`)
			return
		}
		wrote = true
		writeJSON(w, http.StatusOK, `{}`)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{})
	if err == nil {
		t.Fatal("the update succeeded despite being unable to read the current config")
	}
	if wrote {
		t.Fatal("an update was sent after the read was refused; it would have wiped the unmanaged sections")
	}
}

func TestRateLimitingScopeAndPerIPDisableRoundTrip(t *testing.T) {
	zero := int64(0)
	in := &ClusterSecurity{RateLimiting: &RateLimiting{
		Enabled:  true,
		PerIPRPM: &zero,
		EndpointLimits: []EndpointLimit{
			{Path: "/realms/x/login-actions/authenticate", RPM: 3, Scope: "shared"},
			{Path: "/realms/x/protocol/openid-connect/token", RPM: 10},
		},
	}}
	var body apiclient.ClusterSecurityConfig
	in.applyToAPI(&body)

	raw, err := json.Marshal(body.RateLimiting)
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]any
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	if v, ok := sent["per_ip_rpm"]; !ok || v != float64(0) {
		t.Fatalf("per_ip_rpm = %v (present %t), want 0 sent as 0", v, ok)
	}
	lims := sent["endpoint_limits"].([]any)
	if got := lims[0].(map[string]any)["scope"]; got != "shared" {
		t.Fatalf("scope = %v, want shared", got)
	}
	if _, ok := lims[1].(map[string]any)["scope"]; ok {
		t.Fatal("an unset scope was sent; the API default should apply")
	}

	out := securityFromAPI(&body)
	rl := out.RateLimiting
	if rl.PerIPRPM == nil || *rl.PerIPRPM != 0 {
		t.Fatalf("per_ip_rpm did not round-trip: %v", rl.PerIPRPM)
	}
	if rl.EndpointLimits[0].Scope != "shared" || rl.EndpointLimits[1].Scope != "" {
		t.Fatalf("scopes did not round-trip: %+v", rl.EndpointLimits)
	}
}
