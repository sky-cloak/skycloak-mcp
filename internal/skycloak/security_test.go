package skycloak

import (
	"encoding/json"

	"github.com/sky-cloak/skycloak-mcp/internal/apiclient"
	"net/http"
	"net/http/httptest"
	"strings"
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
	in.applyToAPI(&body, nil)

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

// ipUpdateServer serves a stored IP access control config and records the body
// of the update.
func ipUpdateServer(t *testing.T, stored string) (*httptest.Server, *map[string]any) {
	t.Helper()
	sent := map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, `{"ip_access_control":`+stored+`}`)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		writeJSON(w, http.StatusOK, `{"ip_access_control":`+stored+`}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &sent
}

const storedIP = `{"enabled":true,"path_rules":[{"path":"/admin","allowed_cidrs":["203.0.113.0/24"]}],"deny_ips_or_cidrs":["192.0.2.10","2001:db8::/32"]}`

func TestUpdateClusterSecurityKeepsStoredIPAccessControlWhenOmitted(t *testing.T) {
	for _, tc := range []struct {
		name    string
		stored  string
		enabled bool
	}{
		{"stored on", storedIP, true},
		{"stored off", `{"enabled":false,"path_rules":[],"deny_ips_or_cidrs":["192.0.2.10"]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, sent := ipUpdateServer(t, tc.stored)
			_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{IPAccessControl: &IPAccessControl{}})
			if err != nil {
				t.Fatal(err)
			}
			ip := (*sent)["ip_access_control"].(map[string]any)
			if ip["enabled"] != tc.enabled {
				t.Fatalf("enabled = %v, want the stored %t", ip["enabled"], tc.enabled)
			}
			deny, ok := ip["deny_ips_or_cidrs"].([]any)
			if !ok || len(deny) == 0 || deny[0] != "192.0.2.10" {
				t.Fatalf("stored deny list not sent back: %v", ip)
			}
			rules, ok := ip["path_rules"].([]any)
			if !ok {
				t.Fatalf("path_rules not sent as a list: %v", ip)
			}
			if tc.enabled && (len(rules) != 1 || rules[0].(map[string]any)["path"] != "/admin") {
				t.Fatalf("stored path rule lost: %v", rules)
			}
			if tc.enabled && (len(deny) != 2 || deny[1] != "2001:db8::/32") {
				t.Fatalf("stored deny entries changed: %v", deny)
			}
		})
	}
}

func TestUpdateClusterSecurityKeepsStoredRulesWhenOnlyDenyListGiven(t *testing.T) {
	srv, sent := ipUpdateServer(t, storedIP)
	deny := []string{"198.51.100.0/24"}
	_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{IPAccessControl: &IPAccessControl{DenyIPsOrCIDRs: &deny}})
	if err != nil {
		t.Fatal(err)
	}
	ip := (*sent)["ip_access_control"].(map[string]any)
	if got := ip["deny_ips_or_cidrs"].([]any); len(got) != 1 || got[0] != "198.51.100.0/24" {
		t.Fatalf("deny list = %v, want the given list in full", got)
	}
	if rules := ip["path_rules"].([]any); len(rules) != 1 || rules[0].(map[string]any)["path"] != "/admin" {
		t.Fatalf("stored path rules lost: %v", ip["path_rules"])
	}
	if ip["enabled"] != true {
		t.Fatalf("enabled = %v, want the stored true", ip["enabled"])
	}
}

func TestUpdateClusterSecurityClearsDenyListAndSendsGivenEnabledAndRules(t *testing.T) {
	srv, sent := ipUpdateServer(t, storedIP)
	off, empty, rules := false, []string{}, []IPPathRule{{Path: "/metrics", AllowedIPs: []string{"192.0.2.1"}}}
	_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{IPAccessControl: &IPAccessControl{Enabled: &off, DenyIPsOrCIDRs: &empty, PathRules: &rules}})
	if err != nil {
		t.Fatal(err)
	}
	ip := (*sent)["ip_access_control"].(map[string]any)
	if got, ok := ip["deny_ips_or_cidrs"].([]any); !ok || len(got) != 0 {
		t.Fatalf("deny list = %v, want an empty list sent", ip["deny_ips_or_cidrs"])
	}
	if ip["enabled"] != false {
		t.Fatalf("enabled = %v, want the given false", ip["enabled"])
	}
	if got := ip["path_rules"].([]any); len(got) != 1 || got[0].(map[string]any)["path"] != "/metrics" {
		t.Fatalf("path rules = %v, want the given rules", got)
	}
}

func TestGetClusterSecurityReturnsEnabledAndDenyList(t *testing.T) {
	srv, _ := ipUpdateServer(t, storedIP)
	sec, err := newTestClient(srv.URL).GetClusterSecurity(t.Context(), cuid)
	if err != nil {
		t.Fatal(err)
	}
	ip := sec.IPAccessControl
	if ip.Enabled == nil || !*ip.Enabled || len(*ip.DenyIPsOrCIDRs) != 2 || len(*ip.PathRules) != 1 {
		t.Fatalf("read back %+v", ip)
	}
}

func TestUpdateClusterSecurityNamesBadDenyEntryFrom422(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, `{"ip_access_control":`+storedIP+`}`)
			return
		}
		writeJSON(w, http.StatusUnprocessableEntity, `{"title":"Validation failed","status":422,"errors":[{"field":"ip_access_control.deny_ips_or_cidrs[1]","value":"192.0.2.999","detail":"not a valid IP or CIDR"}]}`)
	}))
	defer srv.Close()
	deny := []string{"192.0.2.10", "192.0.2.999"}
	_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{IPAccessControl: &IPAccessControl{DenyIPsOrCIDRs: &deny}})
	if err == nil || !strings.Contains(err.Error(), "192.0.2.999") || !strings.Contains(err.Error(), "deny_ips_or_cidrs[1]") {
		t.Fatalf("error = %v, want it to name the bad entry", err)
	}
}

func TestUpdateClusterSecuritySendsOffAndNoRulesWhenNothingStored(t *testing.T) {
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			_ = json.NewDecoder(r.Body).Decode(&sent)
		}
		writeJSON(w, http.StatusOK, `{}`)
	}))
	defer srv.Close()
	_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{IPAccessControl: &IPAccessControl{}})
	if err != nil {
		t.Fatal(err)
	}
	ip := sent["ip_access_control"].(map[string]any)
	if ip["enabled"] != false {
		t.Fatalf("enabled = %v, want false", ip["enabled"])
	}
	if rules, ok := ip["path_rules"].([]any); !ok || len(rules) != 0 {
		t.Fatalf("path_rules = %v, want an empty list", ip["path_rules"])
	}
}

func TestLoginProtectionRoundTrip(t *testing.T) {
	realms := []string{"staging"}
	in := &ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true, LoginProtection: &LoginProtection{
		Enabled: true, FormRPM: 30, AuthorizationRPM: 200, ExcludedRealms: &realms,
	}}}
	var body apiclient.ClusterSecurityConfig
	in.applyToAPI(&body, nil)

	raw, err := json.Marshal(body.RateLimiting)
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]any
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	lp := sent["login_protection"].(map[string]any)
	if lp["enabled"] != true || lp["form_rpm"] != float64(30) || lp["authorization_rpm"] != float64(200) {
		t.Fatalf("login_protection sent as %v", lp)
	}
	if r := lp["excluded_realms"].([]any); len(r) != 1 || r[0] != "staging" {
		t.Fatalf("excluded_realms sent as %v", r)
	}

	got := securityFromAPI(&body).RateLimiting.LoginProtection
	if got == nil || !got.Enabled || got.FormRPM != 30 || got.AuthorizationRPM != 200 || len(*got.ExcludedRealms) != 1 {
		t.Fatalf("login_protection did not round-trip: %+v", got)
	}
}

func TestLoginProtectionLeftOutOrDefaultsAreNotSent(t *testing.T) {
	var body apiclient.ClusterSecurityConfig
	(&ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true}}).applyToAPI(&body, nil)
	if body.RateLimiting.LoginProtection != nil {
		t.Fatal("login_protection was sent although the caller left it out")
	}

	body = apiclient.ClusterSecurityConfig{}
	empty := []string{}
	(&ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true, LoginProtection: &LoginProtection{ExcludedRealms: &empty}}}).applyToAPI(&body, nil)
	lp := body.RateLimiting.LoginProtection
	if lp.Enabled || lp.FormRpm != nil || lp.AuthorizationRpm != nil {
		t.Fatalf("unset limits were sent: %+v", lp)
	}
	if lp.ExcludedRealms == nil || len(*lp.ExcludedRealms) != 0 {
		t.Fatalf("an empty excluded_realms must be sent to clear the list: %v", lp.ExcludedRealms)
	}
}

func TestSecurityFromAPIWithoutLoginProtection(t *testing.T) {
	body := apiclient.ClusterSecurityConfig{RateLimiting: &apiclient.RateLimitingConfig{Enabled: true}}
	if securityFromAPI(&body).RateLimiting.LoginProtection != nil {
		t.Fatal("login_protection appeared although the API returned none")
	}
}
