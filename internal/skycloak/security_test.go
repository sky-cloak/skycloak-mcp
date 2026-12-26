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
		Enabled: true, FormRPM: int64Ptr(30), AuthorizationRPM: int64Ptr(200), ExcludedRealms: &realms,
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
	if got == nil || !got.Enabled || *got.FormRPM != 30 || *got.AuthorizationRPM != 200 || len(*got.ExcludedRealms) != 1 {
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

func int64Ptr(v int64) *int64 { return &v }

// rateLimitUpdateServer serves a stored rate limiting config and records the
// body of the update.
func rateLimitUpdateServer(t *testing.T, stored string) (*httptest.Server, *map[string]any) {
	t.Helper()
	sent := map[string]any{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
				t.Error(err)
			}
		}
		writeJSON(w, http.StatusOK, `{"rate_limiting":`+stored+`}`)
	}))
	t.Cleanup(srv.Close)
	return srv, &sent
}

const storedLoginProtection = `{"enabled":true,"login_protection":{"enabled":true,"form_rpm":7,"authorization_rpm":40,"excluded_realms":["staging"]}}`

func TestUpdateClusterSecurityLoginProtectionBody(t *testing.T) {
	for _, tc := range []struct {
		name   string
		stored string
		given  *LoginProtection
		want   string // the login_protection sent, "" for none
	}{
		{"block left out", storedLoginProtection, nil, ""},
		{"only enabled keeps the rest", storedLoginProtection, &LoginProtection{Enabled: false},
			`{"authorization_rpm":40,"enabled":false,"excluded_realms":["staging"],"form_rpm":7}`},
		{"given fields replace", storedLoginProtection, &LoginProtection{Enabled: true, FormRPM: int64Ptr(30), AuthorizationRPM: int64Ptr(200), ExcludedRealms: &[]string{"dev"}},
			`{"authorization_rpm":200,"enabled":true,"excluded_realms":["dev"],"form_rpm":30}`},
		{"empty list clears", storedLoginProtection, &LoginProtection{Enabled: true, ExcludedRealms: &[]string{}},
			`{"authorization_rpm":40,"enabled":true,"excluded_realms":[],"form_rpm":7}`},
		{"zero and negative are sent", storedLoginProtection, &LoginProtection{Enabled: true, FormRPM: int64Ptr(0), AuthorizationRPM: int64Ptr(-1)},
			`{"authorization_rpm":-1,"enabled":true,"excluded_realms":["staging"],"form_rpm":0}`},
		{"nothing stored", `{"enabled":true}`, &LoginProtection{Enabled: true}, `{"enabled":true}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, sent := rateLimitUpdateServer(t, tc.stored)
			_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true, LoginProtection: tc.given}})
			if err != nil {
				t.Fatal(err)
			}
			lp, ok := (*sent)["rate_limiting"].(map[string]any)["login_protection"]
			if tc.want == "" {
				if ok {
					t.Fatalf("login_protection sent as %v although left out", lp)
				}
				return
			}
			got, err := json.Marshal(lp)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Fatalf("login_protection sent as %s, want %s", got, tc.want)
			}
		})
	}
}

func TestUpdateClusterSecurityNamesBadLoginLimitFrom422(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, `{"rate_limiting":`+storedLoginProtection+`}`)
			return
		}
		writeJSON(w, http.StatusUnprocessableEntity, `{"title":"Validation failed","status":422,"errors":[{"field":"rate_limiting.login_protection.form_rpm","value":0,"detail":"must be at least 1"}]}`)
	}))
	defer srv.Close()
	_, err := newTestClient(srv.URL).UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true, LoginProtection: &LoginProtection{Enabled: true, FormRPM: int64Ptr(0)}}})
	if err == nil || !strings.Contains(err.Error(), "login_protection.form_rpm") {
		t.Fatalf("error = %v, want it to name the field", err)
	}
}

func TestSecurityFromAPIWithoutLoginProtection(t *testing.T) {
	body := apiclient.ClusterSecurityConfig{RateLimiting: &apiclient.RateLimitingConfig{Enabled: true}}
	if securityFromAPI(&body).RateLimiting.LoginProtection != nil {
		t.Fatal("login_protection appeared although the API returned none")
	}
}

func TestWAFExclusionsRoundTrip(t *testing.T) {
	paths := []string{"/realms/*/protocol/openid-connect/auth"}
	targets := []WAFTargetExclusion{{RuleIDs: []string{"942100", "942540"}, Target: "ARGS_GET", Name: "redirect_uri", Paths: []string{"/auth"}, MatchType: "pattern"}}
	rules := []WAFRuleExclusion{{RuleIDs: []string{"932160"}, Paths: []string{"/token"}}}
	in := &ClusterSecurity{WAF: &WAF{Enabled: true, Mode: "block", Preset: "full_crs", ParanoiaLevel: 1, Exclusions: &WAFExclusions{
		Paths: &paths, PathMatchType: "pattern", Rules: &rules, Targets: &targets,
	}}}
	var body apiclient.ClusterSecurityConfig
	in.applyToAPI(&body, nil)

	raw, err := json.Marshal(body.Waf.Exclusions)
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]any
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	if sent["path_match_type"] != "pattern" {
		t.Fatalf("path_match_type sent as %v", sent["path_match_type"])
	}
	tg := sent["targets"].([]any)[0].(map[string]any)
	if tg["target"] != "ARGS_GET" || tg["name"] != "redirect_uri" || tg["match_type"] != "pattern" {
		t.Fatalf("target exclusion sent as %v", tg)
	}
	if r := sent["rules"].([]any)[0].(map[string]any); r["match_type"] != nil {
		t.Fatalf("a rule exclusion that gave no match_type sent %v", r["match_type"])
	}

	got := securityFromAPI(&body).WAF.Exclusions
	if got.PathMatchType != "pattern" || (*got.Paths)[0] != paths[0] || len(*got.Rules) != 1 {
		t.Fatalf("exclusions did not round-trip: %+v", got)
	}
	if rt := (*got.Rules)[0]; rt.MatchType != "prefix" || rt.RuleIDs[0] != "932160" {
		t.Fatalf("rule exclusion = %+v, want the default prefix shown", rt)
	}
	if tt := (*got.Targets)[0]; tt.Target != "ARGS_GET" || tt.Name != "redirect_uri" || tt.MatchType != "pattern" || len(tt.RuleIDs) != 2 {
		t.Fatalf("target exclusion = %+v", tt)
	}
}

func TestSecurityFromAPIWAFWithoutExclusionsShowsEmptyLists(t *testing.T) {
	body := apiclient.ClusterSecurityConfig{Waf: &apiclient.WAFConfig{Enabled: true, Mode: "detect", Preset: "full_crs", ParanoiaLevel: 1}}
	ex := securityFromAPI(&body).WAF.Exclusions
	if ex == nil || ex.PathMatchType != "prefix" || ex.Paths == nil || ex.Rules == nil || ex.Targets == nil || len(*ex.Targets) != 0 {
		t.Fatalf("exclusions = %+v, want empty lists and the default match type", ex)
	}
}

func TestUpdateClusterSecurityKeepsStoredWAFExclusionsWhenOmitted(t *testing.T) {
	const stored = `{"waf":{"enabled":true,"mode":"detect","paranoia_level":1,"preset":"full_crs","exclusions":{"paths":["/a"],"path_match_type":"pattern","rules":[{"rule_ids":["1"]}],"targets":[{"rule_ids":["942100"],"target":"ARGS","name":"q"}]}}}`
	var sent map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			writeJSON(w, http.StatusOK, stored)
			return
		}
		if err := json.NewDecoder(r.Body).Decode(&sent); err != nil {
			t.Error(err)
		}
		writeJSON(w, http.StatusOK, stored)
	}))
	defer srv.Close()
	c := newTestClient(srv.URL)

	// No exclusions given: everything stored is kept.
	if _, err := c.UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{WAF: &WAF{Enabled: true, Mode: "block", Preset: "full_crs", ParanoiaLevel: 1}}); err != nil {
		t.Fatal(err)
	}
	ex := sent["waf"].(map[string]any)["exclusions"].(map[string]any)
	if ex["path_match_type"] != "pattern" || len(ex["targets"].([]any)) != 1 || len(ex["rules"].([]any)) != 1 || len(ex["paths"].([]any)) != 1 {
		t.Fatalf("stored exclusions were not kept: %v", ex)
	}

	// Only targets given, and empty: targets are cleared, the rest is kept.
	none := []WAFTargetExclusion{}
	if _, err := c.UpdateClusterSecurity(t.Context(), cuid, &ClusterSecurity{WAF: &WAF{Enabled: true, Mode: "block", Preset: "full_crs", ParanoiaLevel: 1, Exclusions: &WAFExclusions{Targets: &none}}}); err != nil {
		t.Fatal(err)
	}
	ex = sent["waf"].(map[string]any)["exclusions"].(map[string]any)
	if t2, ok := ex["targets"].([]any); !ok || len(t2) != 0 {
		t.Fatalf("an empty targets list must clear the stored one: %v", ex["targets"])
	}
	if ex["path_match_type"] != "pattern" || len(ex["rules"].([]any)) != 1 || len(ex["paths"].([]any)) != 1 {
		t.Fatalf("fields left out were not kept: %v", ex)
	}
}

func TestTrustedIPsRoundTrip(t *testing.T) {
	trusted := []string{"192.0.2.10", "198.51.100.0/24", "2001:db8::/32"}
	var body apiclient.ClusterSecurityConfig
	(&ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true, TrustedIPsOrCIDRs: &trusted}}).applyToAPI(&body, nil)

	raw, err := json.Marshal(body.RateLimiting)
	if err != nil {
		t.Fatal(err)
	}
	var sent map[string]any
	if err := json.Unmarshal(raw, &sent); err != nil {
		t.Fatal(err)
	}
	list, _ := sent["trusted_ips_or_cidrs"].([]any)
	if len(list) != 3 || list[0] != "192.0.2.10" || list[2] != "2001:db8::/32" {
		t.Fatalf("trusted_ips_or_cidrs sent as %v", sent["trusted_ips_or_cidrs"])
	}

	got := securityFromAPI(&body).RateLimiting.TrustedIPsOrCIDRs
	if got == nil || len(*got) != 3 || (*got)[1] != "198.51.100.0/24" {
		t.Fatalf("trusted list did not round-trip: %v", got)
	}
}

func TestTrustedIPsLeftOutIsNotSentAndEmptyClears(t *testing.T) {
	var body apiclient.ClusterSecurityConfig
	(&ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true}}).applyToAPI(&body, nil)
	if body.RateLimiting.TrustedIpsOrCidrs != nil {
		t.Fatal("trusted_ips_or_cidrs was sent although the caller left it out")
	}

	body = apiclient.ClusterSecurityConfig{}
	empty := []string{}
	(&ClusterSecurity{RateLimiting: &RateLimiting{Enabled: true, TrustedIPsOrCIDRs: &empty}}).applyToAPI(&body, nil)
	if body.RateLimiting.TrustedIpsOrCidrs == nil || len(*body.RateLimiting.TrustedIpsOrCidrs) != 0 {
		t.Fatalf("an empty list must be sent to clear the stored one: %v", body.RateLimiting.TrustedIpsOrCidrs)
	}
	raw, _ := json.Marshal(body.RateLimiting)
	if !strings.Contains(string(raw), `"trusted_ips_or_cidrs":[]`) {
		t.Fatalf("empty list not on the wire: %s", raw)
	}
}

func TestSecurityFromAPIWithoutTrustedIPs(t *testing.T) {
	body := apiclient.ClusterSecurityConfig{RateLimiting: &apiclient.RateLimitingConfig{Enabled: true}}
	if securityFromAPI(&body).RateLimiting.TrustedIPsOrCIDRs != nil {
		t.Fatal("a trusted list appeared although the API returned none")
	}
}
