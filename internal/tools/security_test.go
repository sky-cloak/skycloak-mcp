package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

func TestGetClusterSecurityHandler(t *testing.T) {
	res, out, err := getClusterSecurityHandler(stubAPI{})(context.Background(), nil, ListDomainsInput{ClusterID: "c1"})
	if err != nil || res.IsError || out.WAF == nil || !out.WAF.Enabled {
		t.Fatalf("getClusterSecurity: err=%v res=%v out=%+v", err, res.IsError, out)
	}
}

func TestUpdateClusterSecurityHandler(t *testing.T) {
	res, out, err := updateClusterSecurityHandler(stubAPI{})(context.Background(), nil, UpdateClusterSecurityInput{
		ClusterID:   "c1",
		WAF:         &skycloak.WAF{Enabled: true, Mode: "block", Preset: "owasp_top_10", ParanoiaLevel: 1},
		GeoBlocking: &skycloak.GeoBlocking{Enabled: true, Mode: "blocklist", Countries: []string{"KP"}},
	})
	if err != nil || res.IsError || out.WAF == nil || out.GeoBlocking == nil {
		t.Fatalf("updateClusterSecurity: err=%v res=%v out=%+v", err, res.IsError, out)
	}
}

func TestUpdateClusterSecurityRequiresClusterID(t *testing.T) {
	res, _, err := updateClusterSecurityHandler(stubAPI{})(context.Background(), nil, UpdateClusterSecurityInput{})
	if err != nil || !res.IsError {
		t.Fatalf("expected error result for missing cluster_id")
	}
}

func TestSecurityTextStatesIPAccessControlState(t *testing.T) {
	on, deny := true, []string{"192.0.2.10", "198.51.100.0/24"}
	got := securityText(&skycloak.ClusterSecurity{IPAccessControl: &skycloak.IPAccessControl{Enabled: &on, DenyIPsOrCIDRs: &deny}})
	if got != "ip_access_control(enabled=true, 0 rules, 2 deny entries)" {
		t.Fatalf("text = %q", got)
	}
}

type captureSecurityAPI struct {
	stubAPI
	got *skycloak.ClusterSecurity
}

func (c *captureSecurityAPI) UpdateClusterSecurity(_ context.Context, _ string, sec *skycloak.ClusterSecurity) (*skycloak.ClusterSecurity, error) {
	c.got = sec
	return sec, nil
}

func TestUpdateClusterSecurityHandlerPassesOnlyGivenIPFields(t *testing.T) {
	deny, on := []string{"192.0.2.10"}, true
	for _, tc := range []struct {
		name string
		in   skycloak.IPAccessControl
		deny bool
		en   bool
	}{
		{"deny list only", skycloak.IPAccessControl{DenyIPsOrCIDRs: &deny}, true, false},
		{"enabled only", skycloak.IPAccessControl{Enabled: &on}, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			api := &captureSecurityAPI{}
			ip := tc.in
			res, _, err := updateClusterSecurityHandler(api)(context.Background(), nil, UpdateClusterSecurityInput{ClusterID: "c1", IPAccessControl: &ip})
			if err != nil || res.IsError {
				t.Fatalf("err=%v res=%v", err, res.IsError)
			}
			got := api.got.IPAccessControl
			if got.PathRules != nil || (got.DenyIPsOrCIDRs != nil) != tc.deny || (got.Enabled != nil) != tc.en {
				t.Fatalf("reached the API layer as %+v", got)
			}
		})
	}
}

type refusingSecurityAPI struct{ stubAPI }

func (refusingSecurityAPI) UpdateClusterSecurity(context.Context, string, *skycloak.ClusterSecurity) (*skycloak.ClusterSecurity, error) {
	return nil, &skycloak.APIError{StatusCode: 422, Problem: skycloak.Problem{
		Title: "Unprocessable Entity",
		Errors: []skycloak.FieldProblem{{
			Field: "ip_access_control.deny_ips_or_cidrs", Value: "203.0.113.0/2", Detail: "range too wide",
		}},
	}}
}

func TestUpdateClusterSecurityRefusalNamesBadEntry(t *testing.T) {
	deny := []string{"203.0.113.0/2"}
	res, _, err := updateClusterSecurityHandler(refusingSecurityAPI{})(context.Background(), nil, UpdateClusterSecurityInput{
		ClusterID:       "c1",
		IPAccessControl: &skycloak.IPAccessControl{DenyIPsOrCIDRs: &deny},
	})
	if err != nil || res == nil || !res.IsError {
		t.Fatalf("expected tool error result: err=%v res=%+v", err, res)
	}
	text := ""
	for _, c := range res.Content {
		if tc, ok := c.(*mcp.TextContent); ok {
			text += tc.Text
		}
	}
	if !strings.Contains(text, "203.0.113.0/2") {
		t.Fatalf("refusal text does not name the entry: %q", text)
	}
}

func TestSecurityTextStatesRateLimiting(t *testing.T) {
	trusted := []string{"192.0.2.10", "198.51.100.0/24"}
	got := securityText(&skycloak.ClusterSecurity{RateLimiting: &skycloak.RateLimiting{Enabled: true, TrustedIPsOrCIDRs: &trusted, LoginProtection: &skycloak.LoginProtection{Enabled: true}}})
	if got != "rate_limiting(enabled=true, login_protection=true, 2 trusted entries)" {
		t.Fatalf("text = %q", got)
	}
	got = securityText(&skycloak.ClusterSecurity{RateLimiting: &skycloak.RateLimiting{Enabled: true}})
	if got != "rate_limiting(enabled=true, 0 trusted entries)" {
		t.Fatalf("absent trusted list: %q", got)
	}
	got = securityText(&skycloak.ClusterSecurity{RateLimiting: &skycloak.RateLimiting{Enabled: true, TrustedIPsOrCIDRs: &[]string{}}})
	if got != "rate_limiting(enabled=true, 0 trusted entries)" {
		t.Fatalf("text = %q", got)
	}
}

func TestUpdateClusterSecurityHandlerPassesLoginProtection(t *testing.T) {
	api := &captureSecurityAPI{}
	formRPM := int64(10)
	lp := &skycloak.LoginProtection{Enabled: true, FormRPM: &formRPM}
	res, _, err := updateClusterSecurityHandler(api)(context.Background(), nil, UpdateClusterSecurityInput{
		ClusterID: "c1", RateLimiting: &skycloak.RateLimiting{Enabled: true, LoginProtection: lp},
	})
	if err != nil || res.IsError {
		t.Fatalf("err=%v res=%v", err, res.IsError)
	}
	if api.got.RateLimiting.LoginProtection != lp {
		t.Fatalf("login_protection did not reach the API layer: %+v", api.got.RateLimiting)
	}
}

func TestSecurityTextStatesWAFExclusions(t *testing.T) {
	paths, rules, targets := []string{"/a"}, []skycloak.WAFRuleExclusion{{RuleIDs: []string{"1"}}}, []skycloak.WAFTargetExclusion{{RuleIDs: []string{"942100"}, Target: "ARGS", Name: "q"}, {RuleIDs: []string{"942100"}, Target: "ARGS", Name: "r"}}
	got := securityText(&skycloak.ClusterSecurity{WAF: &skycloak.WAF{Enabled: true, Mode: "block", Preset: "full_crs", Exclusions: &skycloak.WAFExclusions{
		Paths: &paths, PathMatchType: "pattern", Rules: &rules, Targets: &targets,
	}}})
	want := "waf(enabled=true mode=block preset=full_crs, exclusions: 1 paths (pattern), 1 rules, 2 targets)"
	if got != want {
		t.Fatalf("text = %q, want %q", got, want)
	}
}

func TestUpdateClusterSecurityHandlerPassesWAFExclusions(t *testing.T) {
	api := &captureSecurityAPI{}
	targets := []skycloak.WAFTargetExclusion{{RuleIDs: []string{"942100"}, Target: "ARGS_GET", Name: "redirect_uri"}}
	res, _, err := updateClusterSecurityHandler(api)(context.Background(), nil, UpdateClusterSecurityInput{
		ClusterID: "c1", WAF: &skycloak.WAF{Enabled: true, Mode: "block", Preset: "full_crs", ParanoiaLevel: 1, Exclusions: &skycloak.WAFExclusions{Targets: &targets}},
	})
	if err != nil || res.IsError {
		t.Fatalf("err=%v res=%v", err, res.IsError)
	}
	ex := api.got.WAF.Exclusions
	if ex.Paths != nil || ex.Rules != nil || ex.Targets == nil || (*ex.Targets)[0].Name != "redirect_uri" {
		t.Fatalf("exclusions reached the API layer as %+v", ex)
	}
}

func TestUpdateClusterSecurityHandlerPassesTrustedIPs(t *testing.T) {
	api := &captureSecurityAPI{}
	trusted := []string{"192.0.2.10", "198.51.100.0/24"}
	res, _, err := updateClusterSecurityHandler(api)(context.Background(), nil, UpdateClusterSecurityInput{
		ClusterID: "c1", RateLimiting: &skycloak.RateLimiting{Enabled: true, TrustedIPsOrCIDRs: &trusted},
	})
	if err != nil || res.IsError {
		t.Fatalf("err=%v res=%v", err, res.IsError)
	}
	if text := resultText(res); !strings.Contains(text, "rate_limiting(enabled=true, 2 trusted entries)") {
		t.Fatalf("update summary = %q", text)
	}
	if got := api.got.RateLimiting.TrustedIPsOrCIDRs; got == nil || len(*got) != 2 {
		t.Fatalf("trusted list did not reach the API layer: %+v", api.got.RateLimiting)
	}
}

func TestClusterSecurityDescriptionsStateTrustedList(t *testing.T) {
	cs := promptSession(t, true, nil)
	var readDesc, desc string
	for tool, err := range cs.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatalf("list tools: %v", err)
		}
		switch tool.Name {
		case "skycloak_get_cluster_security":
			readDesc = tool.Description
		case "skycloak_update_cluster_security":
			desc = tool.Description
		}
	}
	if !strings.Contains(readDesc, "trusted list") || !strings.Contains(readDesc, "skip every rate limit") {
		t.Errorf("the read tool description does not explain the trusted list: %q", readDesc)
	}
	for _, want := range []string{"trusted_ips_or_cidrs", "up to 20", "/16 or narrower", "/32 or narrower", "skip every rate limit", "402"} {
		if !strings.Contains(desc, want) {
			t.Errorf("the update tool description does not say %q", want)
		}
	}
}
