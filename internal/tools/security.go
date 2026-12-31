package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

func registerSecurityReadTools(s *mcp.Server, api API) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_cluster_security",
		Description: "Get one cluster's edge-security configuration: IP access control (on or off, per-path allow rules and a deny list blocked on every path), rate limiting (including the trusted list of IP addresses and CIDRs that skip every rate limit), WAF, geo-blocking and bot management, with the sections that are configured. CAPTCHA hostnames are listed separately by skycloak_list_cluster_captcha_domains, and the requests these rules acted on are in skycloak_get_security_logs.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get cluster security"},
	}, getClusterSecurityHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_cluster_captcha_domains",
		Description: "List the hostnames registered for CAPTCHA protection on one cluster, with the maximum the workspace allows. Needs cluster_id from skycloak_list_clusters. The rest of the edge-security configuration is skycloak_get_cluster_security.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List CAPTCHA domains"},
	}, listClusterCAPTCHADomainsHandler(api))
}

func registerSecurityWriteTools(s *mcp.Server, api API) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_update_cluster_security",
		Description: "Update one cluster's edge-security configuration: IP access control, rate limiting, WAF, geo-blocking and bot management. Only the sections you send are changed and CAPTCHA settings are left as they are. Inside ip_access_control, enabled, path_rules and deny_ips_or_cidrs are each optional and one left out keeps its stored value; a given path_rules or deny_ips_or_cidrs list replaces the stored one in full and an empty deny list clears it. The deny list holds up to 1000 IPv4 or IPv6 addresses and CIDRs, blocked on every path, and applies only while ip_access_control.enabled is true. A bad entry is refused by the API and named in the error. Inside rate_limiting, trusted_ips_or_cidrs is optional (part of Advanced Rate Limiting): up to 20 IPv4 or IPv6 addresses and CIDRs whose requests skip every rate limit, including the global ceiling; IPv4 CIDRs must be /16 or narrower and IPv6 CIDRs /32 or narrower, a bare address is one host, an entry may not repeat, and IPv4-mapped IPv6 entries are refused; a given list replaces the stored one in full, an empty list clears it and a rate_limiting that leaves it out keeps the stored list; setting it needs the rate limiting plan feature (the API refuses with 402 without it), the API names a bad entry in its refusal, and IP access control and geo-blocking still apply to trusted addresses, so list only addresses you control. Inside rate_limiting, login_protection (part of Advanced Rate Limiting, off until turned on and enforced only while rate_limiting.enabled is true) limits sign-in, sign-up and reset form posts to form_rpm per client IP for each form (default 20) and the authorization endpoint to authorization_rpm per client IP (default 120), skips the realms in excluded_realms, and a rate_limiting that leaves it out keeps the stored setting, as a form_rpm, authorization_rpm or excluded_realms left out of a given login_protection keeps its stored value; setting it needs the rate limiting plan feature, and the API refuses with 402 without it. Inside waf, exclusions holds paths (with path_match_type prefix, the default, or pattern, where * matches exactly one path segment, everything else is literal and the pattern must match the whole request path), rules (rule_ids, optionally limited to paths) and targets (rule_ids switched off for one named parameter, cookie or header only: target is ARGS, ARGS_GET, ARGS_POST, REQUEST_COOKIES, REQUEST_COOKIES_NAMES or REQUEST_HEADERS, name is matched literally, paths are optional); a waf that leaves exclusions out, or an exclusions that leaves a field out, keeps the stored value, a given list replaces the stored one in full and an empty list clears it. The rules apply at the edge straight away, so a wrong allow-list entry, deny entry, geo rule or change to ip_access_control.enabled can lock legitimate users out of the cluster.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), IdempotentHint: true, Title: "Update cluster security"},
	}, updateClusterSecurityHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_add_cluster_captcha_domain",
		Description: "Register one hostname for CAPTCHA protection on a cluster, so sign-in requests to it can be challenged. There is a per-workspace maximum, reported by skycloak_list_cluster_captcha_domains. The rest of the edge-security configuration is untouched.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), Title: "Add CAPTCHA domain"},
	}, addClusterCAPTCHADomainHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_remove_cluster_captcha_domain",
		Description: "Remove one hostname from CAPTCHA protection on a cluster, so requests to it stop being challenged. Set confirm=true to proceed. It does not remove a custom domain, which is skycloak_delete_domain.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(true), Title: "Remove CAPTCHA domain"},
	}, removeClusterCAPTCHADomainHandler(api))
}

func getClusterSecurityHandler(api API) mcp.ToolHandlerFor[ListDomainsInput, skycloak.ClusterSecurity] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ListDomainsInput) (*mcp.CallToolResult, skycloak.ClusterSecurity, error) {
		if in.ClusterID == "" {
			return errResult("cluster_id is required"), skycloak.ClusterSecurity{}, nil
		}
		sec, err := api.GetClusterSecurity(ctx, in.ClusterID)
		if err != nil {
			return toolError(err), skycloak.ClusterSecurity{}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: securityText(sec)}}}, *sec, nil
	}
}

// UpdateClusterSecurityInput is the input for skycloak_update_cluster_security.
type UpdateClusterSecurityInput struct {
	ClusterID       string                    `json:"cluster_id" jsonschema:"the cluster ID"`
	IPAccessControl *skycloak.IPAccessControl `json:"ip_access_control,omitempty" jsonschema:"IP access control: enabled, path_rules (per-path allow rules) and deny_ips_or_cidrs (blocked on every path, only while enabled is true); a field left out keeps its stored value"`
	RateLimiting    *skycloak.RateLimiting    `json:"rate_limiting,omitempty" jsonschema:"request-rate ceilings: global_rpm (at least 1), per_ip_rpm (0 turns the per-IP limit off, otherwise at least 60) and endpoint_limits, each with a path matched exactly without its query string, an rpm and a scope of per_ip (the default) or shared, and trusted_ips_or_cidrs (at most 20 addresses or CIDRs that skip every rate limit; IPv4 /16 or narrower, IPv6 /32 or narrower), and login_protection (enabled, form_rpm, authorization_rpm, excluded_realms; a form_rpm, authorization_rpm or excluded_realms left out keeps its stored value). Changes take 1 to 2 minutes to apply"`
	WAF             *skycloak.WAF             `json:"waf,omitempty" jsonschema:"web application firewall settings"`
	GeoBlocking     *skycloak.GeoBlocking     `json:"geo_blocking,omitempty" jsonschema:"country-based access control"`
	BotManagement   *skycloak.BotManagement   `json:"bot_management,omitempty" jsonschema:"bot detection and challenge settings"`
}

func updateClusterSecurityHandler(api API) mcp.ToolHandlerFor[UpdateClusterSecurityInput, skycloak.ClusterSecurity] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in UpdateClusterSecurityInput) (*mcp.CallToolResult, skycloak.ClusterSecurity, error) {
		if in.ClusterID == "" {
			return errResult("cluster_id is required"), skycloak.ClusterSecurity{}, nil
		}
		sec := &skycloak.ClusterSecurity{
			IPAccessControl: in.IPAccessControl, RateLimiting: in.RateLimiting, WAF: in.WAF,
			GeoBlocking: in.GeoBlocking, BotManagement: in.BotManagement,
		}
		normaliseClusterSecurity(sec)
		updated, err := api.UpdateClusterSecurity(ctx, in.ClusterID, sec)
		if err != nil {
			return toolError(err), skycloak.ClusterSecurity{}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Updated cluster security. " + securityText(updated)}}}, *updated, nil
	}
}

// CAPTCHADomainsOutput is the structured list result for CAPTCHA domains.
type CAPTCHADomainsOutput struct {
	Domains    []skycloak.CAPTCHADomain `json:"domains"`
	MaxAllowed int                      `json:"max_allowed"`
	Count      int                      `json:"count"`
}

func listClusterCAPTCHADomainsHandler(api API) mcp.ToolHandlerFor[ListDomainsInput, CAPTCHADomainsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ListDomainsInput) (*mcp.CallToolResult, CAPTCHADomainsOutput, error) {
		if in.ClusterID == "" {
			return errResult("cluster_id is required"), CAPTCHADomainsOutput{}, nil
		}
		info, err := api.ListClusterCAPTCHADomains(ctx, in.ClusterID)
		if err != nil {
			return toolError(err), CAPTCHADomainsOutput{}, nil
		}
		var b strings.Builder
		for _, d := range info.Domains {
			fmt.Fprintf(&b, "- %s (created %s)\n", d.Hostname, d.CreatedAt)
		}
		if len(info.Domains) == 0 {
			b.WriteString("No CAPTCHA domains configured.")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, CAPTCHADomainsOutput{Domains: info.Domains, MaxAllowed: info.MaxAllowed, Count: len(info.Domains)}, nil
	}
}

// CAPTCHADomainInput identifies a CAPTCHA domain on a cluster.
type CAPTCHADomainInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	Hostname  string `json:"hostname" jsonschema:"the hostname to register for CAPTCHA protection"`
}

func addClusterCAPTCHADomainHandler(api API) mcp.ToolHandlerFor[CAPTCHADomainInput, skycloak.CAPTCHADomain] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CAPTCHADomainInput) (*mcp.CallToolResult, skycloak.CAPTCHADomain, error) {
		if in.ClusterID == "" || in.Hostname == "" {
			return errResult("cluster_id and hostname are required"), skycloak.CAPTCHADomain{}, nil
		}
		domain, err := api.AddClusterCAPTCHADomain(ctx, in.ClusterID, in.Hostname)
		if err != nil {
			return toolError(err), skycloak.CAPTCHADomain{}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Added CAPTCHA domain %s.", domain.Hostname)}}}, *domain, nil
	}
}

// RemoveCAPTCHADomainInput confirms removal of a CAPTCHA domain.
type RemoveCAPTCHADomainInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	Hostname  string `json:"hostname" jsonschema:"the hostname to remove"`
	Confirm   bool   `json:"confirm" jsonschema:"must be true to confirm removal"`
}

func removeClusterCAPTCHADomainHandler(api API) mcp.ToolHandlerFor[RemoveCAPTCHADomainInput, struct{}] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in RemoveCAPTCHADomainInput) (*mcp.CallToolResult, struct{}, error) {
		if in.ClusterID == "" || in.Hostname == "" {
			return errResult("cluster_id and hostname are required"), struct{}{}, nil
		}
		if !in.Confirm {
			return errResult(fmt.Sprintf("Refusing to remove CAPTCHA domain %s: set confirm=true.", in.Hostname)), struct{}{}, nil
		}
		if err := api.RemoveClusterCAPTCHADomain(ctx, in.ClusterID, in.Hostname); err != nil {
			return toolError(err), struct{}{}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: fmt.Sprintf("Removed CAPTCHA domain %s.", in.Hostname)}}}, struct{}{}, nil
	}
}

func securityText(s *skycloak.ClusterSecurity) string {
	var on []string
	if s.IPAccessControl != nil {
		ip := s.IPAccessControl
		rules, deny := 0, 0
		if ip.PathRules != nil {
			rules = len(*ip.PathRules)
		}
		if ip.DenyIPsOrCIDRs != nil {
			deny = len(*ip.DenyIPsOrCIDRs)
		}
		enabled := ip.Enabled != nil && *ip.Enabled
		on = append(on, fmt.Sprintf("ip_access_control(enabled=%t, %d rules, %d deny entries)", enabled, rules, deny))
	}
	if rl := s.RateLimiting; rl != nil {
		line := fmt.Sprintf("rate_limiting(enabled=%t", rl.Enabled)
		if lp := rl.LoginProtection; lp != nil {
			line += fmt.Sprintf(", login_protection=%t", lp.Enabled)
		}
		on = append(on, fmt.Sprintf("%s, %d trusted entries)", line, lenOf(rl.TrustedIPsOrCIDRs)))
	}
	if s.WAF != nil {
		line := fmt.Sprintf("waf(enabled=%t mode=%s preset=%s", s.WAF.Enabled, s.WAF.Mode, s.WAF.Preset)
		if ex := s.WAF.Exclusions; ex != nil {
			line += fmt.Sprintf(", exclusions: %d paths (%s), %d rules, %d targets", lenOf(ex.Paths), ex.PathMatchType, lenOf(ex.Rules), lenOf(ex.Targets))
		}
		on = append(on, line+")")
	}
	if s.GeoBlocking != nil {
		on = append(on, fmt.Sprintf("geo_blocking(enabled=%t mode=%s)", s.GeoBlocking.Enabled, s.GeoBlocking.Mode))
	}
	if s.BotManagement != nil {
		on = append(on, fmt.Sprintf("bot_management(enabled=%t)", s.BotManagement.Enabled))
	}
	if len(on) == 0 {
		return "No managed security sections configured."
	}
	return strings.Join(on, ", ")
}

func lenOf[T any](p *[]T) int {
	if p == nil {
		return 0
	}
	return len(*p)
}
