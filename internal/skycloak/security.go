package skycloak

import (
	"context"

	"github.com/sky-cloak/skycloak-mcp/internal/apiclient"
)

// ClusterSecurity is the edge-security configuration for a cluster (IP access
// control, rate limiting, WAF, geo-blocking, bot management). The CAPTCHA
// sub-config is not surfaced here and is preserved untouched on update.
type ClusterSecurity struct {
	IPAccessControl *IPAccessControl `json:"ip_access_control,omitempty"`
	RateLimiting    *RateLimiting    `json:"rate_limiting,omitempty"`
	WAF             *WAF             `json:"waf,omitempty"`
	GeoBlocking     *GeoBlocking     `json:"geo_blocking,omitempty"`
	BotManagement   *BotManagement   `json:"bot_management,omitempty"`
}

// IPPathRule restricts a URL path to a set of IPs/CIDRs.
type IPPathRule struct {
	Path         string   `json:"path"`
	Description  string   `json:"description,omitempty"`
	AllowedIPs   []string `json:"allowed_ips,omitempty"`
	AllowedCIDRs []string `json:"allowed_cidrs,omitempty"`
}

// IPAccessControl holds the IP access control switch, per-path IP allow rules
// and the deny list. On input a field left out keeps its stored value; an empty
// list clears it. On output every field is set.
type IPAccessControl struct {
	Enabled        *bool         `json:"enabled,omitempty" jsonschema:"whether IP access control is on; the path rules and the deny list apply only while it is true. Left out, the stored value is kept. The API keeps it on while any path rules exist, so false sent with path rules is not honored"`
	PathRules      *[]IPPathRule `json:"path_rules,omitempty" jsonschema:"per-path allow rules; a given list replaces the stored rules in full. Left out, the stored rules are kept"`
	DenyIPsOrCIDRs *[]string     `json:"deny_ips_or_cidrs,omitempty" jsonschema:"IPv4 and IPv6 addresses and CIDRs blocked on every path, at most 1000; a given list replaces the stored list in full, an empty list clears it, and left out the stored list is kept. Applies only while enabled is true"`
}

// EndpointLimit caps requests-per-minute on a path. The path is matched
// exactly, ignoring the query string. Scope is "per_ip" (each client IP has its
// own count, the default) or "shared" (all clients share one count).
type EndpointLimit struct {
	Path  string `json:"path" jsonschema:"URL path to limit, matched exactly and ignoring the query string"`
	RPM   int64  `json:"rpm" jsonschema:"maximum requests per minute for this path, at least 1"`
	Scope string `json:"scope,omitempty" jsonschema:"how the limit counts: per_ip (each client IP counted on its own, the default) or shared (all clients counted together) (case-insensitive)"`
}

// RateLimiting configures request-rate ceilings.
type RateLimiting struct {
	Enabled        bool            `json:"enabled"`
	GlobalRPM      int64           `json:"global_rpm,omitempty" jsonschema:"requests-per-minute ceiling across all clients, at least 1"`
	PerIPRPM       *int64          `json:"per_ip_rpm,omitempty" jsonschema:"requests-per-minute ceiling for each client IP: 0 disables it, otherwise at least 60"`
	EndpointLimits []EndpointLimit `json:"endpoint_limits,omitempty"`
	// TrustedIPsOrCIDRs is part of Advanced Rate Limiting. Left out, the stored list is kept.
	TrustedIPsOrCIDRs *[]string `json:"trusted_ips_or_cidrs,omitempty" jsonschema:"IPv4 and IPv6 addresses and CIDRs whose requests skip every rate limit, including the global ceiling, at most 20; IPv4 CIDRs must be /16 or narrower and IPv6 CIDRs /32 or narrower, a bare address is one host and no entry may repeat; a given list replaces the stored list in full, an empty list clears it, and left out the stored list is kept. Needs the rate limiting plan feature. IP access control and geo-blocking still apply to them"`
	// LoginProtection is part of Advanced Rate Limiting. Left out, the stored setting
	// is kept; so is each field left out of a given block, except enabled.
	LoginProtection *LoginProtection `json:"login_protection,omitempty" jsonschema:"per-client-IP limits on the sign-in, sign-up and reset forms and on the authorization endpoint, off until enabled and enforced only while rate_limiting.enabled is true. Needs the rate limiting plan feature. Left out, the stored setting is kept, and so is form_rpm, authorization_rpm or excluded_realms left out of a given block"`
}

// LoginProtection limits form posts and authorization requests per client IP.
// On input a limit or realm list left out keeps its stored value.
type LoginProtection struct {
	Enabled          bool      `json:"enabled"`
	FormRPM          *int64    `json:"form_rpm,omitempty" jsonschema:"requests per minute per client IP for each of the sign-in, sign-up and reset forms, at least 1; each form counts on its own and the count is shared by all protected realms. Left out, the stored value is kept (default 20 when none is stored)"`
	AuthorizationRPM *int64    `json:"authorization_rpm,omitempty" jsonschema:"requests per minute per client IP for the authorization endpoint, at least 1. Left out, the stored value is kept (default 120 when none is stored)"`
	ExcludedRealms   *[]string `json:"excluded_realms,omitempty" jsonschema:"names of realms Login protection does not count; a given list replaces the stored one in full, an empty list clears it, and left out the stored list is kept"`
}

// WAFCategories toggles OWASP CRS rule categories.
type WAFCategories struct {
	CrossSiteScripting  bool `json:"cross_site_scripting"`
	DataLeakage         bool `json:"data_leakage"`
	JavaAttacks         bool `json:"java_attacks"`
	LocalFileInclusion  bool `json:"local_file_inclusion"`
	PhpInjection        bool `json:"php_injection"`
	ProtocolAttacks     bool `json:"protocol_attacks"`
	ProtocolEnforcement bool `json:"protocol_enforcement"`
	RemoteCodeExecution bool `json:"remote_code_execution"`
	RemoteFileInclusion bool `json:"remote_file_inclusion"`
	SessionFixation     bool `json:"session_fixation"`
	SQLInjection        bool `json:"sql_injection"`
	WebshellDetection   bool `json:"webshell_detection"`
}

// WAF configures the web application firewall.
type WAF struct {
	Enabled       bool           `json:"enabled"`
	Mode          string         `json:"mode" jsonschema:"enforcement: detect or block (case-insensitive)"`
	Preset        string         `json:"preset" jsonschema:"rule set: full_crs, owasp_top_10, or custom (case-insensitive)"`
	ParanoiaLevel int64          `json:"paranoia_level"`
	Categories    *WAFCategories `json:"categories,omitempty"`
	Exclusions    *WAFExclusions `json:"exclusions,omitempty" jsonschema:"paths and rules the WAF skips. Left out, the stored exclusions are kept"`
}

// WAFRuleExclusion switches CRS rules off, for every request or only on the
// given paths.
type WAFRuleExclusion struct {
	RuleIDs   []string `json:"rule_ids" jsonschema:"CRS rule IDs to switch off, at least one"`
	Paths     []string `json:"paths,omitempty" jsonschema:"limit the exclusion to these paths; left out it applies to every path"`
	MatchType string   `json:"match_type,omitempty" jsonschema:"how paths are matched: prefix (default) or pattern (case-insensitive)"`
}

// WAFTargetExclusion switches CRS rules off for one named parameter, cookie or
// header only, so the same rules keep inspecting everything else.
type WAFTargetExclusion struct {
	RuleIDs   []string `json:"rule_ids" jsonschema:"single CRS rule IDs, digits only and no ranges, at least one"`
	Target    string   `json:"target" jsonschema:"part of the request: ARGS, ARGS_GET, ARGS_POST, REQUEST_COOKIES, REQUEST_COOKIES_NAMES or REQUEST_HEADERS (case-insensitive)"`
	Name      string   `json:"name" jsonschema:"literal name of the parameter, cookie or header; it is not a pattern"`
	Paths     []string `json:"paths,omitempty" jsonschema:"limit the exclusion to these paths; left out it applies to every path"`
	MatchType string   `json:"match_type,omitempty" jsonschema:"how paths are matched: prefix (default) or pattern (case-insensitive)"`
}

// WAFExclusions holds the WAF exclusions. On input a field left out keeps its
// stored value and a given list replaces the stored one in full; an empty list
// clears it. On output every field is set.
type WAFExclusions struct {
	Paths         *[]string             `json:"paths,omitempty" jsonschema:"URL paths exempt from WAF inspection"`
	PathMatchType string                `json:"path_match_type,omitempty" jsonschema:"how paths are matched: prefix (default), where a path matches when the request path starts with it, or pattern, where * matches exactly one path segment, everything else is literal and the pattern must match the whole request path, for example /realms/*/protocol/openid-connect/auth (case-insensitive)"`
	Rules         *[]WAFRuleExclusion   `json:"rules,omitempty" jsonschema:"rule exclusions, optionally limited to paths"`
	Targets       *[]WAFTargetExclusion `json:"targets,omitempty" jsonschema:"exclusions that switch rules off for one named parameter, cookie or header only, optionally limited to paths"`
}

// GeoBlocking restricts access by country.
type GeoBlocking struct {
	Enabled   bool     `json:"enabled"`
	Mode      string   `json:"mode" jsonschema:"how the countries list is applied: allowlist or blocklist (case-insensitive)"`
	Countries []string `json:"countries"`
}

// BotManagement configures bot detection and challenges.
type BotManagement struct {
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode" jsonschema:"enforcement: detect or block (case-insensitive)"`
	ChallengeMode string `json:"challenge_mode" jsonschema:"challenge to serve: none, javascript, or captcha (case-insensitive)"`
}

func derefIntStar(p *int) int64 {
	if p == nil {
		return 0
	}
	return int64(*p)
}

func int64FromAPI(p *int) *int64 {
	if p == nil {
		return nil
	}
	v := int64(*p)
	return &v
}

func intToAPI(p *int64) *int {
	if p == nil {
		return nil
	}
	v := int(*p)
	return &v
}

func derefSlice(p *[]string) []string {
	if p == nil {
		return nil
	}
	return *p
}

func matchTypeFromAPI(m *apiclient.WAFPathMatchType) string {
	if m == nil {
		return string(apiclient.Prefix)
	}
	return string(*m)
}

func matchTypeToAPI(m string) *apiclient.WAFPathMatchType {
	if m == "" {
		return nil
	}
	t := apiclient.WAFPathMatchType(m)
	return &t
}

func pathsToAPI(p []string) *[]string {
	if len(p) == 0 {
		return nil
	}
	paths := append([]string{}, p...)
	return &paths
}

// wafExclusionsFromAPI answers every field, an empty list for none, so a reader
// can tell "none" from "not shown".
func wafExclusionsFromAPI(e *apiclient.WAFExclusions) *WAFExclusions {
	paths, rules, targets := []string{}, []WAFRuleExclusion{}, []WAFTargetExclusion{}
	out := &WAFExclusions{PathMatchType: string(apiclient.Prefix)}
	if e != nil {
		paths = append(paths, derefSlice(e.Paths)...)
		out.PathMatchType = matchTypeFromAPI(e.PathMatchType)
		if e.Rules != nil {
			for _, r := range *e.Rules {
				rules = append(rules, WAFRuleExclusion{RuleIDs: r.RuleIds, Paths: derefSlice(r.Paths), MatchType: matchTypeFromAPI(r.MatchType)})
			}
		}
		if e.Targets != nil {
			for _, t := range *e.Targets {
				targets = append(targets, WAFTargetExclusion{RuleIDs: t.RuleIds, Target: string(t.Target), Name: t.Name, Paths: derefSlice(t.Paths), MatchType: matchTypeFromAPI(t.MatchType)})
			}
		}
	}
	out.Paths, out.Rules, out.Targets = &paths, &rules, &targets
	return out
}

// toAPI leaves out every field the caller left out, so the update keeps the
// stored value for it.
func (e *WAFExclusions) toAPI() *apiclient.WAFExclusions {
	if e == nil {
		return nil
	}
	out := &apiclient.WAFExclusions{PathMatchType: matchTypeToAPI(e.PathMatchType)}
	if e.Paths != nil {
		paths := append([]string{}, *e.Paths...)
		out.Paths = &paths
	}
	if e.Rules != nil {
		rules := make([]apiclient.WAFRuleExclusion, 0, len(*e.Rules))
		for _, r := range *e.Rules {
			rules = append(rules, apiclient.WAFRuleExclusion{RuleIds: append([]string{}, r.RuleIDs...), Paths: pathsToAPI(r.Paths), MatchType: matchTypeToAPI(r.MatchType)})
		}
		out.Rules = &rules
	}
	if e.Targets != nil {
		targets := make([]apiclient.WAFTargetExclusion, 0, len(*e.Targets))
		for _, t := range *e.Targets {
			targets = append(targets, apiclient.WAFTargetExclusion{
				RuleIds: append([]string{}, t.RuleIDs...), Target: apiclient.WAFExclusionTarget(t.Target), Name: t.Name,
				Paths: pathsToAPI(t.Paths), MatchType: matchTypeToAPI(t.MatchType),
			})
		}
		out.Targets = &targets
	}
	return out
}

// keepStoredWAFExclusions fills what the update left out from the stored
// exclusions. The API replaces the whole waf section, so without this a mode
// change would drop the exclusions.
func keepStoredWAFExclusions(sent *apiclient.WAFConfig, stored *apiclient.WAFConfig) {
	if stored == nil || stored.Exclusions == nil {
		return
	}
	if sent.Exclusions == nil {
		sent.Exclusions = stored.Exclusions
		return
	}
	if sent.Exclusions.Paths == nil {
		sent.Exclusions.Paths = stored.Exclusions.Paths
	}
	if sent.Exclusions.PathMatchType == nil {
		sent.Exclusions.PathMatchType = stored.Exclusions.PathMatchType
	}
	if sent.Exclusions.Rules == nil {
		sent.Exclusions.Rules = stored.Exclusions.Rules
	}
	if sent.Exclusions.Targets == nil {
		sent.Exclusions.Targets = stored.Exclusions.Targets
	}
}

// keepStoredLoginProtection fills what a given login_protection left out from
// the stored one. The API replaces the whole block, so without this a call that
// only switches it on would reset the limits and the excluded realms.
func keepStoredLoginProtection(sent *apiclient.RateLimitingConfig, stored *apiclient.RateLimitingConfig) {
	if sent.LoginProtection == nil || stored == nil || stored.LoginProtection == nil {
		return
	}
	lp, old := sent.LoginProtection, stored.LoginProtection
	if lp.FormRpm == nil {
		lp.FormRpm = old.FormRpm
	}
	if lp.AuthorizationRpm == nil {
		lp.AuthorizationRpm = old.AuthorizationRpm
	}
	if lp.ExcludedRealms == nil {
		lp.ExcludedRealms = old.ExcludedRealms
	}
}

func securityFromAPI(c *apiclient.ClusterSecurityConfig) *ClusterSecurity {
	out := &ClusterSecurity{}
	if c.IpAccessControl != nil {
		enabled := c.IpAccessControl.Enabled != nil && *c.IpAccessControl.Enabled
		rules := make([]IPPathRule, 0, len(c.IpAccessControl.PathRules))
		for _, r := range c.IpAccessControl.PathRules {
			rules = append(rules, IPPathRule{Path: r.Path, Description: strDeref(r.Description), AllowedIPs: derefSlice(r.AllowedIps), AllowedCIDRs: derefSlice(r.AllowedCidrs)})
		}
		deny := append([]string{}, derefSlice(c.IpAccessControl.DenyIpsOrCidrs)...)
		out.IPAccessControl = &IPAccessControl{Enabled: &enabled, PathRules: &rules, DenyIPsOrCIDRs: &deny}
	}
	if c.RateLimiting != nil {
		rl := &RateLimiting{Enabled: c.RateLimiting.Enabled, GlobalRPM: derefIntStar(c.RateLimiting.GlobalRpm)}
		if c.RateLimiting.PerIpRpm != nil {
			p := int64(*c.RateLimiting.PerIpRpm)
			rl.PerIPRPM = &p
		}
		if c.RateLimiting.EndpointLimits != nil {
			for _, e := range *c.RateLimiting.EndpointLimits {
				rl.EndpointLimits = append(rl.EndpointLimits, EndpointLimit{Path: e.Path, RPM: int64(e.Rpm)})
				if e.Scope != nil {
					lim := &rl.EndpointLimits[len(rl.EndpointLimits)-1]
					lim.Scope = string(*e.Scope)
				}
			}
		}
		if c.RateLimiting.TrustedIpsOrCidrs != nil {
			trusted := append([]string{}, *c.RateLimiting.TrustedIpsOrCidrs...)
			rl.TrustedIPsOrCIDRs = &trusted
		}
		if lp := c.RateLimiting.LoginProtection; lp != nil {
			prot := &LoginProtection{Enabled: lp.Enabled, FormRPM: int64FromAPI(lp.FormRpm), AuthorizationRPM: int64FromAPI(lp.AuthorizationRpm)}
			realms := append([]string{}, derefSlice(lp.ExcludedRealms)...)
			prot.ExcludedRealms = &realms
			rl.LoginProtection = prot
		}
		out.RateLimiting = rl
	}
	if c.Waf != nil {
		w := &WAF{Enabled: c.Waf.Enabled, Mode: string(c.Waf.Mode), Preset: string(c.Waf.Preset), ParanoiaLevel: int64(c.Waf.ParanoiaLevel)}
		if cat := c.Waf.EnabledCategories; cat != nil {
			w.Categories = &WAFCategories{
				CrossSiteScripting: cat.CrossSiteScripting, DataLeakage: cat.DataLeakage, JavaAttacks: cat.JavaAttacks,
				LocalFileInclusion: cat.LocalFileInclusion, PhpInjection: cat.PhpInjection, ProtocolAttacks: cat.ProtocolAttacks,
				ProtocolEnforcement: cat.ProtocolEnforcement, RemoteCodeExecution: cat.RemoteCodeExecution, RemoteFileInclusion: cat.RemoteFileInclusion,
				SessionFixation: cat.SessionFixation, SQLInjection: cat.SqlInjection, WebshellDetection: cat.WebshellDetection,
			}
		}
		w.Exclusions = wafExclusionsFromAPI(c.Waf.Exclusions)
		out.WAF = w
	}
	if c.GeoBlocking != nil {
		out.GeoBlocking = &GeoBlocking{Enabled: c.GeoBlocking.Enabled, Mode: string(c.GeoBlocking.Mode), Countries: c.GeoBlocking.Countries}
	}
	if c.BotManagement != nil {
		out.BotManagement = &BotManagement{Enabled: c.BotManagement.Enabled, Mode: string(c.BotManagement.Mode), ChallengeMode: string(c.BotManagement.ChallengeMode)}
	}
	return out
}

func sptr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// applyToAPI writes the sections into c. stored is the IP access control the
// API holds now: whatever the caller left out of that section is taken from it,
// so an update never switches IP access control off, or drops rules or denied
// addresses, by omission.
func (s *ClusterSecurity) applyToAPI(c *apiclient.ClusterSecurityConfig, stored *apiclient.IPAccessControlConfig) {
	if s.IPAccessControl != nil {
		cfg := &apiclient.IPAccessControlConfig{}
		if stored != nil {
			cfg.Enabled, cfg.PathRules, cfg.DenyIpsOrCidrs = stored.Enabled, stored.PathRules, stored.DenyIpsOrCidrs
		}
		if s.IPAccessControl.Enabled != nil {
			e := *s.IPAccessControl.Enabled
			cfg.Enabled = &e
		} else if cfg.Enabled == nil {
			off := false
			cfg.Enabled = &off
		}
		if s.IPAccessControl.DenyIPsOrCIDRs != nil {
			deny := append([]string{}, *s.IPAccessControl.DenyIPsOrCIDRs...)
			cfg.DenyIpsOrCidrs = &deny
		}
		if s.IPAccessControl.PathRules != nil {
			rules := make([]apiclient.IPPathRule, 0, len(*s.IPAccessControl.PathRules))
			for _, r := range *s.IPAccessControl.PathRules {
				rule := apiclient.IPPathRule{Path: r.Path, Description: sptr(r.Description)}
				if len(r.AllowedIPs) > 0 {
					ips := r.AllowedIPs
					rule.AllowedIps = &ips
				}
				if len(r.AllowedCIDRs) > 0 {
					cidrs := r.AllowedCIDRs
					rule.AllowedCidrs = &cidrs
				}
				rules = append(rules, rule)
			}
			cfg.PathRules = rules
		} else if cfg.PathRules == nil {
			cfg.PathRules = []apiclient.IPPathRule{}
		}
		c.IpAccessControl = cfg
	}
	if s.RateLimiting != nil {
		rl := &apiclient.RateLimitingConfig{Enabled: s.RateLimiting.Enabled}
		if s.RateLimiting.GlobalRPM > 0 {
			g := int(s.RateLimiting.GlobalRPM)
			rl.GlobalRpm = &g
		}
		if s.RateLimiting.PerIPRPM != nil {
			p := int(*s.RateLimiting.PerIPRPM)
			rl.PerIpRpm = &p
		}
		if len(s.RateLimiting.EndpointLimits) > 0 {
			lims := make([]apiclient.EndpointRateLimit, 0, len(s.RateLimiting.EndpointLimits))
			for _, e := range s.RateLimiting.EndpointLimits {
				lims = append(lims, apiclient.EndpointRateLimit{Path: e.Path, Rpm: int(e.RPM)})
				if e.Scope != "" {
					sc := apiclient.EndpointRateLimitScope(e.Scope)
					lims[len(lims)-1].Scope = &sc
				}
			}
			rl.EndpointLimits = &lims
		}
		if s.RateLimiting.TrustedIPsOrCIDRs != nil {
			trusted := append([]string{}, *s.RateLimiting.TrustedIPsOrCIDRs...)
			rl.TrustedIpsOrCidrs = &trusted
		}
		if lp := s.RateLimiting.LoginProtection; lp != nil {
			cfg := &apiclient.LoginProtectionConfig{Enabled: lp.Enabled}
			cfg.FormRpm, cfg.AuthorizationRpm = intToAPI(lp.FormRPM), intToAPI(lp.AuthorizationRPM)
			if lp.ExcludedRealms != nil {
				realms := append([]string{}, *lp.ExcludedRealms...)
				cfg.ExcludedRealms = &realms
			}
			rl.LoginProtection = cfg
		}
		c.RateLimiting = rl
	}
	if s.WAF != nil {
		w := &apiclient.WAFConfig{Enabled: s.WAF.Enabled, Mode: apiclient.SecurityMode(s.WAF.Mode), Preset: apiclient.WAFPreset(s.WAF.Preset), ParanoiaLevel: int(s.WAF.ParanoiaLevel)}
		if cat := s.WAF.Categories; cat != nil {
			w.EnabledCategories = &apiclient.WAFCategories{
				CrossSiteScripting: cat.CrossSiteScripting, DataLeakage: cat.DataLeakage, JavaAttacks: cat.JavaAttacks,
				LocalFileInclusion: cat.LocalFileInclusion, PhpInjection: cat.PhpInjection, ProtocolAttacks: cat.ProtocolAttacks,
				ProtocolEnforcement: cat.ProtocolEnforcement, RemoteCodeExecution: cat.RemoteCodeExecution, RemoteFileInclusion: cat.RemoteFileInclusion,
				SessionFixation: cat.SessionFixation, SqlInjection: cat.SQLInjection, WebshellDetection: cat.WebshellDetection,
			}
		}
		w.Exclusions = s.WAF.Exclusions.toAPI()
		c.Waf = w
	}
	if s.GeoBlocking != nil {
		c.GeoBlocking = &apiclient.GeoBlockingConfig{Enabled: s.GeoBlocking.Enabled, Mode: apiclient.GeoBlockingMode(s.GeoBlocking.Mode), Countries: s.GeoBlocking.Countries}
	}
	if s.BotManagement != nil {
		c.BotManagement = &apiclient.BotManagementConfig{Enabled: s.BotManagement.Enabled, Mode: apiclient.SecurityMode(s.BotManagement.Mode), ChallengeMode: apiclient.BotChallengeMode(s.BotManagement.ChallengeMode)}
	}
}

// GetClusterSecurity returns a cluster's edge-security configuration.
func (c *Client) GetClusterSecurity(ctx context.Context, clusterID string) (*ClusterSecurity, error) {
	resp, err := c.gen.GetClusterSecurityWithResponse(ctx, cid(clusterID), nil)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, statusError(resp.HTTPResponse, resp.Body)
	}
	return securityFromAPI(resp.JSON200), nil
}

// UpdateClusterSecurity overlays the managed sections onto the cluster's current
// config (preserving CAPTCHA) and saves it.
func (c *Client) UpdateClusterSecurity(ctx context.Context, clusterID string, sec *ClusterSecurity) (*ClusterSecurity, error) {
	cur, err := c.gen.GetClusterSecurityWithResponse(ctx, cid(clusterID), nil)
	if err != nil {
		return nil, err
	}
	// The read is what preserves the sections this call does not manage, CAPTCHA
	// among them. A non-200 here (a 403 from a key without clusters:security:read
	// is the likely one) used to fall through to an empty body, so the update
	// silently wiped everything the caller had not supplied. Fail instead.
	if cur.JSON200 == nil {
		return nil, statusError(cur.HTTPResponse, cur.Body)
	}
	body := *cur.JSON200
	stored, storedRateLimiting, storedWAF := body.IpAccessControl, body.RateLimiting, body.Waf
	body.IpAccessControl, body.RateLimiting, body.Waf, body.GeoBlocking, body.BotManagement = nil, nil, nil, nil, nil
	sec.applyToAPI(&body, stored)
	if body.RateLimiting != nil {
		keepStoredLoginProtection(body.RateLimiting, storedRateLimiting)
	}
	if body.Waf != nil {
		keepStoredWAFExclusions(body.Waf, storedWAF)
	}
	resp, err := c.gen.UpdateClusterSecurityWithResponse(ctx, cid(clusterID), nil, apiclient.UpdateClusterSecurityJSONRequestBody(body))
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, statusError(resp.HTTPResponse, resp.Body)
	}
	return securityFromAPI(resp.JSON200), nil
}
