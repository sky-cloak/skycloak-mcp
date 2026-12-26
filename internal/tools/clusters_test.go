package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

type stubAPI struct {
	clusters        []skycloak.Cluster
	cluster         *skycloak.Cluster
	realms          []skycloak.Realm
	apps            []skycloak.Application
	idps            []skycloak.IdentityProvider
	logs            []skycloak.LogEntry
	secLogs         []skycloak.SecurityLogEntry
	gotSecLogQuery  *skycloak.SecurityLogQuery
	events          []skycloak.EventEntry
	domains         []skycloak.Domain
	domain          *skycloak.Domain
	themes          []skycloak.Theme
	assign          *skycloak.ThemeAssignment
	login           *skycloak.LoginBranding
	email           *skycloak.EmailBranding
	catalog         []skycloak.ExtensionInfo
	clusterFeatures *skycloak.ClusterFeatures
	featuresUpdate  *skycloak.ClusterFeaturesUpdate
	clusExts        []skycloak.ClusterExtension
	exports         []skycloak.Export
	fgaInstances    []skycloak.OpenFGAInstance
	fgaInstance     *skycloak.OpenFGAInstance
	themeArchive    []byte
	export          *skycloak.Export
	rroles          []skycloak.RealmRole
	rgroups         []skycloak.RealmGroup
	rusers          []skycloak.RealmUser
	ruser           *skycloak.RealmUser
	appRoles        []skycloak.ApplicationRole
	appSess         []skycloak.ApplicationSession
	locations       []skycloak.ClusterLocationInfo
	ctypes          []skycloak.ClusterTypeInfo
	features        []skycloak.ClusterFeatureInfo
	versionInfo     []skycloak.ClusterTypeVersion
	// realmErrFor fails specific clusters, so a partial fleet answer is testable.
	realmErrFor   map[string]error
	upgrades      []skycloak.ClusterUpgrade
	templates     []skycloak.ProviderTemplate
	routes        []skycloak.DomainRoute
	app           *skycloak.Application
	idp           *skycloak.IdentityProvider
	realm         *skycloak.Realm
	smtp          *skycloak.SMTPConfig
	theme         *skycloak.Theme
	route         *skycloak.DomainRoute
	upPath        []skycloak.UpgradePathStep
	captcha       *skycloak.CAPTCHADomainsInfo
	siem          *skycloak.SIEMDestination
	siems         []skycloak.SIEMDestination
	whEvent       []skycloak.WebhookEventType
	webhook       *skycloak.WebhookSubscription
	webhooks      []skycloak.WebhookSubscription
	themeSettings *skycloak.ThemeSettings
	restart       *skycloak.ClusterRestartOutcome
	err           error

	// Set to capture the query a handler built, for tests that assert on it.
	gotLogQuery   *skycloak.LogQuery
	gotEventQuery *skycloak.EventQuery
}

func (s stubAPI) ListClusters(context.Context, skycloak.ListClustersParams) ([]skycloak.Cluster, error) {
	return s.clusters, s.err
}

func (s stubAPI) GetCluster(context.Context, string) (*skycloak.Cluster, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.cluster == nil {
		return nil, errors.New("no cluster configured in stub")
	}
	return s.cluster, nil
}

func (s stubAPI) ListRealms(_ context.Context, clusterID string) ([]skycloak.Realm, error) {
	if err, ok := s.realmErrFor[clusterID]; ok {
		return nil, err
	}
	if s.err != nil {
		return nil, s.err
	}
	return s.realms, nil
}

func (s stubAPI) ListApplications(context.Context, string, string) ([]skycloak.Application, error) {
	return s.apps, s.err
}

func (s stubAPI) ListIdentityProviders(_ context.Context, clusterID, _ string) ([]skycloak.IdentityProvider, error) {
	if err, ok := s.realmErrFor[clusterID]; ok {
		return nil, err
	}
	if s.err != nil {
		return nil, s.err
	}
	return s.idps, nil
}

func (s stubAPI) CreateRealm(_ context.Context, _ string, r skycloak.Realm) (*skycloak.Realm, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &r, nil
}

func (s stubAPI) DeleteRealm(context.Context, string, string) error {
	return s.err
}

func (s stubAPI) CreateCluster(_ context.Context, req skycloak.CreateClusterRequest) (*skycloak.Cluster, error) {
	if s.err != nil {
		return nil, s.err
	}
	autoUpgradeEnabled := false
	if req.AutoUpgradeEnabled != nil {
		autoUpgradeEnabled = *req.AutoUpgradeEnabled
	}
	return &skycloak.Cluster{ID: "new", Name: req.Name, Status: "provisioning", Type: req.Type, Size: req.Size, Version: req.Version, Location: req.Location, AutoUpgradeEnabled: autoUpgradeEnabled}, nil
}

func (s stubAPI) DeleteCluster(context.Context, string) error {
	return s.err
}

func (s stubAPI) CreateApplication(_ context.Context, _, _ string, req skycloak.CreateApplicationRequest) (string, string, error) {
	if s.err != nil {
		return "", "", s.err
	}
	return req.ClientID, "generated-secret", nil
}

func (s stubAPI) DeleteApplication(context.Context, string, string, string) error {
	return s.err
}

func (s stubAPI) CreateOIDCIdentityProvider(context.Context, string, string, skycloak.CreateOIDCIdentityProviderRequest) error {
	return s.err
}

func (s stubAPI) DeleteIdentityProvider(context.Context, string, string, string) error {
	return s.err
}

func (s stubAPI) GetLogs(_ context.Context, _ string, q skycloak.LogQuery) ([]skycloak.LogEntry, error) {
	if s.gotLogQuery != nil {
		*s.gotLogQuery = q
	}
	return s.logs, s.err
}

func (s stubAPI) GetSecurityLogs(_ context.Context, _ string, q skycloak.SecurityLogQuery) ([]skycloak.SecurityLogEntry, error) {
	if s.gotSecLogQuery != nil {
		*s.gotSecLogQuery = q
	}
	return s.secLogs, s.err
}

func (s stubAPI) QueryEvents(_ context.Context, _ string, q skycloak.EventQuery) ([]skycloak.EventEntry, error) {
	if s.gotEventQuery != nil {
		*s.gotEventQuery = q
	}
	return s.events, s.err
}

func (s stubAPI) ListDomains(context.Context, string) ([]skycloak.Domain, error) {
	return s.domains, s.err
}

func (s stubAPI) GetDomain(context.Context, string, string) (*skycloak.Domain, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.domain == nil {
		return nil, errors.New("no domain configured in stub")
	}
	return s.domain, nil
}

func (s stubAPI) CreateDomain(_ context.Context, _, domain, subdomain string) (*skycloak.Domain, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.Domain{ID: "d1", Domain: domain, Subdomain: subdomain, VerificationStatus: "pending"}, nil
}

func (s stubAPI) VerifyDomain(context.Context, string, string) (*skycloak.Domain, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.domain == nil {
		return &skycloak.Domain{ID: "d1", VerificationStatus: "verified"}, nil
	}
	return s.domain, nil
}

func (s stubAPI) DeleteDomain(context.Context, string, string) error {
	return s.err
}

func (s stubAPI) ListThemes(context.Context, string) ([]skycloak.Theme, error) {
	return s.themes, s.err
}

func (s stubAPI) GetThemeAssignment(context.Context, string, string) (*skycloak.ThemeAssignment, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.assign == nil {
		return &skycloak.ThemeAssignment{}, nil
	}
	return s.assign, nil
}

func (s stubAPI) SetThemeAssignment(_ context.Context, _, _ string, a skycloak.ThemeAssignment) (*skycloak.ThemeAssignment, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &a, nil
}

func (s stubAPI) GetLoginBranding(context.Context, string, string) (*skycloak.LoginBranding, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.login == nil {
		return &skycloak.LoginBranding{Status: "applied"}, nil
	}
	return s.login, nil
}

func (s stubAPI) GetEmailBranding(context.Context, string, string) (*skycloak.EmailBranding, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.email == nil {
		return &skycloak.EmailBranding{Status: "applied"}, nil
	}
	return s.email, nil
}

func (s stubAPI) ListExtensions(context.Context) ([]skycloak.ExtensionInfo, error) {
	return s.catalog, s.err
}

func (s stubAPI) ListClusterExtensions(context.Context, string) ([]skycloak.ClusterExtension, error) {
	return s.clusExts, s.err
}

func (s stubAPI) InstallExtension(_ context.Context, _, extensionID string, _ map[string]string) (*skycloak.ClusterExtension, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ClusterExtension{ExtensionID: extensionID, ExtensionName: "Ext", Status: "installing"}, nil
}

func (s stubAPI) UpgradeExtension(_ context.Context, _, extensionID string) (*skycloak.ClusterExtension, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ClusterExtension{ExtensionID: extensionID, ExtensionName: "Ext", Status: "upgrading"}, nil
}

func (s stubAPI) UninstallExtension(context.Context, string, string) error {
	return s.err
}

func (s stubAPI) ListExports(context.Context, string) ([]skycloak.Export, error) {
	return s.exports, s.err
}

func (s stubAPI) GetExport(context.Context, string, string) (*skycloak.Export, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.export == nil {
		return &skycloak.Export{ID: "x1", Status: "completed", DownloadURL: "https://dl/x.zip"}, nil
	}
	return s.export, nil
}

func (s stubAPI) CreateExport(_ context.Context, _, format string, _ bool, _ string) (*skycloak.Export, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.Export{ID: "x1", Format: format, Status: "pending"}, nil
}

func (s stubAPI) ListRealmRoles(context.Context, string, string) ([]skycloak.RealmRole, error) {
	return s.rroles, s.err
}

func (s stubAPI) CreateRealmRole(_ context.Context, _, _, name, description string) (*skycloak.RealmRole, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmRole{Name: name, Description: description}, nil
}

func (s stubAPI) DeleteRealmRole(context.Context, string, string, string) error { return s.err }

func (s stubAPI) ListRealmGroups(context.Context, string, string) ([]skycloak.RealmGroup, error) {
	return s.rgroups, s.err
}

func (s stubAPI) CreateRealmGroup(_ context.Context, _, _, name, _ string) (*skycloak.RealmGroup, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmGroup{ID: "g1", Name: name, Path: "/" + name}, nil
}

func (s stubAPI) DeleteRealmGroup(context.Context, string, string, string) error { return s.err }

func (s stubAPI) ListRealmUsers(context.Context, string, string) ([]skycloak.RealmUser, error) {
	return s.rusers, s.err
}

func (s stubAPI) GetRealmUser(context.Context, string, string, string) (*skycloak.RealmUser, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.ruser == nil {
		return &skycloak.RealmUser{ID: "u1", Username: "jdoe", Email: "jdoe@example.com", Enabled: true}, nil
	}
	return s.ruser, nil
}

func (s stubAPI) CreateRealmUser(_ context.Context, _, _, username, email, _, _, _ string, _ bool) (*skycloak.RealmUser, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmUser{ID: "u1", Username: username, Email: email, Enabled: true}, nil
}

func (s stubAPI) DeleteRealmUser(context.Context, string, string, string) error { return s.err }

func (s stubAPI) AssignRealmUserRole(context.Context, string, string, string, string) error {
	return s.err
}

func (s stubAPI) RemoveRealmUserRole(context.Context, string, string, string, string) error {
	return s.err
}

func (s stubAPI) AddRealmUserToGroup(context.Context, string, string, string, string) error {
	return s.err
}

func (s stubAPI) RemoveRealmUserFromGroup(context.Context, string, string, string, string) error {
	return s.err
}

func (s stubAPI) ListApplicationRoles(context.Context, string, string, string) ([]skycloak.ApplicationRole, error) {
	return s.appRoles, s.err
}

func (s stubAPI) AssignApplicationRole(context.Context, string, string, string, string, string) error {
	return s.err
}

func (s stubAPI) RemoveApplicationRole(context.Context, string, string, string, string, string) error {
	return s.err
}

func (s stubAPI) ListApplicationSessions(context.Context, string, string, string) ([]skycloak.ApplicationSession, error) {
	return s.appSess, s.err
}

func (s stubAPI) GetRealm(context.Context, string, string) (*skycloak.Realm, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.realm == nil {
		return &skycloak.Realm{Name: "app", Enabled: true}, nil
	}
	return s.realm, nil
}

func (s stubAPI) GetApplication(context.Context, string, string, string) (*skycloak.Application, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.app == nil {
		return &skycloak.Application{ClientID: "web", Name: "Web", Type: "confidential"}, nil
	}
	return s.app, nil
}

func (s stubAPI) GetIdentityProvider(context.Context, string, string, string) (*skycloak.IdentityProvider, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.idp == nil {
		return &skycloak.IdentityProvider{ProviderID: "google", Type: "oidc", Enabled: true}, nil
	}
	return s.idp, nil
}

func (s stubAPI) ListClusterLocations(context.Context) ([]skycloak.ClusterLocationInfo, error) {
	return s.locations, s.err
}

func (s stubAPI) ListClusterTypes(context.Context) ([]skycloak.ClusterTypeInfo, error) {
	return s.ctypes, s.err
}

func (s stubAPI) ListClusterFeatures(context.Context) ([]skycloak.ClusterFeatureInfo, error) {
	return s.features, s.err
}

func (s stubAPI) GetClusterFeatures(context.Context, string) (*skycloak.ClusterFeatures, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.clusterFeatures, nil
}

func (s stubAPI) SetClusterFeatures(_ context.Context, _ string, _ []string, _ bool) (*skycloak.ClusterFeaturesUpdate, error) {
	if s.err != nil {
		return nil, s.err
	}
	return s.featuresUpdate, nil
}

func (s stubAPI) ClusterTypeVersions(context.Context, string) ([]skycloak.ClusterTypeVersion, error) {
	return s.versionInfo, s.err
}

func (s stubAPI) ListClusterUpgrades(context.Context, string) ([]skycloak.ClusterUpgrade, error) {
	return s.upgrades, s.err
}

func (s stubAPI) ListIdentityProviderTemplates(context.Context) ([]skycloak.ProviderTemplate, error) {
	return s.templates, s.err
}

func (s stubAPI) ListDomainRoutes(context.Context, string, string) ([]skycloak.DomainRoute, error) {
	return s.routes, s.err
}

func (s stubAPI) GetSMTP(context.Context, string, string) (*skycloak.SMTPConfig, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.smtp == nil {
		return &skycloak.SMTPConfig{Host: "smtp.example.com", Port: 587, FromEmail: "no-reply@example.com", AuthType: "basic"}, nil
	}
	return s.smtp, nil
}

func (s stubAPI) DeleteSMTP(context.Context, string, string) error { return s.err }

func (s stubAPI) RotateApplicationSecret(context.Context, string, string, string) (string, error) {
	if s.err != nil {
		return "", s.err
	}
	return "rotated-secret", nil
}

func (s stubAPI) GetTheme(context.Context, string, string) (*skycloak.Theme, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.theme == nil {
		return &skycloak.Theme{ID: "t1", Name: "corp", Status: "deployed"}, nil
	}
	return s.theme, nil
}

func (s stubAPI) DeleteTheme(context.Context, string, string) error  { return s.err }
func (s stubAPI) DeleteExtension(context.Context, string) error      { return s.err }
func (s stubAPI) DeleteExport(context.Context, string, string) error { return s.err }

func (s stubAPI) ListOpenFGAInstances(context.Context, string) ([]skycloak.OpenFGAInstance, error) {
	return s.fgaInstances, s.err
}

func (s stubAPI) GetOpenFGAInstance(_ context.Context, clusterID, id string) (*skycloak.OpenFGAInstance, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.fgaInstance != nil {
		return s.fgaInstance, nil
	}
	return &skycloak.OpenFGAInstance{ID: id, ClusterID: clusterID, Realm: "acme", Status: "ready", APIURL: "https://fga.example.test", Issuer: "https://kc.example.test/realms/acme", Audience: "https://fga.example.test"}, nil
}

func (s stubAPI) CreateOpenFGAInstance(_ context.Context, clusterID, realm string) (*skycloak.OpenFGAInstance, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.OpenFGAInstance{ID: "f1", ClusterID: clusterID, Realm: realm, Status: "provisioning"}, nil
}

// fgaInstance nil means the API answered 204 (already gone).
func (s stubAPI) DeleteOpenFGAInstance(context.Context, string, string) (*skycloak.OpenFGAInstance, error) {
	return s.fgaInstance, s.err
}
func (s stubAPI) DeleteDomainRoute(context.Context, string, string, string) error {
	return s.err
}

func (s stubAPI) GetDomainRoute(context.Context, string, string, string) (*skycloak.DomainRoute, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.route == nil {
		return &skycloak.DomainRoute{ID: "r1", Realm: "app"}, nil
	}
	return s.route, nil
}

func (s stubAPI) CreateDomainRoute(_ context.Context, _, _, realm string, admin, hide bool) (*skycloak.DomainRoute, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.DomainRoute{ID: "r1", Realm: realm, AllowAdminAccess: admin, HideRealmPath: hide}, nil
}

func (s stubAPI) GetClientThemeAssignment(context.Context, string, string, string) (string, error) {
	return "", s.err
}

func (s stubAPI) SetClientThemeAssignment(_ context.Context, _, _, _, login string) (string, error) {
	return login, s.err
}

func (s stubAPI) ListRealmUserRoles(context.Context, string, string, string) ([]skycloak.RealmRole, error) {
	return s.rroles, s.err
}

func (s stubAPI) ListRealmUserGroups(context.Context, string, string, string) ([]skycloak.RealmGroup, error) {
	return s.rgroups, s.err
}

func (s stubAPI) UpdateRealm(_ context.Context, _, realm, displayName string, enabled *bool, frontendURL *string) (*skycloak.Realm, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := &skycloak.Realm{Name: realm, DisplayName: displayName, Enabled: enabled == nil || *enabled}
	if frontendURL != nil && *frontendURL != "" {
		out.FrontendURL = frontendURL
	}
	return out, nil
}

func (s stubAPI) DiscoverOIDC(context.Context, string) (*skycloak.OIDCDiscovery, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.OIDCDiscovery{Issuer: "https://idp", TokenEndpoint: "https://idp/token", AuthorizationEndpoint: "https://idp/auth"}, nil
}

func (s stubAPI) TestSMTP(context.Context, string, string, string) (*skycloak.TestResult, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.TestResult{Success: true, Message: "sent"}, nil
}

func (s stubAPI) TestIdentityProviderConnection(context.Context, string, string, string, string, string) (*skycloak.TestResult, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.TestResult{Success: true, Message: "ok"}, nil
}

func (s stubAPI) CancelClusterUpgrade(context.Context, string) error { return s.err }

func (s stubAPI) GetClusterSecurity(context.Context, string) (*skycloak.ClusterSecurity, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ClusterSecurity{WAF: &skycloak.WAF{Enabled: true, Mode: "block", Preset: "owasp_top_10"}}, nil
}

func (s stubAPI) UpdateClusterSecurity(_ context.Context, _ string, sec *skycloak.ClusterSecurity) (*skycloak.ClusterSecurity, error) {
	if s.err != nil {
		return nil, s.err
	}
	return sec, nil
}

func (s stubAPI) GetClusterPrivateLink(context.Context, string) (*skycloak.PrivateLink, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.PrivateLink{
		Enabled: true, AzureSubscriptionIDs: []string{"11111111-1111-1111-1111-111111111111"},
		Alias: "pls.alias", DNSName: "c1.private.example", Status: "waiting",
	}, nil
}

func (s stubAPI) UpdateClusterPrivateLink(_ context.Context, _ string, ids *[]string, enabled *bool) (*skycloak.PrivateLink, error) {
	if s.err != nil {
		return nil, s.err
	}
	out := &skycloak.PrivateLink{Enabled: true, AzureSubscriptionIDs: []string{}, Status: "waiting"}
	if ids != nil {
		out.AzureSubscriptionIDs = *ids
	}
	if enabled != nil {
		out.Enabled = *enabled
	}
	return out, nil
}

func (s stubAPI) GetClusterPublicAccess(context.Context, string) (*skycloak.PublicAccess, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.PublicAccess{Enabled: true}, nil
}

func (s stubAPI) SetClusterPublicAccess(_ context.Context, _ string, enabled bool) (*skycloak.PublicAccess, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.PublicAccess{Enabled: enabled}, nil
}

func (s stubAPI) GetClusterMtls(context.Context, string) (*skycloak.Mtls, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.Mtls{
		MtlsHost: "auth.example.com", Host: "auth.example.com", HostValid: true,
		Realms:             []skycloak.MtlsRealm{{Name: "acme", Hostnames: []string{"acme.mtls.auth.example.com"}}},
		CustomDomainRecord: &skycloak.MtlsDNSRecord{Name: "*.mtls.auth.example.com", Type: "CNAME", Value: "edge.example.net"},
	}, nil
}

func (s stubAPI) UpdateClusterMtls(_ context.Context, _ string, host string) (*skycloak.Mtls, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.Mtls{MtlsHost: host, Host: host, HostValid: true, Realms: []skycloak.MtlsRealm{}}, nil
}
func (s stubAPI) ListClusterCAPTCHADomains(context.Context, string) (*skycloak.CAPTCHADomainsInfo, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.captcha != nil {
		return s.captcha, nil
	}
	return &skycloak.CAPTCHADomainsInfo{Domains: []skycloak.CAPTCHADomain{{Hostname: "login.example.com", CreatedAt: "2026-01-01T00:00:00Z"}}, MaxAllowed: 10}, nil
}

func (s stubAPI) AddClusterCAPTCHADomain(_ context.Context, _, hostname string) (*skycloak.CAPTCHADomain, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.CAPTCHADomain{Hostname: hostname, CreatedAt: "2026-01-01T00:00:00Z"}, nil
}

func (s stubAPI) RemoveClusterCAPTCHADomain(context.Context, string, string) error { return s.err }

func (s stubAPI) GetClusterCredentials(context.Context, string) (*skycloak.ClusterCredentials, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ClusterCredentials{ClientID: "skycloak-automation", ClientSecret: "s3cr3t", TokenURL: "https://auth.example.com/realms/master/protocol/openid-connect/token"}, nil
}

func (s stubAPI) GetClusterUpgradePath(context.Context, string) ([]skycloak.UpgradePathStep, error) {
	return s.upPath, s.err
}

func (s stubAPI) ClusterInsights(context.Context, string, string) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return []byte(`{"ok":true}`), nil
}

func (s stubAPI) GetRealmRole(context.Context, string, string, string) (*skycloak.RealmRole, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmRole{Name: "admin"}, nil
}

func (s stubAPI) GetRealmGroup(context.Context, string, string, string) (*skycloak.RealmGroup, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmGroup{ID: "g1", Name: "eng", Path: "/eng"}, nil
}

func (s stubAPI) ListRealmGroupMembers(context.Context, string, string, string) ([]skycloak.RealmUser, error) {
	return s.rusers, s.err
}

func (s stubAPI) UpdateRealmRole(_ context.Context, _, _, name, newName, _ string) (*skycloak.RealmRole, error) {
	if s.err != nil {
		return nil, s.err
	}
	if newName != "" {
		name = newName
	}
	return &skycloak.RealmRole{Name: name}, nil
}

func (s stubAPI) UpdateRealmGroup(_ context.Context, _, _, _, name string) (*skycloak.RealmGroup, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmGroup{ID: "g1", Name: name}, nil
}

func (s stubAPI) UpdateRealmUser(_ context.Context, _, _, _, email string, _, _ string, _, _ *bool) (*skycloak.RealmUser, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmUser{ID: "u1", Username: "jdoe", Email: email}, nil
}

func (s stubAPI) UpdateDomainRoute(_ context.Context, _, _, _ string, admin *bool, _ []string) (*skycloak.DomainRoute, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.DomainRoute{ID: "r1", Realm: "app", AllowAdminAccess: admin != nil && *admin}, nil
}

func (s stubAPI) UpdateApplication(_ context.Context, _, _, clientID, _, _ string, _ []string) (*skycloak.Application, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.Application{ClientID: clientID, Name: "Web"}, nil
}

func (s stubAPI) UpdateIdentityProvider(_ context.Context, _, _, providerID, _ string, enabled bool) (*skycloak.IdentityProvider, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.IdentityProvider{ProviderID: providerID, Enabled: enabled}, nil
}

func (s stubAPI) UpdateCluster(_ context.Context, _, version, _ string, autoUpgradeEnabled *bool) (*skycloak.Cluster, error) {
	if s.err != nil {
		return nil, s.err
	}
	autoUpgrade := false
	if autoUpgradeEnabled != nil {
		autoUpgrade = *autoUpgradeEnabled
	}
	return &skycloak.Cluster{ID: "c1", Name: "prod", Version: version, AutoUpgradeEnabled: autoUpgrade}, nil
}

func (s stubAPI) UpdateExtension(_ context.Context, _, name, _ string) (*skycloak.ExtensionInfo, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ExtensionInfo{ID: "e1", Name: name}, nil
}

func (s stubAPI) UpdateTheme(_ context.Context, _, _, name, _, _ string) (*skycloak.Theme, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.Theme{ID: "t1", Name: name}, nil
}

func (s stubAPI) UpsertSMTP(_ context.Context, _, _ string, req skycloak.UpsertSMTPRequest) (*skycloak.SMTPConfig, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.SMTPConfig{Host: req.Host, Port: req.Port, FromEmail: req.FromEmail, AuthType: req.AuthType}, nil
}

func (s stubAPI) UpsertLoginBranding(_ context.Context, _, _ string, req skycloak.UpsertLoginBrandingRequest) (*skycloak.LoginBranding, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.LoginBranding{PrimaryColor: strDerefTest(req.PrimaryColor), Status: "applied"}, nil
}

func (s stubAPI) UpsertEmailBranding(_ context.Context, _, _ string, req skycloak.UpsertEmailBrandingRequest) (*skycloak.EmailBranding, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.EmailBranding{PrimaryColor: strDerefTest(req.PrimaryColor), Status: "applied"}, nil
}

func (s stubAPI) DeleteLoginBranding(context.Context, string, string) error { return s.err }
func (s stubAPI) DeleteEmailBranding(context.Context, string, string) error { return s.err }

func (s stubAPI) ExportClusterEvents(context.Context, string) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return []byte("id,type\n1,LOGIN\n"), nil
}

func (s stubAPI) GetClusterMaintenanceWindow(context.Context, string) (*skycloak.MaintenanceWindow, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.MaintenanceWindow{Enabled: true, DaysOfWeek: []int32{1, 2}, StartLocal: "02:00", EndLocal: "04:00", Timezone: "Europe/Berlin"}, nil
}

func (s stubAPI) SetClusterMaintenanceWindow(_ context.Context, _ string, window skycloak.MaintenanceWindow) (*skycloak.MaintenanceWindow, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &window, nil
}

func (s stubAPI) DeleteClusterMaintenanceWindow(context.Context, string) error {
	return s.err
}

func (s stubAPI) ListSIEMDestinations(context.Context) ([]skycloak.SIEMDestination, error) {
	if s.siems != nil {
		return s.siems, s.err
	}
	return []skycloak.SIEMDestination{{ID: "11111111-1111-1111-1111-111111111111", Name: "splunk", Type: "http", Enabled: true, HealthStatus: "healthy"}}, s.err
}

func (s stubAPI) CreateSIEMDestination(_ context.Context, req skycloak.CreateSIEMDestinationRequest) (*skycloak.SIEMDestination, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.SIEMDestination{ID: "11111111-1111-1111-1111-111111111111", Name: req.Name, Type: req.Type, Enabled: true, HealthStatus: "healthy", Source: req.Source}, nil
}

func (s stubAPI) GetSIEMDestination(context.Context, string) (*skycloak.SIEMDestination, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.siem != nil {
		return s.siem, nil
	}
	return &skycloak.SIEMDestination{ID: "11111111-1111-1111-1111-111111111111", Name: "splunk", Type: "http", Enabled: true, HealthStatus: "healthy"}, nil
}

func (s stubAPI) UpdateSIEMDestination(_ context.Context, id string, req skycloak.UpdateSIEMDestinationRequest) (*skycloak.SIEMDestination, error) {
	if s.err != nil {
		return nil, s.err
	}
	name := "splunk"
	if req.Name != nil {
		name = *req.Name
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return &skycloak.SIEMDestination{ID: id, Name: name, Type: "http", Enabled: enabled, HealthStatus: "healthy"}, nil
}

func (s stubAPI) DeleteSIEMDestination(context.Context, string) error { return s.err }

func (s stubAPI) TestSIEMDestination(context.Context, string) (*skycloak.SIEMDestinationTestResult, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.SIEMDestinationTestResult{Success: true, Message: "ok"}, nil
}

func (s stubAPI) ListWebhookEventTypes(context.Context, string) ([]skycloak.WebhookEventType, error) {
	if s.whEvent != nil {
		return s.whEvent, s.err
	}
	return []skycloak.WebhookEventType{{Type: "cluster.created", Category: "cluster", Description: "Cluster created"}}, s.err
}

func (s stubAPI) ListWebhookSubscriptions(context.Context, skycloak.ListWebhookSubscriptionsFilter) ([]skycloak.WebhookSubscription, error) {
	if s.webhooks != nil {
		return s.webhooks, s.err
	}
	return []skycloak.WebhookSubscription{{ID: "22222222-2222-2222-2222-222222222222", Name: "ops", URL: "https://hooks.example.com", Source: "platform", Enabled: true, EventTypes: []string{"cluster.created"}}}, s.err
}

func (s stubAPI) CreateWebhookSubscription(_ context.Context, req skycloak.CreateWebhookSubscriptionRequest) (*skycloak.WebhookSubscription, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.WebhookSubscription{ID: "22222222-2222-2222-2222-222222222222", Name: req.Name, URL: req.URL, Source: req.Source, Enabled: true, EventTypes: req.EventTypes}, nil
}

func (s stubAPI) GetWebhookSubscription(context.Context, string) (*skycloak.WebhookSubscription, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.webhook != nil {
		return s.webhook, nil
	}
	return &skycloak.WebhookSubscription{ID: "22222222-2222-2222-2222-222222222222", Name: "ops", URL: "https://hooks.example.com", Source: "platform", Enabled: true, EventTypes: []string{"cluster.created"}}, nil
}

func (s stubAPI) UpdateWebhookSubscription(_ context.Context, id string, req skycloak.UpdateWebhookSubscriptionRequest) (*skycloak.WebhookSubscription, error) {
	if s.err != nil {
		return nil, s.err
	}
	name := "ops"
	if req.Name != nil {
		name = *req.Name
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	return &skycloak.WebhookSubscription{ID: id, Name: name, URL: "https://hooks.example.com", Source: "platform", Enabled: enabled, EventTypes: []string{"cluster.created"}}, nil
}

func (s stubAPI) DeleteWebhookSubscription(context.Context, string) error { return s.err }

func (s stubAPI) TestWebhookSubscription(context.Context, string, skycloak.TestWebhookSubscriptionRequest) (*skycloak.WebhookTestResult, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.WebhookTestResult{Success: true, DeliveryID: "del_1"}, nil
}

func TestListClustersHandler(t *testing.T) {
	api := stubAPI{clusters: []skycloak.Cluster{
		{ID: "c1", Name: "prod", Status: "available", Type: "keycloak", Size: "small", Version: "26.1", Location: "eu"},
	}}

	res, out, err := listClustersHandler(api)(context.Background(), nil, ListClustersInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError {
		t.Fatalf("expected a non-error result")
	}
	if out.Count != 1 || out.Clusters[0].Name != "prod" {
		t.Fatalf("unexpected output: %+v", out)
	}
}

func TestListClustersHandler_APIError(t *testing.T) {
	api := stubAPI{err: &skycloak.APIError{StatusCode: 401}}

	res, _, err := listClustersHandler(api)(context.Background(), nil, ListClustersInput{})
	if err != nil {
		t.Fatalf("API errors must be surfaced as IsError results, not Go errors: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected IsError result for a 401")
	}
}

func TestGetClusterHandler(t *testing.T) {
	api := stubAPI{cluster: &skycloak.Cluster{ID: "c1", Name: "prod", Status: "available", Type: "keycloak", Size: "small", Version: "26.1", Location: "eu"}}

	res, out, err := getClusterHandler(api)(context.Background(), nil, GetClusterInput{ID: "c1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError || out.ID != "c1" || out.Status != "available" {
		t.Fatalf("unexpected result: err=%v out=%+v", res.IsError, out)
	}
}

func TestGetClusterHandler_MissingID(t *testing.T) {
	res, _, err := getClusterHandler(stubAPI{})(context.Background(), nil, GetClusterInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected IsError when id is empty")
	}
}

func TestListRealmsHandler(t *testing.T) {
	api := stubAPI{realms: []skycloak.Realm{{Name: "app", DisplayName: "App", Enabled: true}}}

	res, out, err := listRealmsHandler(api)(context.Background(), nil, ListRealmsInput{ClusterID: "c1"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError || out.Count != 1 || out.Realms[0].Name != "app" {
		t.Fatalf("unexpected result: err=%v out=%+v", res.IsError, out)
	}
}

// An omitted cluster_id is no longer an error: it means the whole workspace.
// A workspace with no clusters is an empty answer, not a failure.
func TestListRealmsHandler_NoClusterIDListsTheWorkspace(t *testing.T) {
	res, out, err := listRealmsHandler(stubAPI{})(context.Background(), nil, ListRealmsInput{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError {
		t.Fatalf("omitting cluster_id must fan out, not fail")
	}
	if len(out.Realms) != 0 {
		t.Fatalf("no clusters means no realms, got %+v", out.Realms)
	}
}

// TestRegister ensures tool registration (and JSON-schema inference for every
// tool's input/output) does not panic — this is what would break at startup.
func TestRegister(_ *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "test"}, nil)
	Register(s, stubAPI{}, true, nil) // allowWrites=true, scopes unknown: exercises every path; must not panic
}

func (s stubAPI) CreateRealmExport(_ context.Context, _, realm, _ string) (*skycloak.RealmExport, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmExport{ID: "rex_1", Realm: realm, Status: "pending", Scope: "full"}, nil
}

func (s stubAPI) GetRealmExport(_ context.Context, exportID string) (*skycloak.RealmExport, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmExport{ID: exportID, Realm: "app", Status: "completed", Progress: 100, DownloadURL: "https://example/dl"}, nil
}

func (s stubAPI) CreateRealmImportUpload(_ context.Context, _ string) (*skycloak.RealmImportUpload, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmImportUpload{UploadURL: "https://example/put", S3Key: "imports/abc"}, nil
}

func (s stubAPI) CreateRealmImport(_ context.Context, _ string, req skycloak.CreateRealmImportRequest) (*skycloak.RealmImport, error) {
	if s.err != nil {
		return nil, s.err
	}
	// Reject like the API does rather than echoing whatever arrives: source_kind
	// is a closed enum, and a stub that accepts anything hides a bad value.
	if req.SourceKind != skycloak.RealmImportSourceUpload && req.SourceKind != skycloak.RealmImportSourceStored {
		return nil, fmt.Errorf("invalid source_kind %q", req.SourceKind)
	}
	return &skycloak.RealmImport{ID: "rim_1", Realm: "app", SourceKind: req.SourceKind, Status: "pending"}, nil
}

func (s stubAPI) GetRealmImport(_ context.Context, importID string) (*skycloak.RealmImport, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.RealmImport{ID: importID, Realm: "app", Status: "completed", Progress: 100}, nil
}

func (s stubAPI) UpdateThemeContent(_ context.Context, _, themeID, _ string, _ []byte, version string) (*skycloak.Theme, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.Theme{ID: themeID, Name: "corporate", Status: "deploying", ThemeTypes: []string{"login"}, Version: version}, nil
}

func (s stubAPI) DownloadThemeContent(_ context.Context, _, _ string) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.themeArchive != nil {
		return s.themeArchive, nil
	}
	return []byte("PK\x03\x04 theme archive"), nil
}

// A windowed listing is a partial view of the workspace. Nothing in the
// payload says so, so the rendered text has to: a caller reading its page as
// the whole fleet under-reports, which for a security question is the
// dangerous direction.
func TestListClustersSaysWhenTheViewIsWindowed(t *testing.T) {
	api := stubAPI{clusters: []skycloak.Cluster{{ID: "c1", Name: "prod", Status: "available"}}}

	res, _, err := listClustersHandler(api)(context.Background(), nil, ListClustersInput{Limit: 1})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if txt := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(txt, "window") {
		t.Errorf("a limited listing must say it is partial: %q", txt)
	}

	res, _, err = listClustersHandler(api)(context.Background(), nil, ListClustersInput{})
	if err != nil {
		t.Fatalf("err: %v", err)
	}
	if txt := res.Content[0].(*mcp.TextContent).Text; strings.Contains(txt, "window") {
		t.Errorf("an unwindowed listing must not claim to be partial: %q", txt)
	}
}

func strDerefTest(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}

func (s stubAPI) GetClientRole(_ context.Context, _, _, clientID, roleName string) (*skycloak.ClientRole, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ClientRole{Name: roleName, ClientID: clientID}, nil
}

func (s stubAPI) CreateClientRole(_ context.Context, _, _, clientID string, req skycloak.ClientRoleRequest) (*skycloak.ClientRole, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ClientRole{Name: req.Name, Description: req.Description, ClientID: clientID}, nil
}

func (s stubAPI) UpdateClientRole(_ context.Context, _, _, clientID, roleName string, req skycloak.ClientRoleRequest) (*skycloak.ClientRole, error) {
	if s.err != nil {
		return nil, s.err
	}
	name := req.Name
	if name == "" {
		name = roleName
	}
	return &skycloak.ClientRole{Name: name, Description: req.Description, ClientID: clientID}, nil
}

func (s stubAPI) DeleteClientRole(context.Context, string, string, string, string) error {
	return s.err
}

func (s stubAPI) GetThemeSettings(context.Context) (*skycloak.ThemeSettings, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.themeSettings != nil {
		return s.themeSettings, nil
	}
	return &skycloak.ThemeSettings{}, nil
}

func (s stubAPI) UpdateThemeSettings(_ context.Context, exactThemeNames bool) (*skycloak.ThemeSettings, error) {
	if s.err != nil {
		return nil, s.err
	}
	return &skycloak.ThemeSettings{ExactThemeNames: exactThemeNames}, nil
}

func (s stubAPI) RestartClusterInstances(context.Context, string) (*skycloak.ClusterRestartOutcome, error) {
	if s.err != nil {
		return nil, s.err
	}
	if s.restart != nil {
		return s.restart, nil
	}
	return &skycloak.ClusterRestartOutcome{Impact: "restart"}, nil
}
