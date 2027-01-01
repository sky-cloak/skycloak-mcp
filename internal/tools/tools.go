// Package tools registers Skycloak MCP tools, prompts and skills on a server.
package tools

import (
	"context"
	"fmt"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

// API is the subset of the Skycloak client the tools depend on. It is an
// interface so tool handlers can be unit-tested against a stub.
type API interface {
	ListClusters(ctx context.Context, p skycloak.ListClustersParams) ([]skycloak.Cluster, error)
	GetCluster(ctx context.Context, id string) (*skycloak.Cluster, error)
	ListRealms(ctx context.Context, clusterID string) ([]skycloak.Realm, error)
	ListApplications(ctx context.Context, clusterID, realm string) ([]skycloak.Application, error)
	ListIdentityProviders(ctx context.Context, clusterID, realm string) ([]skycloak.IdentityProvider, error)
	CreateRealm(ctx context.Context, clusterID string, r skycloak.Realm) (*skycloak.Realm, error)
	DeleteRealm(ctx context.Context, clusterID, name string) error
	RevertRecipe(ctx context.Context, clusterID, realm, recipe string, force bool) (*skycloak.RevertRecipeResult, error)
	CreateCluster(ctx context.Context, req skycloak.CreateClusterRequest) (*skycloak.Cluster, error)
	DeleteCluster(ctx context.Context, id string) error
	CreateApplication(ctx context.Context, clusterID, realm string, req skycloak.CreateApplicationRequest) (clientID, clientSecret string, err error)
	DeleteApplication(ctx context.Context, clusterID, realm, clientID string) error
	CreateOIDCIdentityProvider(ctx context.Context, clusterID, realm string, req skycloak.CreateOIDCIdentityProviderRequest) error
	DeleteIdentityProvider(ctx context.Context, clusterID, realm, providerID string) error
	GetLogs(ctx context.Context, clusterID string, q skycloak.LogQuery) ([]skycloak.LogEntry, error)
	GetSecurityLogs(ctx context.Context, clusterID string, q skycloak.SecurityLogQuery) ([]skycloak.SecurityLogEntry, error)
	QueryEvents(ctx context.Context, clusterID string, q skycloak.EventQuery) ([]skycloak.EventEntry, error)
	ListDomains(ctx context.Context, clusterID string) ([]skycloak.Domain, error)
	GetDomain(ctx context.Context, clusterID, domainID string) (*skycloak.Domain, error)
	CreateDomain(ctx context.Context, clusterID, domain, subdomain string) (*skycloak.Domain, error)
	VerifyDomain(ctx context.Context, clusterID, domainID string) (*skycloak.Domain, error)
	DeleteDomain(ctx context.Context, clusterID, domainID string) error
	ListThemes(ctx context.Context, clusterID string) ([]skycloak.Theme, error)
	GetThemeAssignment(ctx context.Context, clusterID, realm string) (*skycloak.ThemeAssignment, error)
	SetThemeAssignment(ctx context.Context, clusterID, realm string, a skycloak.ThemeAssignment) (*skycloak.ThemeAssignment, error)
	GetLoginBranding(ctx context.Context, clusterID, realm string) (*skycloak.LoginBranding, error)
	GetEmailBranding(ctx context.Context, clusterID, realm string) (*skycloak.EmailBranding, error)
	ListExtensions(ctx context.Context) ([]skycloak.ExtensionInfo, error)
	ListClusterExtensions(ctx context.Context, clusterID string) ([]skycloak.ClusterExtension, error)
	InstallExtension(ctx context.Context, clusterID, extensionID string, params map[string]string) (*skycloak.ClusterExtension, error)
	UpgradeExtension(ctx context.Context, clusterID, extensionID string) (*skycloak.ClusterExtension, error)
	UninstallExtension(ctx context.Context, clusterID, extensionID string) error
	ListExports(ctx context.Context, clusterID string) ([]skycloak.Export, error)
	GetExport(ctx context.Context, clusterID, exportID string) (*skycloak.Export, error)
	CreateExport(ctx context.Context, clusterID, format string, includeCredentials bool, encryptionPassword string) (*skycloak.Export, error)
	ListRealmRoles(ctx context.Context, clusterID, realm string) ([]skycloak.RealmRole, error)
	CreateRealmRole(ctx context.Context, clusterID, realm, name, description string) (*skycloak.RealmRole, error)
	DeleteRealmRole(ctx context.Context, clusterID, realm, name string) error
	ListRealmGroups(ctx context.Context, clusterID, realm string) ([]skycloak.RealmGroup, error)
	CreateRealmGroup(ctx context.Context, clusterID, realm, name, parentID string) (*skycloak.RealmGroup, error)
	DeleteRealmGroup(ctx context.Context, clusterID, realm, groupID string) error
	ListRealmUsers(ctx context.Context, clusterID, realm string) ([]skycloak.RealmUser, error)
	GetRealmUser(ctx context.Context, clusterID, realm, userID string) (*skycloak.RealmUser, error)
	CreateRealmUser(ctx context.Context, clusterID, realm, username, email, firstName, lastName, temporaryPassword string, enabled bool) (*skycloak.RealmUser, error)
	DeleteRealmUser(ctx context.Context, clusterID, realm, userID string) error
	AssignRealmUserRole(ctx context.Context, clusterID, realm, userID, roleName string) error
	RemoveRealmUserRole(ctx context.Context, clusterID, realm, userID, roleName string) error
	AddRealmUserToGroup(ctx context.Context, clusterID, realm, userID, groupID string) error
	RemoveRealmUserFromGroup(ctx context.Context, clusterID, realm, userID, groupID string) error
	ListApplicationRoles(ctx context.Context, clusterID, realm, clientID string) ([]skycloak.ApplicationRole, error)
	GetClientRole(ctx context.Context, clusterID, realm, clientID, roleName string) (*skycloak.ClientRole, error)
	CreateClientRole(ctx context.Context, clusterID, realm, clientID string, req skycloak.ClientRoleRequest) (*skycloak.ClientRole, error)
	UpdateClientRole(ctx context.Context, clusterID, realm, clientID, roleName string, req skycloak.ClientRoleRequest) (*skycloak.ClientRole, error)
	DeleteClientRole(ctx context.Context, clusterID, realm, clientID, roleName string) error
	AssignApplicationRole(ctx context.Context, clusterID, realm, clientID, roleName, roleClientID string) error
	RemoveApplicationRole(ctx context.Context, clusterID, realm, clientID, roleName, roleClientID string) error
	ListApplicationSessions(ctx context.Context, clusterID, realm, clientID string) ([]skycloak.ApplicationSession, error)
	GetRealm(ctx context.Context, clusterID, realm string) (*skycloak.Realm, error)
	GetApplication(ctx context.Context, clusterID, realm, clientID string) (*skycloak.Application, error)
	GetIdentityProvider(ctx context.Context, clusterID, realm, providerID string) (*skycloak.IdentityProvider, error)
	ListClusterLocations(ctx context.Context) ([]skycloak.ClusterLocationInfo, error)
	ListClusterTypes(ctx context.Context) ([]skycloak.ClusterTypeInfo, error)
	ListClusterFeatures(ctx context.Context) ([]skycloak.ClusterFeatureInfo, error)
	GetClusterFeatures(ctx context.Context, clusterID string) (*skycloak.ClusterFeatures, error)
	SetClusterFeatures(ctx context.Context, clusterID string, features []string, applyNow bool) (*skycloak.ClusterFeaturesUpdate, error)
	ClusterTypeVersions(ctx context.Context, clusterType string) ([]skycloak.ClusterTypeVersion, error)
	ListClusterUpgrades(ctx context.Context, clusterID string) ([]skycloak.ClusterUpgrade, error)
	ListIdentityProviderTemplates(ctx context.Context) ([]skycloak.ProviderTemplate, error)
	ListDomainRoutes(ctx context.Context, clusterID, domainID string) ([]skycloak.DomainRoute, error)
	GetSMTP(ctx context.Context, clusterID, realm string) (*skycloak.SMTPConfig, error)
	DeleteSMTP(ctx context.Context, clusterID, realm string) error
	RotateApplicationSecret(ctx context.Context, clusterID, realm, clientID string) (string, error)
	GetTheme(ctx context.Context, clusterID, themeID string) (*skycloak.Theme, error)
	DeleteTheme(ctx context.Context, clusterID, themeID string) error
	DeleteExtension(ctx context.Context, extensionID string) error
	DeleteExport(ctx context.Context, clusterID, exportID string) error
	ListOpenFGAInstances(ctx context.Context, clusterID string) ([]skycloak.OpenFGAInstance, error)
	GetOpenFGAInstance(ctx context.Context, clusterID, instanceID string) (*skycloak.OpenFGAInstance, error)
	CreateOpenFGAInstance(ctx context.Context, clusterID, realm string) (*skycloak.OpenFGAInstance, error)
	DeleteOpenFGAInstance(ctx context.Context, clusterID, instanceID string) (*skycloak.OpenFGAInstance, error)
	GetDomainRoute(ctx context.Context, clusterID, domainID, routeID string) (*skycloak.DomainRoute, error)
	CreateDomainRoute(ctx context.Context, clusterID, domainID, realm string, allowAdminAccess, hideRealmPath bool) (*skycloak.DomainRoute, error)
	DeleteDomainRoute(ctx context.Context, clusterID, domainID, routeID string) error
	GetClientThemeAssignment(ctx context.Context, clusterID, realm, clientID string) (string, error)
	SetClientThemeAssignment(ctx context.Context, clusterID, realm, clientID, login string) (string, error)
	ListRealmUserRoles(ctx context.Context, clusterID, realm, userID string) ([]skycloak.RealmRole, error)
	ListRealmUserGroups(ctx context.Context, clusterID, realm, userID string) ([]skycloak.RealmGroup, error)
	UpdateRealm(ctx context.Context, clusterID, realm, displayName string, enabled *bool, frontendURL *string) (*skycloak.Realm, error)
	DiscoverOIDC(ctx context.Context, issuerURL string) (*skycloak.OIDCDiscovery, error)
	TestSMTP(ctx context.Context, clusterID, realm, email string) (*skycloak.TestResult, error)
	TestIdentityProviderConnection(ctx context.Context, clusterID, realm, providerID, clientID, clientSecret string) (*skycloak.TestResult, error)
	CancelClusterUpgrade(ctx context.Context, clusterID string) error
	GetClusterSecurity(ctx context.Context, clusterID string) (*skycloak.ClusterSecurity, error)
	UpdateClusterSecurity(ctx context.Context, clusterID string, sec *skycloak.ClusterSecurity) (*skycloak.ClusterSecurity, error)
	ListClusterCAPTCHADomains(ctx context.Context, clusterID string) (*skycloak.CAPTCHADomainsInfo, error)
	AddClusterCAPTCHADomain(ctx context.Context, clusterID, hostname string) (*skycloak.CAPTCHADomain, error)
	RemoveClusterCAPTCHADomain(ctx context.Context, clusterID, hostname string) error
	GetClusterPrivateLink(ctx context.Context, clusterID string) (*skycloak.PrivateLink, error)
	UpdateClusterPrivateLink(ctx context.Context, clusterID string, subscriptionIDs *[]string, enabled *bool) (*skycloak.PrivateLink, error)
	GetClusterPublicAccess(ctx context.Context, clusterID string) (*skycloak.PublicAccess, error)
	SetClusterPublicAccess(ctx context.Context, clusterID string, enabled bool) (*skycloak.PublicAccess, error)
	GetClusterMtls(ctx context.Context, clusterID string) (*skycloak.Mtls, error)
	UpdateClusterMtls(ctx context.Context, clusterID, mtlsHost string) (*skycloak.Mtls, error)
	GetClusterCredentials(ctx context.Context, clusterID string) (*skycloak.ClusterCredentials, error)
	GetClusterUpgradePath(ctx context.Context, clusterID string) ([]skycloak.UpgradePathStep, error)
	PreviewClusterUpgradePath(ctx context.Context, clusterID, targetVersion string) (*skycloak.UpgradePathPreview, error)
	StartClusterUpgradePath(ctx context.Context, clusterID, targetVersion, timing string, force bool) (*skycloak.UpgradePathRun, error)
	GetClusterUpgradePathRun(ctx context.Context, clusterID, pathID string) (*skycloak.UpgradePathRun, error)
	CancelClusterUpgradePath(ctx context.Context, clusterID, pathID string) (*skycloak.UpgradePathRun, error)
	ClusterInsights(ctx context.Context, clusterID, kind string) ([]byte, error)
	GetRealmRole(ctx context.Context, clusterID, realm, name string) (*skycloak.RealmRole, error)
	GetRealmGroup(ctx context.Context, clusterID, realm, groupID string) (*skycloak.RealmGroup, error)
	ListRealmGroupMembers(ctx context.Context, clusterID, realm, groupID string) ([]skycloak.RealmUser, error)
	UpdateRealmRole(ctx context.Context, clusterID, realm, name, newName, description string) (*skycloak.RealmRole, error)
	UpdateRealmGroup(ctx context.Context, clusterID, realm, groupID, name string) (*skycloak.RealmGroup, error)
	UpdateRealmUser(ctx context.Context, clusterID, realm, userID, email, firstName, lastName string, enabled, emailVerified *bool) (*skycloak.RealmUser, error)
	UpdateDomainRoute(ctx context.Context, clusterID, domainID, routeID string, allowAdminAccess *bool, cors []string) (*skycloak.DomainRoute, error)
	UpdateApplication(ctx context.Context, clusterID, realm, clientID, name, description string, redirectURIs []string) (*skycloak.Application, error)
	UpdateIdentityProvider(ctx context.Context, clusterID, realm, providerID, displayName string, enabled bool) (*skycloak.IdentityProvider, error)
	UpdateCluster(ctx context.Context, clusterID, version, size string, autoUpgradeEnabled *bool) (*skycloak.Cluster, error)
	UpdateExtension(ctx context.Context, extensionID, name, description string) (*skycloak.ExtensionInfo, error)
	UpdateTheme(ctx context.Context, clusterID, themeID, name, description, version string) (*skycloak.Theme, error)
	UpsertSMTP(ctx context.Context, clusterID, realm string, req skycloak.UpsertSMTPRequest) (*skycloak.SMTPConfig, error)
	UpsertLoginBranding(ctx context.Context, clusterID, realm string, req skycloak.UpsertLoginBrandingRequest) (*skycloak.LoginBranding, error)
	UpsertEmailBranding(ctx context.Context, clusterID, realm string, req skycloak.UpsertEmailBrandingRequest) (*skycloak.EmailBranding, error)
	DeleteLoginBranding(ctx context.Context, clusterID, realm string) error
	DeleteEmailBranding(ctx context.Context, clusterID, realm string) error
	ExportClusterEvents(ctx context.Context, clusterID string) ([]byte, error)
	GetClusterMaintenanceWindow(ctx context.Context, clusterID string) (*skycloak.MaintenanceWindow, error)
	SetClusterMaintenanceWindow(ctx context.Context, clusterID string, window skycloak.MaintenanceWindow) (*skycloak.MaintenanceWindow, error)
	DeleteClusterMaintenanceWindow(ctx context.Context, clusterID string) error
	ListSIEMDestinations(ctx context.Context) ([]skycloak.SIEMDestination, error)
	CreateSIEMDestination(ctx context.Context, req skycloak.CreateSIEMDestinationRequest) (*skycloak.SIEMDestination, error)
	GetSIEMDestination(ctx context.Context, destinationID string) (*skycloak.SIEMDestination, error)
	UpdateSIEMDestination(ctx context.Context, destinationID string, req skycloak.UpdateSIEMDestinationRequest) (*skycloak.SIEMDestination, error)
	DeleteSIEMDestination(ctx context.Context, destinationID string) error
	TestSIEMDestination(ctx context.Context, destinationID string) (*skycloak.SIEMDestinationTestResult, error)
	ListWebhookEventTypes(ctx context.Context, source string) ([]skycloak.WebhookEventType, error)
	ListWebhookSubscriptions(ctx context.Context, filter skycloak.ListWebhookSubscriptionsFilter) ([]skycloak.WebhookSubscription, error)
	CreateWebhookSubscription(ctx context.Context, req skycloak.CreateWebhookSubscriptionRequest) (*skycloak.WebhookSubscription, error)
	GetWebhookSubscription(ctx context.Context, webhookID string) (*skycloak.WebhookSubscription, error)
	UpdateWebhookSubscription(ctx context.Context, webhookID string, req skycloak.UpdateWebhookSubscriptionRequest) (*skycloak.WebhookSubscription, error)
	DeleteWebhookSubscription(ctx context.Context, webhookID string) error
	TestWebhookSubscription(ctx context.Context, webhookID string, req skycloak.TestWebhookSubscriptionRequest) (*skycloak.WebhookTestResult, error)
	CreateRealmExport(ctx context.Context, clusterID, realm, encryptionPassword string) (*skycloak.RealmExport, error)
	GetRealmExport(ctx context.Context, exportID string) (*skycloak.RealmExport, error)
	CreateRealmImportUpload(ctx context.Context, clusterID string) (*skycloak.RealmImportUpload, error)
	CreateRealmImport(ctx context.Context, clusterID string, req skycloak.CreateRealmImportRequest) (*skycloak.RealmImport, error)
	GetRealmImport(ctx context.Context, importID string) (*skycloak.RealmImport, error)
	DownloadThemeContent(ctx context.Context, clusterID, themeID string) ([]byte, error)
	UpdateThemeContent(ctx context.Context, clusterID, themeID, filename string, archive []byte, version string) (*skycloak.Theme, error)
	GetThemeSettings(ctx context.Context) (*skycloak.ThemeSettings, error)
	UpdateThemeSettings(ctx context.Context, exactThemeNames bool) (*skycloak.ThemeSettings, error)
	RestartClusterInstances(ctx context.Context, clusterID string) (*skycloak.ClusterRestartOutcome, error)
}

// clusterCredentialsScope reads a cluster's Keycloak admin credentials. It is
// never part of an OAuth session's grant, so the tool behind it is registered
// only for a credential that explicitly carries the scope.
const clusterCredentialsScope = "clusters:credentials:read"

// Scopes is the set of API scopes the caller's credential carries.
//
// A nil Scopes means "unknown", and allows everything. Stdio and the API-key
// HTTP path are in that position: the key's scopes are not enumerable from
// here, and the Skycloak API is the authority anyway, so an over-broad tool
// list costs a 403 rather than access. A non-nil but empty set means the
// opposite: the caller is known to hold nothing.
type Scopes map[string]bool

// NewScopes builds a known scope set. The result is never nil, so an empty
// grant is not mistaken for an unknown one.
func NewScopes(list []string) Scopes {
	sc := make(Scopes, len(list))
	for _, s := range list {
		sc[s] = true
	}
	return sc
}

// grants reports whether every listed scope is held. Unknown scopes allow all,
// and a known empty set allows nothing, not even what needs no scope.
func (sc Scopes) grants(want ...string) bool {
	if sc == nil {
		return true
	}
	if len(sc) == 0 {
		return false
	}
	for _, w := range want {
		if !sc[w] {
			return false
		}
	}
	return true
}

// toolArea is one group of tools registered together. Which of them a caller is
// shown is decided tool by tool, from readToolScopes and writeToolScopes.
type toolArea struct {
	write    bool
	register func(*mcp.Server, API)
}

var toolAreas = []toolArea{
	{register: registerClusterReadTools},
	{register: registerRealmReadTools},
	{register: registerApplicationReadTools},
	{register: registerIdentityProviderReadTools},
	{register: registerObservabilityReadTools},
	{register: registerDomainReadTools},
	{register: registerBrandingReadTools},
	{register: registerClusterFeatureReadTools},
	{register: registerExtensionReadTools},
	{register: registerExportReadTools},
	{register: registerOpenFGAReadTools},
	{register: registerRBACReadTools},
	{register: registerApplicationRoleReadTools},
	{register: registerReadParityTools},
	{register: registerParityReadTools},
	{register: registerActionReadTools},
	{register: registerSecurityReadTools},
	{register: registerPrivateLinkReadTools},
	{register: registerPublicAccessReadTools},
	{register: registerClusterMtlsReadTools},
	{register: registerSIEMReadTools},
	{register: registerWebhookReadTools},
	{register: registerReads2Tools},
	{register: registerClusterCredentialsTool},
	{register: registerRealmTransferReadTools},
	{register: registerUpgradePathReadTools},
	{write: true, register: registerDomainWriteTools},
	{write: true, register: registerBrandingWriteTools},
	{write: true, register: registerExtensionWriteTools},
	{write: true, register: registerExportWriteTools},
	{write: true, register: registerOpenFGAWriteTools},
	{register: registerClientRoleReadTools},
	{write: true, register: registerClientRoleWriteTools},
	{write: true, register: registerRBACWriteTools},
	{write: true, register: registerApplicationRoleWriteTools},
	{write: true, register: registerParityWriteTools},
	{write: true, register: registerActionWriteTools},
	{write: true, register: registerSecurityWriteTools},
	{write: true, register: registerPrivateLinkWriteTools},
	{write: true, register: registerPublicAccessWriteTools},
	{write: true, register: registerClusterMtlsWriteTools},
	{write: true, register: registerSIEMWriteTools},
	{write: true, register: registerWebhookWriteTools},
	{write: true, register: registerWrites2Tools},
	{write: true, register: registerBrandingUpsertTools},
	{write: true, register: registerRealmTransferWriteTools},
	{write: true, register: registerClusterWriteTools},
	{write: true, register: registerUpgradePathWriteTools},
	{write: true, register: registerClusterFeatureWriteTools},
	{write: true, register: registerApplicationWriteTools},
	{write: true, register: registerIdentityProviderWriteTools},
	{write: true, register: registerRealmWriteTools},
}

// toolShown reports whether a session is shown the named tool. A name in neither
// scope map is not shown.
func toolShown(name string, allowWrites bool, scopes Scopes) bool {
	if need, ok := readToolScopes[name]; ok {
		return scopes.grants(need...)
	}
	need, ok := writeToolScopes[name]
	return ok && allowWrites && scopes.grants(need...)
}

// withheldTools names the tools the scopes do not cover.
func withheldTools(scopes Scopes) []string {
	var names []string
	for _, tools := range []map[string][]string{readToolScopes, writeToolScopes} {
		for name, need := range tools {
			if !scopes.grants(need...) {
				names = append(names, name)
			}
		}
	}
	return names
}

// Register adds tools, prompts and skills to the server.
//
// A tool is registered when the caller's scopes cover it. Mutating tools
// additionally need allowWrites, so a server started read-only stays
// read-only whatever the credential could do. Pass nil scopes when the
// credential's grant is not knowable. A prompt or skill is registered when
// every tool its text names is.
func Register(s *mcp.Server, api API, allowWrites bool, scopes Scopes) {
	for _, area := range toolAreas {
		if area.write && !allowWrites {
			continue
		}
		area.register(s, api)
	}
	s.RemoveTools(withheldTools(scopes)...)
	registerPrompts(s, allowWrites, scopes)
	registerSkills(s, allowWrites, scopes)
}

// ptr returns a pointer to v. Used for optional *bool tool annotations.
func ptr[T any](v T) *T { return &v }

// conflictCodeHints explains the problem+json "code" extension field some 409
// responses carry, so a bare enum value reaches the model as guidance instead
// of an opaque string it has to guess at.
var conflictCodeHints = map[string]string{
	"cluster_busy":          "another restart or update is already in progress on this cluster; retry once it finishes",
	"cluster_not_available": "the cluster is not in a state that accepts this right now (failed, deleting, stopped, provisioning, degraded, or under maintenance)",
	"env_var_limit":         "no environment variable slot is left on this cluster's operator to trigger the action",
}

// toolError converts an error into a tool-call error result the model can read
// and act on. Transport-level failures are returned as Go errors; API-level
// failures (4xx/5xx) are surfaced as IsError results with actionable hints.
func toolError(err error) *mcp.CallToolResult {
	msg := err.Error()
	if apiErr, ok := skycloak.AsAPIError(err); ok {
		switch apiErr.StatusCode {
		case 401:
			msg = "Unauthorized, the API key is missing or invalid. " + msg
		case 403:
			msg = "Forbidden, your API key lacks the required scope (or role) for this action. " + msg
		case 409:
			if hint, ok := conflictCodeHints[apiErr.Problem.Code]; ok {
				msg = fmt.Sprintf("Conflict (%s): %s. %s", apiErr.Problem.Code, hint, msg)
			} else {
				msg = "Conflict with the current state of the resource. " + msg
			}
		case 429:
			msg = "Rate limited by the Skycloak gateway, wait and retry. " + msg
		}
	}
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
