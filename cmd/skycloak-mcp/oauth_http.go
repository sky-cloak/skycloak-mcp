package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/sky-cloak/skycloak-mcp/internal/oauth"
	"github.com/sky-cloak/skycloak-mcp/internal/platform"
	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

// resourceMetadataPath is where RFC 9728 protected-resource metadata lives for
// a resource whose identifier is a bare origin.
const resourceMetadataPath = "/.well-known/oauth-protected-resource"

// oauthEnabled reports whether this server can accept a Keycloak access token.
// It needs both an issuer to verify tokens against and a dashboard to exchange
// them at; without either, the server is API-key only. A broker stands in for
// the issuer when one is configured.
func (c httpConfig) oauthEnabled() bool {
	return (c.issuer != "" || c.brokerURL != "" || c.consoleIssuer != "") && c.dashboardURL != ""
}

// authorizationServer is the one authorization server the metadata names. With
// a console issuer configured it is that issuer and nothing else. With a broker
// it is the broker, unless the login realm is trusted beside it and set to be
// advertised: then it is the login realm, and tokens of both are accepted. With
// neither a console issuer nor a broker it is the login realm, which keeps
// today's sign-in as it was.
func (c httpConfig) authorizationServer() string {
	if c.realmAdvertised() {
		return strings.TrimRight(c.issuer, "/")
	}
	return c.verifiedIssuer()
}

// verifiedIssuer is the issuer the main verifier checks tokens against. It is
// the authorization server unless the login realm is advertised beside a
// trusted broker.
func (c httpConfig) verifiedIssuer() string {
	if c.consoleIssuer != "" {
		return strings.TrimRight(c.consoleIssuer, "/")
	}
	if c.brokerURL != "" {
		return strings.TrimRight(c.brokerURL, "/")
	}
	return c.issuer
}

// realmIssuerTrusted reports whether tokens of the login realm are accepted
// beside the broker's. It needs a broker and a realm issuer, and the console
// issuer, which stands alone, rules it out.
func (c httpConfig) realmIssuerTrusted() bool {
	return c.trustRealmIssuer && c.brokerURL != "" && c.issuer != "" && c.consoleIssuer == ""
}

// realmAdvertised reports whether the metadata names the trusted login realm in
// place of the broker.
func (c httpConfig) realmAdvertised() bool {
	return c.advertiseRealmIssuer && c.realmIssuerTrusted()
}

// publicBaseURL is the URL clients reach this server on, which RFC 9728 calls
// the resource identifier. A configured value wins; otherwise it is derived
// from the request so a deployment needs no extra configuration to be
// discoverable. Deriving it is safe here: the value only ever comes back to the
// caller that supplied the Host, and the authorization server it points at is
// fixed by configuration.
func publicBaseURL(configured string, r *http.Request) string {
	if configured != "" {
		return strings.TrimRight(configured, "/")
	}
	return requestScheme(r) + "://" + r.Host
}

// requestScheme works out the scheme the client used.
//
// Behind an ingress the TLS terminates upstream, so the forwarded header is the
// only evidence; when even that is missing, anything but a loopback host is
// assumed to be HTTPS. Guessing `http` there would publish a resource
// identifier that does not match the URL the client connected on, and a
// conforming client rejects the mismatch rather than proceeding.
func requestScheme(r *http.Request) string {
	// Only the two schemes we could actually be served over. The header is
	// attacker-controlled on a direct connection and this value is interpolated
	// into a quoted WWW-Authenticate parameter, so echoing it back verbatim would
	// let a `"` inject a second resource_metadata into the challenge the client
	// parses to find its authorization server.
	switch first := strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]); first {
	case "http", "https":
		return first
	}
	if r.TLS != nil {
		return "https"
	}
	if isLoopbackHost(r.Host) {
		return "http"
	}
	return "https"
}

func isLoopbackHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// protectedResourceMetadataHandler serves the discovery document that tells a
// client which authorization server to use. resourceSuffix is appended to the
// base URL so the document served under `/.well-known/...-resource/mcp`
// identifies `<base>/mcp`, as RFC 9728 §3.1 requires.
func protectedResourceMetadataHandler(cfg httpConfig, resourceSuffix string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		md := &oauthex.ProtectedResourceMetadata{
			Resource:               publicBaseURL(cfg.publicURL, r) + resourceSuffix,
			AuthorizationServers:   []string{cfg.authorizationServer()},
			ScopesSupported:        cfg.advertisedScopes(),
			BearerMethodsSupported: []string{"header"},
			ResourceName:           "Skycloak MCP",
			ResourceDocumentation:  "https://skycloak.io/docs/mcp/",
		}
		auth.ProtectedResourceMetadataHandler(md).ServeHTTP(w, r)
	})
}

// advertisedScopes are the scopes the sign-in is asked for. A console sign-in
// names the console scopes, including the one that lets an Owner allow deleting
// and restoring projects. In broker mode the sides
// scope is asked for too, so the token says which side the person signed in to,
// except while the login realm is advertised, which does not grant that scope.
func (c httpConfig) advertisedScopes() []string {
	if c.consoleIssuer != "" {
		return oauth.ConsoleScopes
	}
	if c.brokerModeOn() && !c.realmAdvertised() {
		return append(slices.Clone(oauth.OIDCScopes), oauth.ScopeSides)
	}
	return oauth.OIDCScopes
}

// challengeHeader builds the WWW-Authenticate value for an unauthenticated
// request. With OAuth on it names the metadata document, which is the only
// thing a first-time client has to follow to reach the browser flow, and the
// scopes that flow must ask for (RFC 6750 §3). Naming them twice is deliberate:
// a client reads whichever of the two it supports, and the go-sdk client
// prefers the challenge over the document's `scopes_supported`.
//
// The document it names is the one whose `resource` matches the URL the client
// actually used: a client that connected to `<origin>/mcp` and is handed the
// bare-origin document sees a resource that is not the URL it asked for, and a
// strict client treats that mismatch as a reason to stop (RFC 9728 §3.3).
func challengeHeader(cfg httpConfig, r *http.Request) string {
	if !cfg.oauthEnabled() {
		return `Bearer realm="skycloak-mcp"`
	}
	return bearerChallenge(publicBaseURL(cfg.publicURL, r)+resourceMetadataPath+metadataSuffixFor(r), cfg.advertisedScopes())
}

// bearerChallenge names the metadata document of the address that was called and
// the scopes to sign in with, if any.
func bearerChallenge(metadata string, scopes []string) string {
	challenge := `Bearer realm="skycloak-mcp", resource_metadata="` + metadata + `"`
	if len(scopes) > 0 {
		challenge += `, scope="` + strings.Join(scopes, " ") + `"`
	}
	return challenge
}

// metadataSuffixFor maps the MCP endpoint the caller used onto the metadata
// document that describes it.
func metadataSuffixFor(r *http.Request) string {
	if strings.TrimSuffix(r.URL.Path, "/") == "/mcp" {
		return "/mcp"
	}
	return ""
}

// resolvedCredential is the Skycloak API key a request will act with, plus what
// that key may do when it is knowable.
type resolvedCredential struct {
	apiKey string
	// scopes is nil when the credential's grant is not enumerable (an API key),
	// which registers every tool.
	scopes tools.Scopes
	// workspace is what the session exchange reported about the workspace the
	// key acts on. Zero for an API key, which does not say.
	workspace tools.Workspace
	// subject is the signed-in person's token subject, empty for an API key.
	subject string
	// readOnly is true when the exchange said the person's role only reads, so
	// no write tool is served whatever the server allows.
	readOnly bool
	// project is true when the key was exchanged for the project side of a
	// broker sign-in, which is served the project tools.
	project bool
	// projectKey and projectReadOnly are set when the sign-in holds a session on
	// both sides: apiKey is then the Managed Keycloak key and projectKey the
	// project one, and project stays false.
	projectKey      string
	projectReadOnly bool
	// platformWorkspace is what to tell a two-sided session about the project
	// side's workspace.
	platformWorkspace tools.PlatformWorkspace
	// managed is set when apiKey is a Managed Keycloak session key.
	managed managedSignIn
}

// hasProject is true when a project session is held, alone or beside Managed
// Keycloak's.
func (c resolvedCredential) hasProject() bool { return c.project || c.projectKey != "" }

type resolvedCredentialKey struct{}

func withResolvedCredential(ctx context.Context, c resolvedCredential) context.Context {
	return context.WithValue(ctx, resolvedCredentialKey{}, c)
}

func resolvedCredentialFrom(ctx context.Context) (resolvedCredential, bool) {
	c, ok := ctx.Value(resolvedCredentialKey{}).(resolvedCredential)
	return c, ok
}

// errNoScopes means the exchange succeeded but granted nothing, so the session
// would have no tools at all. Refusing says why; an empty tool list does not.
var errNoScopes = errors.New("your Skycloak role grants no access to this workspace")

// errNoSide means the broker signed the person in but their sign-in covers no
// Managed Keycloak account, so there is nothing here to act on.
var errNoSide = errors.New("this sign-in does not cover a Managed Keycloak account")

// errNoSides means a broker token in broker mode covers neither side.
var errNoSides = errors.New("this sign-in does not cover a Managed Keycloak account or a project account")

// errBrokerModeNeedsBroker is returned when broker mode is on with no broker to
// verify tokens against.
var errBrokerModeNeedsBroker = errors.New(envBrokerMode + " requires SKYCLOAK_BROKER_URL")

// errBrokerModeNeedsDashboard is returned when broker mode has nowhere to send
// a Managed Keycloak sign-in.
var errBrokerModeNeedsDashboard = errors.New(envBrokerMode + " requires SKYCLOAK_DASHBOARD_URL")

// errBrokerModeWithConsole is returned when two settings both claim the one
// authorization server of /mcp.
var errBrokerModeWithConsole = errors.New(envBrokerMode + " cannot be combined with " + envConsoleIssuer)

// errTrustRealmNeedsSetup is returned when the login realm is trusted without a
// broker, without a login realm issuer, or beside the console issuer.
var errTrustRealmNeedsSetup = errors.New(envTrustRealmIssuer + " requires SKYCLOAK_BROKER_URL and a login realm issuer, and cannot be combined with " + envConsoleIssuer)

// errAdvertiseRealmNeedsTrust is returned when the login realm is advertised
// without its tokens being accepted alongside the broker's.
var errAdvertiseRealmNeedsTrust = errors.New(envAdvertiseRealmIssuer + " requires " + envTrustRealmIssuer)

// errRealmIsBroker is returned when the login realm issuer and the broker are
// one address: every broker token would be checked as a realm token, without
// the audience and sides checks.
var errRealmIsBroker = errors.New("the login realm issuer (SKYCLOAK_ISSUER) must differ from SKYCLOAK_BROKER_URL")

// brokerModeOn reports whether /mcp routes each side of a broker token on its
// own. It is off unless the setting is on and a broker is configured.
func (c httpConfig) brokerModeOn() bool {
	return c.brokerMode && c.brokerURL != "" && c.consoleIssuer == ""
}

// errNoOrganization means a console token carries no Managed Keycloak
// organization, so there is nothing on this path to act on.
var errNoOrganization = errors.New("this sign-in does not cover a Managed Keycloak organization")

// errBrokerNeedsPublicURL is returned when a broker is configured without the
// address clients reach this server on.
var errBrokerNeedsPublicURL = errors.New("SKYCLOAK_BROKER_URL requires SKYCLOAK_PUBLIC_URL")

// validate refuses a configuration that would leave broker tokens without a
// fixed audience to be checked against.
func (c httpConfig) validate() error {
	if c.brokerURL != "" && strings.TrimSpace(c.publicURL) == "" {
		return errBrokerNeedsPublicURL
	}
	if c.brokerURL != "" && strings.TrimRight(c.issuer, "/") == strings.TrimRight(c.brokerURL, "/") {
		return errRealmIsBroker
	}
	if c.brokerMode {
		if c.brokerURL == "" {
			return errBrokerModeNeedsBroker
		}
		if c.consoleIssuer != "" {
			return errBrokerModeWithConsole
		}
		if strings.TrimSpace(c.dashboardURL) == "" {
			return errBrokerModeNeedsDashboard
		}
	}
	if c.trustRealmIssuer && (c.brokerURL == "" || c.issuer == "" || c.consoleIssuer != "") {
		return errTrustRealmNeedsSetup
	}
	if c.advertiseRealmIssuer && !c.trustRealmIssuer {
		return errAdvertiseRealmNeedsTrust
	}
	if c.consoleIssuer != "" {
		if strings.TrimSpace(c.publicURL) == "" {
			return fmt.Errorf("%s requires SKYCLOAK_PUBLIC_URL", envConsoleIssuer)
		}
		u, err := url.Parse(c.consoleIssuer)
		if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Host))) {
			return fmt.Errorf("%s must be an https URL (plain http only for a loopback host)", envConsoleIssuer)
		}
	}
	if c.platformEndpoint != "" {
		if err := platform.ValidateEndpoint(c.platformEndpoint); err != nil {
			return err
		}
	}
	return c.validatePlatformSignIn()
}

// resourceAudiences are the identifiers a broker token may be issued for: the
// configured address, with and without the MCP path. They never come from the
// request, whose Host and forwarded headers the caller controls. With no
// configured address there are none, so every broker token is refused.
func resourceAudiences(cfg httpConfig, _ *http.Request) []string {
	if strings.TrimSpace(cfg.publicURL) == "" {
		return nil
	}
	base := strings.TrimRight(cfg.publicURL, "/")
	return []string{base, base + "/mcp"}
}

// oauthBridge turns a realm access token into the session key a request runs
// on. It is nil when the server is API-key only.
type oauthBridge struct {
	verifier  *oauth.Verifier
	exchanger *oauth.Exchanger
	// realmVerifier and realmIssuer are set when login realm tokens are accepted
	// beside the broker's. A token whose issuer is realmIssuer is checked as a
	// realm token and served the Managed Keycloak side; any other goes to
	// verifier.
	realmVerifier *oauth.Verifier
	realmIssuer   string
	// realmExchanger keeps login realm sessions apart from the broker's: the two
	// realms issue subjects independently, so one cache must not serve both.
	realmExchanger *oauth.Exchanger
	// broker is true when tokens come from the Platform's broker rather than
	// the login realm, which adds the audience and sides checks.
	broker bool
	// console is true when tokens come from the console issuer: signature,
	// issuer, audience and expiry are checked, as on the signed-in path.
	console bool
	// mode is true in broker mode: each side a token names is exchanged, and the
	// tools of every side that answered are served together.
	mode bool
	// budget bounds verification and the exchange together on each request.
	budget time.Duration
	// platformExchanger swaps a token that covers the project side for a key.
	platformExchanger *platform.Exchanger
	// live and realmLive ask the issuers of verifier and realmVerifier whether a
	// verified token is still live. Nil when the live token check is off.
	live, realmLive *oauth.LiveChecker
	// namedSides remembers which side each named workspace belongs to.
	namedSides namedSides
	// cfg is kept to log a side that failed while the other was served.
	cfg httpConfig
}

func newExchanger(cfg httpConfig) *oauth.Exchanger {
	ex := oauth.NewExchanger(cfg.dashboardURL, nil)
	if cfg.exchangeTimeout > 0 {
		ex.SetTimeout(cfg.exchangeTimeout)
	}
	return ex
}

// newLiveChecker returns the live check of the tokens v verifies, nil when it is
// off.
func newLiveChecker(cfg httpConfig, v *oauth.Verifier) *oauth.LiveChecker {
	if !cfg.liveTokenCheck {
		return nil
	}
	c := oauth.NewLiveChecker(v, nil)
	c.SetLogger(cfg.logf)
	if cfg.clock != nil {
		c.SetClock(cfg.clock)
	}
	return c
}

func newOAuthBridge(cfg httpConfig) *oauthBridge {
	if !cfg.oauthEnabled() {
		return nil
	}
	b := &oauthBridge{
		verifier:  oauth.NewVerifier(cfg.verifiedIssuer(), nil),
		exchanger: newExchanger(cfg),
		broker:    cfg.consoleIssuer == "" && cfg.brokerURL != "",
		console:   cfg.consoleIssuer != "",
		mode:      cfg.brokerModeOn(),
		budget:    resolveBudget,
		cfg:       cfg,
	}
	if cfg.resolveBudget > 0 {
		b.budget = cfg.resolveBudget
	}
	b.live = newLiveChecker(cfg, b.verifier)
	if cfg.realmIssuerTrusted() {
		b.realmVerifier = oauth.NewVerifier(cfg.issuer, nil)
		// Routing ignores a trailing slash on the issuer, so verification must too.
		b.realmVerifier.IgnoreTrailingSlash()
		b.realmIssuer = strings.TrimRight(cfg.issuer, "/")
		b.realmExchanger = newExchanger(cfg)
		b.realmLive = newLiveChecker(cfg, b.realmVerifier)
	}
	if b.mode {
		b.platformExchanger = platform.NewExchanger(cfg.platformConfig("").Endpoint, nil)
		b.platformExchanger.SetLogger(cfg.logf)
	}
	return b
}

// resolveBudget bounds token verification and the session-key exchange together,
// under the 5 second probe an MCP client gives initialize.
const resolveBudget = 4 * time.Second

// exchangeUnavailableMessage is what a client is told when the session key
// exchange did not complete: it hung, was reset, or the dashboard failed.
const exchangeUnavailableMessage = "Skycloak couldn't start your session, try again"

// liveUnknownMessage is what a client is told when a token's issuer has not
// said for a while whether the token is still live.
const liveUnknownMessage = "Skycloak could not confirm that your sign-in is still active, try again in a minute"

// needsOpenIDMessage is what a person is told when their sign-in lacks the scope
// its issuer needs to confirm it.
const needsOpenIDMessage = "Skycloak could not confirm that your sign-in is still active, because it does not include the openid scope: sign in again and allow it"

// oauthStage names the step a request was refused at. They fail for
// entirely different reasons and are answered with statuses that overlap, so
// the stage travels with the error rather than being guessed from it later.
type oauthStage string

const (
	stageVerify   oauthStage = "verify"
	stageLive     oauthStage = "live"
	stageExchange oauthStage = "exchange"
	stageScopes   oauthStage = "scopes"
)

// oauthFailure is a refusal plus what the request had established by then.
type oauthFailure struct {
	stage oauthStage
	// subject is empty at the verify stage: there is no verified caller yet.
	subject   string
	workspace string
	// project marks a failure of the project exchange rather than the dashboard's.
	project bool
	err     error
}

func (f *oauthFailure) Error() string { return f.err.Error() }
func (f *oauthFailure) Unwrap() error { return f.err }

// resolve verifies the token and exchanges it for a workspace-scoped key.
//
// Nothing here logs the token or the key: both are live credentials, and this
// runs on every request.
func (b *oauthBridge) resolve(ctx context.Context, token, workspaceID string, audiences []string) (resolvedCredential, error) {
	if b == nil {
		// No authorization server configured, so a non-key bearer is not something
		// this server can make sense of.
		return resolvedCredential{}, &oauthFailure{stage: stageVerify, workspace: workspaceID, err: oauth.ErrInvalidToken}
	}
	// Verification and the exchange share one budget, so a slow key lookup cannot
	// push the exchange past a client's short initialize probe.
	ctx, cancel := context.WithTimeout(ctx, b.budget)
	defer cancel()
	var claims *oauth.Claims
	var err error
	if b.realmVerifier != nil && unverifiedIssuer(token) == b.realmIssuer {
		// A login realm token: it carries no sides and covers Managed Keycloak
		// only, so it skips the broker's checks and goes to the exchange.
		claims, err = b.realmVerifier.Verify(ctx, token)
		if err != nil {
			return resolvedCredential{}, &oauthFailure{stage: stageVerify, workspace: workspaceID, err: err}
		}
		if refused := stillLive(ctx, b.realmLive, token, workspaceID, claims.Subject, b.realmExchanger.Forget); refused != nil {
			return resolvedCredential{}, refused
		}
		return b.managedCredential(ctx, b.realmExchanger, token, workspaceID, claims)
	}
	switch {
	case b.console:
		claims, err = b.verifier.VerifyConsole(ctx, token, audiences)
	case b.broker:
		claims, err = b.verifier.VerifyBroker(ctx, token, audiences)
	default:
		claims, err = b.verifier.Verify(ctx, token)
	}
	if err != nil {
		return resolvedCredential{}, &oauthFailure{stage: stageVerify, workspace: workspaceID, err: err}
	}
	forget := b.exchanger.Forget
	if b.mode {
		forget = func(token, subject string) {
			b.exchanger.Forget(token, subject)
			b.platformExchanger.Forget(token, subject)
		}
	}
	if refused := stillLive(ctx, b.live, token, workspaceID, claims.Subject, forget); refused != nil {
		return resolvedCredential{}, refused
	}
	if b.mode {
		return b.resolveSide(ctx, token, workspaceID, claims)
	}
	// The tools this server registers call the Managed Keycloak API. A sign-in
	// that does not cover that side gets none of them and nothing is forwarded
	// for it, whatever else the broker says it covers.
	if b.broker && !claims.HasSide(oauth.SideManagedKeycloak) {
		return resolvedCredential{}, &oauthFailure{stage: stageScopes, subject: claims.Subject, workspace: workspaceID, err: errNoSide}
	}
	if _, err := pickedSides(claims, workspaceID, oauth.SideManagedKeycloak); err != nil {
		return resolvedCredential{}, &oauthFailure{stage: stageScopes, subject: claims.Subject, workspace: workspaceID, err: err}
	}
	// The tools this server registers call the Managed Keycloak API, so a console
	// token without `mk_org` has nothing to act on here. Refusing it before the
	// exchange means no session key is ever asked for without an organization.
	if b.console && claims.Organization == "" {
		return resolvedCredential{}, &oauthFailure{stage: stageScopes, subject: claims.Subject, workspace: workspaceID, err: errNoOrganization}
	}
	return b.managedCredential(ctx, b.exchanger, token, workspaceID, claims)
}

// stillLive refuses a verified token that its issuer says has ended, after
// forgetting the keys held for it, or that the issuer says nothing about. It
// runs before any cached key is used.
func stillLive(ctx context.Context, checker *oauth.LiveChecker, token, workspaceID, subject string, forget func(token, subject string)) *oauthFailure {
	if err := checker.Check(ctx, token, subject, func() { forget(token, subject) }); err != nil {
		return &oauthFailure{stage: stageLive, subject: subject, workspace: workspaceID, err: err}
	}
	return nil
}

// liveUnknown answers for an issuer that has not said whether a token is live.
// It is a 503, never a 401: signing in again would not help.
func liveUnknown(w http.ResponseWriter) (status int, body string) {
	w.Header().Set("Retry-After", strconv.Itoa(int(oauth.LiveCheckInterval.Seconds())))
	return http.StatusServiceUnavailable, liveUnknownMessage
}

// needsOpenID answers for a token its issuer will not confirm for want of the
// openid scope. It is the 403 that RFC 6750 and the MCP step-up flow name, not a
// 401. A person is sent to sign in once: the live check answers ErrLiveUnknown
// when the next token is refused as well. The challenge asks for openid, the
// scopes the address asks for and those the request's token has, which a new
// token would otherwise lose.
func needsOpenID(w http.ResponseWriter, r *http.Request, metadata string, advertised []string) (status int, body string) {
	token, _ := classifyCredential(r)
	scopes := []string{"openid"}
	for _, scope := range slices.Concat(advertised, oauth.GrantedScopes(token)) {
		if !slices.Contains(scopes, scope) && fitsChallenge(scope) {
			scopes = append(scopes, scope)
		}
	}
	w.Header().Set("WWW-Authenticate", bearerChallenge(metadata, scopes)+
		`, error="insufficient_scope", error_description="the openid scope is needed to confirm that the sign-in is still active"`)
	return http.StatusForbidden, needsOpenIDMessage
}

// fitsChallenge reports whether scope is made of what RFC 6749 section 3.3 allows,
// which is also what a quoted challenge parameter can hold as it is.
func fitsChallenge(scope string) bool {
	return !strings.ContainsFunc(scope, func(r rune) bool { return r <= ' ' || r > '~' || r == '"' || r == '\\' })
}

// unverifiedIssuer reads the issuer a token names, without trusting it. It only
// picks which verifier checks the token; that verifier then requires the issuer
// and the signature. A token that cannot be read names no issuer.
func unverifiedIssuer(raw string) string {
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil {
		return ""
	}
	return strings.TrimRight(claims.Issuer, "/")
}

// managedCredential swaps a verified token for a Managed Keycloak session key.
func (b *oauthBridge) managedCredential(ctx context.Context, exchanger *oauth.Exchanger, token, workspaceID string, claims *oauth.Claims) (resolvedCredential, error) {
	pick := claims.Workspaces[oauth.SideManagedKeycloak]
	workspaceID = cmp.Or(pick, workspaceID)
	session, err := exchanger.SessionFor(ctx, token, claims.Subject, workspaceID, claims.Organization)
	if err != nil {
		return resolvedCredential{}, &oauthFailure{stage: stageExchange, subject: claims.Subject, workspace: workspaceID, err: err}
	}
	if len(session.Scopes) == 0 {
		return resolvedCredential{}, &oauthFailure{stage: stageScopes, subject: claims.Subject, workspace: workspaceID, err: errNoScopes}
	}
	return resolvedCredential{
		apiKey:  session.APIKey,
		managed: managedSignIn{exchanger: exchanger, subject: claims.Subject, requested: workspaceID, organization: claims.Organization},
		scopes:  tools.NewScopes(session.Scopes),
		workspace: pickedAs(tools.Workspace{
			ID:     session.WorkspaceID,
			Name:   session.WorkspaceName,
			Reason: session.PickReason,
		}, pick),
	}, nil
}

// writeOAuthError maps a failed resolution onto a status the client can act on,
// and records why. The body deliberately says little, so the log line is the
// only place a rejected sign-in leaves a trace.
func writeOAuthError(w http.ResponseWriter, r *http.Request, cfg httpConfig, err error) {
	status, body := http.StatusBadGateway, exchangeUnavailableMessage
	var ambiguous *oauth.AmbiguousWorkspaceError
	var dashStatus *oauth.StatusError
	var exchangeErr *platform.ExchangeError
	switch {
	case errors.Is(err, oauth.ErrInvalidToken),
		errors.As(err, &dashStatus) && dashStatus.Status == http.StatusUnauthorized:
		// Re-challenge: the client's token is stale or wrong, and the challenge is
		// how it learns to start the flow again.
		w.Header().Set("WWW-Authenticate", challengeHeader(cfg, r))
		status, body = http.StatusUnauthorized, "the access token was not accepted; sign in again"
	case errors.Is(err, oauth.ErrLiveUnknown):
		status, body = liveUnknown(w)
	case errors.Is(err, oauth.ErrNeedsOpenID):
		status, body = needsOpenID(w, r, publicBaseURL(cfg.publicURL, r)+resourceMetadataPath+metadataSuffixFor(r), cfg.advertisedScopes())
	case errors.As(err, &ambiguous):
		status, body = http.StatusBadRequest, ambiguous.Error()
	case errors.Is(err, oauth.ErrBadRequest):
		// The caller asked for something that does not parse, typically a bad
		// ?workspace= value. Their request to fix, not their permissions.
		status, body = http.StatusBadRequest, err.Error()
	case errors.As(err, &exchangeErr):
		// The project exchange refused, and says what the person can do about it.
		switch exchangeErr.Status {
		case http.StatusUnauthorized:
			w.Header().Set("WWW-Authenticate", challengeHeader(cfg, r))
			status, body = http.StatusUnauthorized, "the access token was not accepted; sign in again"
		case http.StatusBadRequest, http.StatusForbidden, http.StatusTooManyRequests:
			status, body = exchangeErr.Status, exchangeErr.Error()
		}
	case errors.Is(err, errNoScopes), errors.Is(err, errNoSide), errors.Is(err, errNoSides), errors.Is(err, errNoOrganization), errors.Is(err, oauth.ErrNotPermitted),
		errors.Is(err, errNoPick), errors.Is(err, errOtherWorkspace):
		status, body = http.StatusForbidden, err.Error()
	default:
		// The exchange itself failed. That is our dependency, not the caller's
		// request, so say so without echoing anything the dashboard returned.
	}
	logOAuthRejection(cfg, status, err)
	http.Error(w, body, status)
}

// logOAuthRejection writes one line per refused request: the stage that failed,
// the status the caller got, and what the failing dependency said.
//
// The caller is identified by the token's subject only, and only once it has
// been verified. The access token, the Authorization header and the minted API
// key are all credentials and never appear; every value here comes from an
// error message or from configuration.
func logOAuthRejection(cfg httpConfig, status int, err error) {
	fields := failureFields(cfg, err)
	// The status follows the stage, which is always the first field.
	fields = append(fields[:1], append([]string{fmt.Sprintf("status=%d", status)}, fields[1:]...)...)
	fields = append(fields, "err="+quoteDetail(err.Error()))
	cfg.logf("oauth request rejected: %s", strings.Join(fields, " "))
}

// failureFields describes a failed resolution as log fields, the stage first.
// Everything in them comes from an error or from configuration.
func failureFields(cfg httpConfig, err error) []string {
	fields := []string{"stage=unknown"}

	var failure *oauthFailure
	if errors.As(err, &failure) {
		fields[0] = "stage=" + string(failure.stage)
		if failure.subject != "" {
			// Quoted: the subject is a claim from a token, so it is only as
			// well-behaved as the realm that issued it, and a newline in it would
			// otherwise forge a second log line.
			fields = append(fields, "subject="+strconv.Quote(failure.subject))
		}
		if failure.workspace != "" {
			fields = append(fields, "workspace="+failure.workspace)
		}
		if failure.stage == stageExchange && !errors.As(err, new(*platform.ExchangeError)) {
			// Which upstream we called: a deployment pointed at the wrong one fails
			// exactly like a broken one otherwise.
			if failure.project {
				fields = append(fields, "project_host="+hostOf(cfg.platformConfig("").Endpoint))
			} else {
				fields = append(fields, "dashboard_host="+hostOf(cfg.dashboardURL))
			}
		}
	}

	var verifyErr *oauth.VerifyError
	if errors.As(err, &verifyErr) {
		fields = append(fields, "reason="+string(verifyErr.Reason))
	}
	var exchangeErr *platform.ExchangeError
	if errors.As(err, &exchangeErr) {
		fields = append(fields, fmt.Sprintf("exchange_status=%d", exchangeErr.Status))
	}
	// Absent when the dashboard never answered at all, which a missing field says
	// more plainly than a zero would.
	var statusErr *oauth.StatusError
	if errors.As(err, &statusErr) {
		fields = append(fields, fmt.Sprintf("dashboard_status=%d", statusErr.Status))
	}
	return fields
}

// maxLoggedDetail caps the error text a rejection line carries. Part of that
// text is the caller's own: the key id sits in the unsigned token header and is
// bounded only by how much of a request the server will read, so an uncapped
// line lets one unauthenticated request write a log entry its own size.
const maxLoggedDetail = 256

// quoteDetail bounds and quotes an error message for the log. Quoting is what
// keeps a newline in it from forging a second line; the cut can land inside a
// multi-byte rune, which quoting renders as an escape rather than broken output.
func quoteDetail(msg string) string {
	if len(msg) > maxLoggedDetail {
		return strconv.Quote(msg[:maxLoggedDetail]) + "(truncated)"
	}
	return strconv.Quote(msg)
}

// logStartupConfig records the wiring this process resolved, once. Both of the
// last two production problems were a value nobody could read back from a
// running pod: a public URL advertising the wrong scheme, and a deployment
// exchanging tokens at the wrong dashboard.
func logStartupConfig(cfg httpConfig) {
	publicURL := cfg.publicURL
	if publicURL == "" {
		publicURL = "(derived per request)"
	}
	cfg.logf("http config: oauth=%t issuer=%s broker=%s broker_mode=%t trust_realm_issuer=%t advertise_realm_issuer=%t live_token_check=%t console_issuer=%s dashboard=%s public_url=%s endpoint=%s platform_endpoint=%s platform_issuer=%s platform_audience=%s allow_writes=%t",
		cfg.oauthEnabled(), orNone(cfg.issuer), orNone(cfg.brokerURL), cfg.brokerModeOn(), cfg.realmIssuerTrusted(), cfg.realmAdvertised(), cfg.liveTokenCheck, orNone(cfg.consoleIssuer), orNone(cfg.dashboardURL), publicURL, cfg.endpoint, cfg.platformConfig("").Endpoint,
		orNone(cfg.platformIssuer), orNone(strings.Join(platformAudiences(cfg), ",")), cfg.allowWrites)
}

func orNone(s string) string {
	if s == "" {
		return "(unset)"
	}
	return s
}

// hostOf reduces a configured base URL to its host, which is the part that says
// which environment is being called.
func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return raw
	}
	return u.Host
}

// resolveSide serves a broker token in broker mode. Each side the token names
// is exchanged on its own: Managed Keycloak at the dashboard's session-key
// exchange, the project side at the project exchange. A token that names
// neither is refused before anything is exchanged. When it names both and one
// exchange fails, the person keeps the other side's tools and the failure is
// logged; only when every exchange fails is the sign-in refused.
func (b *oauthBridge) resolveSide(ctx context.Context, token, workspaceID string, claims *oauth.Claims) (resolvedCredential, error) {
	var named []string
	for _, side := range []string{oauth.SideManagedKeycloak, oauth.SidePlatform} {
		if claims.HasSide(side) {
			named = append(named, side)
		}
	}
	if len(named) == 0 {
		return resolvedCredential{}, &oauthFailure{stage: stageScopes, subject: claims.Subject, workspace: workspaceID, err: errNoSides}
	}
	served, err := pickedSides(claims, workspaceID, named...)
	if err != nil {
		return resolvedCredential{}, &oauthFailure{stage: stageScopes, subject: claims.Subject, workspace: workspaceID, err: err}
	}
	managed, project := slices.Contains(served, oauth.SideManagedKeycloak), slices.Contains(served, oauth.SidePlatform)
	switch {
	case managed && project:
		return b.resolveBothSides(ctx, token, workspaceID, claims)
	case managed:
		return b.managedCredential(ctx, b.exchanger, token, workspaceID, claims)
	}
	return b.projectCredential(ctx, token, workspaceID, claims)
}

// projectCredential swaps a verified token for a project session key.
func (b *oauthBridge) projectCredential(ctx context.Context, token, workspaceID string, claims *oauth.Claims) (resolvedCredential, error) {
	pick := claims.Workspaces[oauth.SidePlatform]
	workspaceID = cmp.Or(pick, workspaceID)
	session, err := b.projectSession(ctx, token, claims.Subject, workspaceID)
	if err != nil {
		return resolvedCredential{}, &oauthFailure{stage: stageExchange, subject: claims.Subject, workspace: workspaceID, project: true, err: err}
	}
	return resolvedCredential{
		apiKey:    session.APIKey,
		subject:   claims.Subject,
		readOnly:  session.ReadOnly,
		project:   true,
		workspace: pickedAs(tools.Workspace{ID: session.WorkspaceID, Name: session.WorkspaceName, Reason: session.PickReason}, pick),
	}, nil
}

// resolveBothSides exchanges the token on both sides at once, so the second
// exchange does not spend the first one's share of the budget. Each side gets
// its own session; nothing links the two accounts.
//
// A named workspace belongs to one side. Once that side has accepted it, the
// other one opens its session as if none was named, and while the first side
// does not accept it nothing is served in its place. With picks each side asks
// for its own, so there is no owner to find.
func (b *oauthBridge) resolveBothSides(ctx context.Context, token, workspaceID string, claims *oauth.Claims) (resolvedCredential, error) {
	key := namedSideKey(token, claims.Subject, workspaceID)
	managedWorkspace, projectWorkspace := workspaceID, workspaceID
	named := b.namedSides.get(key)
	switch named {
	case oauth.SideManagedKeycloak:
		projectWorkspace = ""
	case oauth.SidePlatform:
		managedWorkspace = ""
	}

	var (
		managed    resolvedCredential
		managedErr error
		done       = make(chan struct{})
	)
	go func() {
		defer close(done)
		managed, managedErr = b.managedCredential(ctx, b.exchanger, token, managedWorkspace, claims)
	}()
	project, projectErr := b.projectCredential(ctx, token, projectWorkspace, claims)
	<-done

	switch {
	case workspaceID == "":
	case claims.Workspaces != nil:
		if managedErr != nil && sameWorkspace(workspaceID, claims.Workspaces[oauth.SideManagedKeycloak]) {
			return resolvedCredential{}, managedErr
		}
		if projectErr != nil && sameWorkspace(workspaceID, claims.Workspaces[oauth.SidePlatform]) {
			return resolvedCredential{}, projectErr
		}
	case named == oauth.SideManagedKeycloak && managedErr != nil:
		b.namedSides.forget(key)
		return resolvedCredential{}, managedErr
	case named == oauth.SidePlatform && projectErr != nil:
		b.namedSides.forget(key)
		return resolvedCredential{}, projectErr
	case named != "":
	case managedErr == nil && refusedWorkspace(projectErr):
		named = oauth.SideManagedKeycloak
		b.namedSides.put(key, named)
		project, projectErr = b.projectCredential(ctx, token, "", claims)
	case projectErr == nil && refusedWorkspace(managedErr):
		b.namedSides.put(key, oauth.SidePlatform)
		managed, managedErr = b.managedCredential(ctx, b.exchanger, token, "", claims)
	}

	switch {
	case managedErr == nil && projectErr == nil:
		managed.projectKey = project.apiKey
		managed.projectReadOnly = project.readOnly
		managed.platformWorkspace.Current = project.workspace
		managed.subject = claims.Subject
		return managed, nil
	case managedErr == nil:
		b.logSideFailure("project", projectErr)
		var refusal *platform.ExchangeError
		if errors.As(projectErr, &refusal) {
			for _, c := range refusal.Workspaces {
				managed.platformWorkspace.Choices = append(managed.platformWorkspace.Choices, tools.Workspace{ID: c.ID, Name: c.Name})
			}
			managed.platformWorkspace.ReplacesNamed = named == oauth.SideManagedKeycloak
		}
		managed.platformWorkspace.ProjectUnreachable = claims.Workspaces[oauth.SidePlatform] != "" && unreachable(projectErr)
		return managed, nil
	case projectErr == nil:
		b.logSideFailure("managed_keycloak", managedErr)
		project.platformWorkspace.ManagedUnreachable = claims.Workspaces[oauth.SideManagedKeycloak] != "" && unreachable(managedErr)
		return project, nil
	}
	// Neither side answered. The project failure is logged here and the
	// Managed Keycloak one is what the caller is told, as for a single side.
	b.logSideFailure("project", projectErr)
	return resolvedCredential{}, managedErr
}

// unreachable reports whether an exchange failed without refusing anything: no
// answer, a server error or a rate limit.
func unreachable(err error) bool {
	var dashboard *oauth.StatusError
	if errors.As(err, &dashboard) {
		return temporaryStatus(dashboard.Status)
	}
	var project *platform.ExchangeError
	if errors.As(err, &project) {
		return temporaryStatus(project.Status)
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.ErrUnexpectedEOF)
}

func temporaryStatus(status int) bool {
	return status >= http.StatusInternalServerError || status == http.StatusTooManyRequests
}

// refusedWorkspace reports whether a side's exchange answered 403, which is how
// each refuses a workspace the person is not a member of.
func refusedWorkspace(err error) bool {
	var dashboard *oauth.StatusError
	if errors.As(err, &dashboard) {
		return dashboard.Status == http.StatusForbidden
	}
	var project *platform.ExchangeError
	return errors.As(err, &project) && project.Status == http.StatusForbidden
}

// logSideFailure records that one side of a two-sided sign-in was left out of
// the session. The line carries the stage, the statuses and the person's
// subject, never the token or a key.
func (b *oauthBridge) logSideFailure(side string, err error) {
	fields := append([]string{"side=" + side}, failureFields(b.cfg, err)...)
	fields = append(fields, "err="+quoteDetail(err.Error()))
	b.cfg.logf("broker side left out of the session: %s", strings.Join(fields, " "))
}

// projectSession waits for the project exchange no longer than ctx allows. The
// exchanger runs its request detached so one flight serves every waiter, which
// would otherwise hold this request past the resolve budget.
func (b *oauthBridge) projectSession(ctx context.Context, token, subject, workspaceID string) (*platform.Session, error) {
	type result struct {
		s   *platform.Session
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := b.platformExchanger.Session(ctx, token, subject, workspaceID)
		done <- result{s, err}
	}()
	select {
	case r := <-done:
		return r.s, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
