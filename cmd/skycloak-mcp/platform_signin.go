package main

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/sky-cloak/skycloak-mcp/internal/oauth"
	"github.com/sky-cloak/skycloak-mcp/internal/platform"
	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

// secondPath serves the project, app and sign-in tools to a person who signs
// in to the broker tenant, with no key configured. It has its own metadata
// document and authorization server, so /mcp is untouched by it.
const secondPath = "/platform"

// Settings of the signed-in path. The path exists only when the issuer is set.
const (
	envPlatformIssuer   = "SKYCLOAK_PLATFORM_ISSUER"
	envPlatformAudience = "SKYCLOAK_PLATFORM_AUDIENCE"
	envPlatformScopes   = "SKYCLOAK_PLATFORM_SCOPES"

	// envConsoleIssuer, when set, makes /mcp take sign-ins from the console
	// issuer only. Unset keeps the earlier sign-in on /mcp.
	envConsoleIssuer = "SKYCLOAK_CONSOLE_ISSUER"

	// envBrokerMode, when true with a broker set, makes /mcp ask for the sides
	// scope and serve each side of a broker token on its own. Unset is off.
	envBrokerMode = "SKYCLOAK_BROKER_MODE"

	// envTrustRealmIssuer, when true with a broker set, also accepts tokens of the
	// login realm, which are served Managed Keycloak only. Unset is off.
	envTrustRealmIssuer = "SKYCLOAK_TRUST_REALM_ISSUER"

	// envAdvertiseRealmIssuer, when true with envTrustRealmIssuer, makes the metadata
	// name the login realm instead of the broker. Unset names the broker.
	envAdvertiseRealmIssuer = "SKYCLOAK_ADVERTISE_REALM_ISSUER"

	// envTrustHubIssuer and envAdvertiseHubIssuer are the earlier names of the
	// two settings above, still read when the current name is unset.
	envTrustHubIssuer     = "SKYCLOAK_TRUST_HUB_ISSUER"
	envAdvertiseHubIssuer = "SKYCLOAK_ADVERTISE_HUB_ISSUER"

	// envLiveTokenCheck, when true, asks a token's issuer at most once a minute
	// that the token is still live before a cached session is served. Unset is off.
	envLiveTokenCheck = "SKYCLOAK_LIVE_TOKEN_CHECK"

	// envConsoleURL is the address of the console itself, which the look preview
	// links to. It is not an issuer: nothing is verified against it.
	envConsoleURL = "SKYCLOAK_CONSOLE_URL"
)

func (c httpConfig) platformSignInEnabled() bool { return c.platformIssuer != "" }

// validatePlatformSignIn refuses settings that would leave tokens with no fixed
// audience, or send them to an issuer over plain http.
func (c httpConfig) validatePlatformSignIn() error {
	if c.platformIssuer == "" {
		if c.platformAudience != "" {
			return fmt.Errorf("%s requires %s", envPlatformAudience, envPlatformIssuer)
		}
		return nil
	}
	u, err := url.Parse(c.platformIssuer)
	if err != nil || u.Host == "" || (u.Scheme != "https" && (u.Scheme != "http" || !isLoopbackHost(u.Host))) {
		return fmt.Errorf("%s must be an https URL (plain http only for a loopback host)", envPlatformIssuer)
	}
	if c.platformAudience == "" && strings.TrimSpace(c.publicURL) == "" {
		return fmt.Errorf("%s requires SKYCLOAK_PUBLIC_URL or %s, so tokens are checked against a fixed audience", envPlatformIssuer, envPlatformAudience)
	}
	return nil
}

// platformAudiences is what a token on the signed-in path must be issued for:
// the configured audience, or else this path's address. Never the request's
// own Host, which the caller controls.
func platformAudiences(cfg httpConfig) []string {
	if cfg.platformAudience != "" {
		return []string{cfg.platformAudience}
	}
	if strings.TrimSpace(cfg.publicURL) == "" {
		return nil
	}
	return []string{strings.TrimRight(cfg.publicURL, "/") + secondPath}
}

func platformChallenge(cfg httpConfig, r *http.Request) string {
	return bearerChallenge(publicBaseURL(cfg.publicURL, r)+resourceMetadataPath+secondPath, cfg.platformScopes)
}

// platformMetadataHandler names the broker tenant as the one authorization
// server of the signed-in path. The scopes are those the issuer grants, as configured; an
// issuer that is not an OpenID provider is not asked for openid.
func platformMetadataHandler(cfg httpConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		md := &oauthex.ProtectedResourceMetadata{
			Resource:               publicBaseURL(cfg.publicURL, r) + secondPath,
			AuthorizationServers:   []string{strings.TrimRight(cfg.platformIssuer, "/")},
			ScopesSupported:        cfg.platformScopes,
			BearerMethodsSupported: []string{"header"},
			ResourceName:           "Skycloak MCP",
			ResourceDocumentation:  "https://skycloak.io/docs/mcp/",
		}
		auth.ProtectedResourceMetadataHandler(md).ServeHTTP(w, r)
	})
}

// errKeyOnSignInPath is the refusal for a key sent to the path that takes a sign-in.
var errKeyOnSignInPath = errors.New("this address takes a sign-in, not an API key: send keys to /mcp")

// newPlatformSignInHandler serves the signed-in path: verify the token offline,
// ask its issuer that it is still live when that check is on, swap it at the
// exchange for a session key, and serve the tools with that key.
func newPlatformSignInHandler(cfg httpConfig) http.Handler {
	endpoint := cfg.platformConfig("").Endpoint
	verifier := oauth.NewVerifier(cfg.platformIssuer, nil)
	live := newLiveChecker(cfg, verifier)
	exchanger := platform.NewExchanger(endpoint, nil)
	exchanger.SetLogger(cfg.logf)
	projectTools := cfg.projectSurface()
	// The renewal is added once, when the grant's server is built: the grant
	// carries the subject and the workspace the request named.
	servers := newSurfaceCache(projectServerOptions, func(server *mcp.Server, g grant) {
		projectTools(server, g)
		server.AddReceivingMiddleware(renewOnRefusal(exchanger, g.subject, g.requestedWorkspace))
	})

	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		resolved, ok := resolvedCredentialFrom(r.Context())
		if !ok {
			return nil
		}
		readonly, err := readonlyMode(r)
		if err != nil {
			return nil
		}
		g := signInGrant(cfg, resolved, readonly)
		g.subject = resolved.subject
		g.requestedWorkspace, _ = workspaceParam(r) // validated before the handler runs
		if resolved.workspace.Reason == tools.ReasonPickedAtSignIn {
			g.requestedWorkspace = resolved.workspace.ID
		}
		return servers.get(g)
	}, &mcp.StreamableHTTPOptions{Stateless: true})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, kind := classifyCredential(r)
		if kind != credentialToken {
			w.Header().Set("WWW-Authenticate", platformChallenge(cfg, r))
			msg := errNoCredential.Error()
			if kind != credentialNone {
				msg = errKeyOnSignInPath.Error()
			}
			http.Error(w, msg, http.StatusUnauthorized)
			return
		}
		if _, err := readonlyMode(r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		workspace, err := workspaceParam(r)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		r = withRequestID(r)
		claims, err := verifier.VerifyAudience(r.Context(), raw, platformAudiences(cfg))
		if err != nil {
			writePlatformSignInError(w, r, cfg, &oauthFailure{stage: stageVerify, workspace: workspace, err: err})
			return
		}
		if refused := stillLive(r.Context(), live, raw, workspace, claims.Subject, exchanger.Forget); refused != nil {
			writePlatformSignInError(w, r, cfg, refused)
			return
		}
		if _, err := pickedSides(claims, workspace, oauth.SidePlatform); err != nil {
			writePlatformSignInError(w, r, cfg, &oauthFailure{stage: stageScopes, subject: claims.Subject, workspace: workspace, err: err})
			return
		}
		pick := claims.Workspaces[oauth.SidePlatform]
		workspace = cmp.Or(pick, workspace)
		session, err := exchanger.Session(r.Context(), raw, claims.Subject, workspace)
		if err != nil {
			writePlatformSignInError(w, r, cfg, &oauthFailure{stage: stageExchange, subject: claims.Subject, workspace: workspace, err: err})
			return
		}
		resolved := resolvedCredential{
			apiKey:    session.APIKey,
			subject:   claims.Subject,
			readOnly:  session.ReadOnly,
			workspace: pickedAs(tools.Workspace{ID: session.WorkspaceID, Name: session.WorkspaceName, Reason: session.PickReason}, pick),
		}
		handler.ServeHTTP(w, r.WithContext(withResolvedCredential(r.Context(), resolved)))
	})
}

// signInGrant is what a signed-in person's request may do: writes need the
// server, the request and the person's role to allow them.
func signInGrant(cfg httpConfig, resolved resolvedCredential, readonly bool) grant {
	return grantOf(resolved, httpAllowWrites(cfg.allowWrites, readonly) && !resolved.readOnly)
}

// writePlatformSignInError answers a refused sign-in with a status and a
// sentence the person can act on, and logs one line without any credential.
func writePlatformSignInError(w http.ResponseWriter, r *http.Request, cfg httpConfig, f *oauthFailure) {
	status, body := http.StatusBadGateway, "could not obtain a session key; try again shortly"
	var exchangeErr *platform.ExchangeError
	switch {
	case errors.Is(f, errNoPick), errors.Is(f, errOtherWorkspace):
		status, body = http.StatusForbidden, f.Error()
	case errors.Is(f, oauth.ErrInvalidToken):
		status, body = http.StatusUnauthorized, "the access token was not accepted; sign in again"
	case errors.Is(f, oauth.ErrLiveUnknown):
		status, body = liveUnknown(w)
	case errors.Is(f, oauth.ErrNeedsOpenID):
		status, body = needsOpenID(w, r, publicBaseURL(cfg.publicURL, r)+resourceMetadataPath+secondPath, cfg.platformScopes)
	case errors.As(f, &exchangeErr):
		switch exchangeErr.Status {
		case http.StatusBadRequest, http.StatusUnauthorized, http.StatusForbidden, http.StatusTooManyRequests:
			status, body = exchangeErr.Status, exchangeErr.Error()
		}
	}
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", platformChallenge(cfg, r))
	}

	fields := []string{"stage=" + string(f.stage), fmt.Sprintf("status=%d", status)}
	if f.subject != "" {
		fields = append(fields, "subject="+strconv.Quote(f.subject))
	}
	if f.workspace != "" {
		fields = append(fields, "workspace="+f.workspace)
	}
	var verifyErr *oauth.VerifyError
	if errors.As(f, &verifyErr) {
		fields = append(fields, "reason="+string(verifyErr.Reason))
	}
	if exchangeErr != nil {
		fields = append(fields, fmt.Sprintf("exchange_status=%d", exchangeErr.Status))
	}
	fields = append(fields, "err="+quoteDetail(f.Error()))
	cfg.logf("platform sign-in rejected: %s", strings.Join(fields, " "))

	http.Error(w, body, status)
}

// requestIDHeader names a request in the log lines of its exchanges.
const requestIDHeader = "X-Request-Id"

// withRequestID gives r an id, the caller's when it sent a usable one. It is
// set on the header too, so a tool call of the request reads the same id.
func withRequestID(r *http.Request) *http.Request {
	id := r.Header.Get(requestIDHeader)
	if !usableRequestID(id) {
		id = rand.Text()[:16]
	}
	r = r.WithContext(platform.WithRequestID(r.Context(), id))
	r.Header = r.Header.Clone()
	r.Header.Set(requestIDHeader, id)
	return r
}

func usableRequestID(id string) bool {
	if id == "" || len(id) > 64 {
		return false
	}
	return strings.Trim(id, "-_.0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == ""
}

// renewOnRefusal lets each tool call replace a session key the API refuses
// with 401: the cached key is dropped and the call's own token exchanged
// again, once per call. The token is read from the call's request and never
// kept.
func renewOnRefusal(exchanger *platform.Exchanger, subject, workspace string) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			extra := req.GetExtra()
			if method != "tools/call" || extra == nil || extra.Header == nil {
				return next(ctx, method, req)
			}
			fields := strings.Fields(extra.Header.Get("Authorization"))
			if len(fields) != 2 || !strings.EqualFold(fields[0], "bearer") {
				return next(ctx, method, req)
			}
			token := fields[1]
			ctx = platform.WithRequestID(ctx, extra.Header.Get(requestIDHeader))
			ctx = platform.WithKeyRenewal(ctx, func(ctx context.Context, stale string) (string, error) {
				s, err := exchanger.Renew(ctx, token, subject, workspace, stale)
				if err != nil {
					return "", err
				}
				return s.APIKey, nil
			})
			return next(ctx, method, req)
		}
	}
}
