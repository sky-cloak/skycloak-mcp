// Command skycloak-mcp is the official Skycloak Model Context Protocol server.
// It exposes the Skycloak public API as MCP tools so an AI assistant can manage
// a customer's managed-Keycloak environment.
//
// Local stdio authentication uses an OAuth 2.0 device sign-in:
//
//	skycloak-mcp init     sign in once (device flow); stores a workspace-scoped
//	                      API key in the OS keychain
//	skycloak-mcp run      run the MCP server (stdio | http)
//	skycloak-mcp logout   remove the stored key
//
// For stdio, setting SKYCLOAK_API_KEY skips the keychain entirely (for CI /
// headless use). The HTTP transport holds no key of its own: each request
// carries its caller's, as `Authorization: Bearer <key>` or `API-Key: <key>`,
// or presents a realm access token which the server exchanges for a short-lived
// session key. A client with no credential at all is pointed at the OAuth
// metadata and runs the browser flow itself.
// Invoking with server flags but no subcommand behaves like `run`, so existing
// `skycloak-mcp --transport stdio` configurations keep working.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/term"

	"github.com/sky-cloak/skycloak-mcp/internal/apiclient"
	"github.com/sky-cloak/skycloak-mcp/internal/auth"
	"github.com/sky-cloak/skycloak-mcp/internal/platform"
	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	ctx := context.Background()
	args := os.Args[1:]

	if len(args) > 0 {
		switch args[0] {
		case "--version", "-version", "version":
			fmt.Println(version)
			return
		case "init":
			os.Exit(runInit(ctx, args[1:]))
		case "logout":
			os.Exit(runLogout())
		case "run":
			args = args[1:] // fall through to the server with the rest of the flags
		}
	}
	runServer(ctx, args)
}

// runInit performs the interactive device sign-in and stores the minted key.
func runInit(ctx context.Context, args []string) int {
	fs := flag.NewFlagSet("skycloak-mcp init", flag.ExitOnError)
	workspace := fs.String("workspace", "", "workspace ID to scope the key to (auto-detected if omitted)")
	allowWrites := fs.Bool("allow-writes", false, "also request write scopes (for `run --allow-writes`)")
	ttlDays := fs.Int("ttl-days", 90, "lifetime of the minted key in days (0 = no expiry)")
	noBrowser := fs.Bool("no-browser", false, "print the verification URL instead of opening a browser")
	allowCredentials := fs.Bool("allow-credentials", false, "also request the scope that reads cluster Keycloak admin credentials")
	_ = fs.Parse(args)

	cfg := auth.ConfigFromEnv()
	opts := auth.InitOptions{
		WorkspaceID:      *workspace,
		AllowWrites:      *allowWrites,
		AllowCredentials: *allowCredentials,
		TTL:              time.Duration(*ttlDays) * 24 * time.Hour,
		NoBrowser:        *noBrowser,
	}
	if err := auth.Init(ctx, cfg, opts, os.Stderr); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "init failed: %v\n", err)
		return 1
	}
	return 0
}

// runLogout removes the stored credential.
func runLogout() int {
	if err := auth.Logout(auth.ConfigFromEnv()); err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "logout failed: %v\n", err)
		return 1
	}
	_, _ = fmt.Fprintln(os.Stderr, "Signed out; stored key removed.")
	return 0
}

// runServer parses the server flags and serves the chosen transport.
func runServer(ctx context.Context, args []string) {
	fs := flag.NewFlagSet("skycloak-mcp", flag.ExitOnError)
	transport := fs.String("transport", "stdio", "transport: stdio | http")
	httpAddr := fs.String("http-addr", ":8080", "listen address for the http transport")
	allowWrites := fs.Bool("allow-writes", false, "enable mutating tools (requires a write-scoped key)")
	allowCredentials := fs.Bool("allow-credentials", false, "when signing in inline, also request the cluster-credentials scope")
	consoleURL := fs.String("console-url", os.Getenv(envConsoleURL), "address of the console, so preview_look can link to a project's Look tab (env "+envConsoleURL+"; empty gives no link)")
	showVersion := fs.Bool("version", false, "print version and exit")
	_ = fs.Parse(args)

	if *showVersion {
		fmt.Println(version)
		return
	}

	consoleAddr, err := tools.ParseConsoleURL(*consoleURL)
	if err != nil {
		log.Fatalf("console address (--console-url or %s): %v", envConsoleURL, err)
	}

	endpoint := getenv("SKYCLOAK_ENDPOINT", "https://api.skycloak.io")
	apiVersion := defaultAPIVersion()
	userAgent := "skycloak-mcp/" + version

	switch *transport {
	case "stdio":
		// Checked first, so a misconfigured Platform key stops the server before
		// any sign-in prompt.
		platformAPI, err := platformFromEnv(os.Getenv, userAgent)
		if err != nil {
			log.Fatalf("platform config: %v", err)
		}
		cfg := auth.ConfigFromEnv()
		apiKey, err := auth.LoadAPIKey(cfg)
		if errors.Is(err, auth.ErrNoCredential) && term.IsTerminal(int(os.Stdin.Fd())) {
			// A human ran `run` directly with no stored key: sign in inline, then
			// reload. When an MCP client spawns us (stdin is a pipe, not a TTY) we
			// skip this and surface the actionable "run init" error instead, since
			// the browser device flow can't be driven over the protocol pipe.
			if ierr := auth.Init(ctx, cfg, auth.InitOptions{AllowWrites: *allowWrites, AllowCredentials: *allowCredentials, TTL: 90 * 24 * time.Hour}, os.Stderr); ierr != nil {
				log.Fatalf("sign-in failed: %v", ierr)
			}
			apiKey, err = auth.LoadAPIKey(cfg)
		}
		if err != nil {
			// Not fatal. A directory that introspects MCP servers (Glama, and the
			// registries that follow it) builds the image and runs it with no
			// credentials and no keychain, so exiting here means the server is
			// never seen to have any tools at all. Serve the tool list anyway and
			// let the credential be the API's problem: every call then fails with
			// errNoAPIKey, which says exactly what to do about it.
			log.Printf("warning: %v; serving the tool list, but every tool call will fail until a credential is configured", err)
			apiKey = ""
		}
		client := skycloak.New(endpoint, apiKey, apiVersion, skycloak.WithUserAgent(userAgent))
		// Stdio holds one key whose scopes are not enumerable from here, so no
		// filtering: nil scopes register the whole surface.
		server := newMCPServer(client, *allowWrites, nil, tools.Workspace{})
		tools.RegisterPlatform(server, platformAPI, *allowWrites, tools.WithConsoleURL(consoleAddr))
		// A client that has finished with us closes the pipe, which arrives as
		// EOF. That is how a stdio session ends, not a failure, and exiting
		// nonzero on it makes a clean introspection run look like a crash.
		if err := server.Run(ctx, &mcp.StdioTransport{}); err != nil && !errors.Is(err, io.EOF) {
			log.Fatalf("server error: %v", err)
		}
	case "http":
		// The same issuer and dashboard the CLI signs in against. Both have
		// production defaults, so the OAuth path is on unless a deployment
		// deliberately blanks them.
		authCfg := auth.ConfigFromEnv()
		brokerMode, err := brokerModeFromEnv(os.Getenv)
		if err != nil {
			log.Fatalf("http config: %v", err)
		}
		liveTokenCheck, err := boolFromEnv(os.Getenv, envLiveTokenCheck)
		if err != nil {
			log.Fatalf("http config: %v", err)
		}
		trustRealm, err := renamedBoolFromEnv(os.Getenv, envTrustRealmIssuer, envTrustHubIssuer)
		if err != nil {
			log.Fatalf("http config: %v", err)
		}
		advertiseRealm, err := renamedBoolFromEnv(os.Getenv, envAdvertiseRealmIssuer, envAdvertiseHubIssuer)
		if err != nil {
			log.Fatalf("http config: %v", err)
		}
		cfg := httpConfig{
			endpoint:             endpoint,
			apiVersion:           apiVersion,
			userAgent:            userAgent,
			allowWrites:          *allowWrites,
			platformEndpoint:     getenv(platform.EnvEndpoint, platform.DefaultEndpoint),
			issuer:               authCfg.Issuer,
			dashboardURL:         authCfg.DashboardURL,
			publicURL:            os.Getenv("SKYCLOAK_PUBLIC_URL"),
			brokerURL:            os.Getenv("SKYCLOAK_BROKER_URL"),
			brokerMode:           brokerMode,
			trustRealmIssuer:     trustRealm,
			liveTokenCheck:       liveTokenCheck,
			advertiseRealmIssuer: advertiseRealm,
			consoleIssuer:        strings.TrimSpace(os.Getenv(envConsoleIssuer)),
			consoleURL:           consoleAddr,
			platformIssuer:       strings.TrimSpace(os.Getenv(envPlatformIssuer)),
			platformAudience:     strings.TrimSpace(os.Getenv(envPlatformAudience)),
			platformScopes:       strings.Fields(os.Getenv(envPlatformScopes)),
			openAIChallenge:      os.Getenv("OPENAI_APPS_CHALLENGE_TOKEN"),
		}
		if err := cfg.validate(); err != nil {
			log.Fatalf("http config: %v", err)
		}
		srv := newHTTPServer(*httpAddr, newHTTPHandler(cfg))
		ln, err := net.Listen("tcp", *httpAddr)
		if err != nil {
			log.Fatalf("listen %s: %v", *httpAddr, err)
		}
		signalCtx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
		defer stop()
		log.Printf("skycloak-mcp %s listening on %s (streamable HTTP)", version, ln.Addr())
		logStartupConfig(cfg)
		if err := serveWithShutdown(signalCtx, srv, ln); err != nil {
			log.Fatalf("server error: %v", err)
		}
	default:
		log.Fatalf("unknown transport %q (want stdio|http)", *transport)
	}
}

// newMCPServer builds a server for one credential. scopes may be nil, meaning
// the credential's grant is not knowable and every tool is registered.
// ws is the workspace the session acts on, when it is known: it goes into the
// connect instructions and behind skycloak_get_workspace.
func newMCPServer(api tools.API, allowWrites bool, scopes tools.Scopes, ws tools.Workspace) *mcp.Server {
	server := mcp.NewServer(&mcp.Implementation{Name: "skycloak-mcp", Version: version}, managedServerOptions(ws))
	registerManagedTools(server, api, allowWrites, scopes, ws, tools.PlatformWorkspace{})
	return server
}

// managedServerOptions are the options of a Managed Keycloak server.
func managedServerOptions(ws tools.Workspace) *mcp.ServerOptions {
	return &mcp.ServerOptions{
		// Declares the SEP-2640 skills extension; the skills themselves are
		// registered by tools.Register under the session's gating.
		Capabilities: tools.Capabilities(),
		Instructions: ws.Instructions(),
	}
}

// registerManagedTools registers what a Managed Keycloak credential may use.
func registerManagedTools(server *mcp.Server, api tools.API, allowWrites bool, scopes tools.Scopes, ws tools.Workspace, project tools.PlatformWorkspace) {
	tools.Register(server, api, allowWrites, scopes)
	tools.RegisterWorkspaces(server, ws, project)
}

// httpConfig holds what the HTTP transport needs to build a per-caller client.
type httpConfig struct {
	endpoint    string
	apiVersion  string
	userAgent   string
	allowWrites bool

	// platformEndpoint is where callers holding a Platform key are served from.
	// Empty means platform.DefaultEndpoint. It is read from the same setting as
	// on stdio, but no Platform key is: each caller brings its own.
	platformEndpoint string
	// platformIssuer, when set, serves secondPath: a person signs in to this
	// issuer, the broker tenant, and the token is swapped at the exchange for a
	// session key. platformAudience is the aud those tokens carry; empty means
	// the path's own address under publicURL.
	platformIssuer   string
	platformAudience string
	// platformScopes are the scopes the path advertises, from a space separated
	// setting. Empty advertises none.
	platformScopes []string

	// issuer and dashboardURL turn on the OAuth path: callers may present a
	// Keycloak access token instead of a Skycloak API key. Both empty means the
	// server is API-key only and advertises no OAuth metadata at all.
	issuer string
	// brokerURL, when set, replaces issuer as the one authorization server the
	// metadata names and the issuer tokens are verified against; tokens must
	// then be issued for this address and say which side they cover. Empty
	// keeps the sign-in against issuer unchanged.
	brokerURL string
	// brokerMode, with brokerURL set, makes /mcp ask for the sides scope and serve
	// each side of a broker token on its own. Off keeps the sign-in as it is.
	brokerMode bool
	// trustRealmIssuer, with brokerURL set, also accepts tokens of the login
	// realm (issuer), served Managed Keycloak only. Tokens of any other issuer
	// are still refused with 401.
	trustRealmIssuer bool
	// advertiseRealmIssuer, with trustRealmIssuer, makes the metadata name the login
	// realm instead of the broker, while tokens of both are accepted.
	advertiseRealmIssuer bool
	// consoleIssuer, when set, replaces both of the above: it is the one
	// authorization server the metadata names, and tokens must be signed by its
	// key set and issued for this server's address. Tokens from any other
	// issuer are answered with 401. Empty keeps the sign-in unchanged.
	consoleIssuer string
	// consoleURL is the console address, checked at startup. When set, the
	// look preview also links to the project's Look tab. Empty adds no link.
	consoleURL   string
	dashboardURL string
	// exchangeTimeout overrides the limit on one session-key exchange; zero keeps
	// the default. Tests use it.
	exchangeTimeout time.Duration
	// resolveBudget overrides the budget for token verification and the exchange
	// together; zero keeps the default. Tests use it.
	resolveBudget time.Duration
	// liveTokenCheck asks a token's issuer, at most once a minute, that the
	// token is still live before a cached session is served. Off trusts a token
	// until it expires.
	liveTokenCheck bool
	// clock drives the live token check; nil is the real one. Tests set it.
	clock func() time.Time
	// publicURL is the externally reachable base URL of this server, used as the
	// `resource` identifier in RFC 9728 metadata. Empty means derive it from each
	// request, which is what a single-host deployment behind a proxy wants.
	publicURL string
	// openAIChallenge is the token OpenAI's plugin portal issues to prove we
	// control this host. It is served verbatim, as plain text and nothing else,
	// because the portal rejects JSON or more than one token at that path. Empty
	// means the route is not registered at all, which is the right default: an
	// endpoint that exists but answers with nothing is harder to reason about
	// than one that 404s.
	openAIChallenge string

	// logger receives the diagnostic lines this transport writes. Nil is the
	// standard logger, which is what the process uses; a test supplies its own to
	// read back what a rejected request recorded.
	logger *log.Logger
}

// logf writes one diagnostic line. Nothing it is given may be a credential.
func (c httpConfig) logf(format string, args ...any) {
	logger := c.logger
	if logger == nil {
		logger = log.Default()
	}
	logger.Printf(format, args...)
}

// newHTTPHandler serves MCP over streamable HTTP, authenticating every request
// individually.
//
// It runs stateless: no client state is kept between requests. Every request
// carries its own credential and is served the tools of its own grant, so any
// replica serves any request.
func newHTTPHandler(cfg httpConfig) http.Handler {
	bridge := newOAuthBridge(cfg)
	keyTools := cfg.keySurface()
	servers := newSurfaceCache(keyServerOptions, func(server *mcp.Server, g grant) {
		keyTools(server, g)
		if g.managed.exchanger != nil {
			server.AddReceivingMiddleware(renewManagedOnRefusal(g.managed, g.workspace.ID, cfg.logf))
		}
		if (g.project || g.projectKey != "") && bridge != nil && bridge.platformExchanger != nil {
			server.AddReceivingMiddleware(renewOnRefusal(bridge.platformExchanger, g.subject, g.requestedWorkspace))
		}
	})

	handler := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		// The credential was resolved by the wrapper below, which is where a
		// failure can still become a useful status code.
		resolved, ok := resolvedCredentialFrom(r.Context())
		if !ok {
			return nil
		}
		readonly, err := readonlyMode(r)
		if err != nil {
			return nil
		}
		g := grantOf(resolved, httpAllowWrites(cfg.allowWrites, readonly))
		if resolved.hasProject() {
			// A role that only reads sees the read tools, and a refused key is
			// renewed for this person and workspace.
			if resolved.project {
				g.allowWrites = g.allowWrites && !resolved.readOnly
			}
			g.subject = resolved.subject
			g.requestedWorkspace, _ = workspaceParam(r) // validated before the handler runs
			switch {
			case resolved.projectKey != "":
				// The workspace the session was told it acts on: the one named may be
				// the other side's, and the default can change.
				g.requestedWorkspace = resolved.platformWorkspace.Current.ID
			case resolved.workspace.Reason == tools.ReasonPickedAtSignIn:
				g.requestedWorkspace = resolved.workspace.ID
			}
		}
		return servers.get(g)
	}, &mcp.StreamableHTTPOptions{Stateless: true})

	authed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Credential first: an unauthenticated caller gets 401 whatever else is
		// wrong with the request, and learns nothing from how we parse the rest.
		raw, kind := classifyCredential(r)
		if kind == credentialNone {
			// 401 (not 400) so clients can distinguish "authenticate" from
			// "malformed"; the challenge tells them which scheme to use, and where
			// to find the OAuth metadata when this server offers it.
			w.Header().Set("WWW-Authenticate", challengeHeader(cfg, r))
			http.Error(w, errNoCredential.Error(), http.StatusUnauthorized)
			return
		}
		if _, err := readonlyMode(r); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		// A Platform key names its own workspace, so ?workspace= is ignored for it.
		var workspace string
		if kind != credentialPlatformKey {
			ws, err := workspaceParam(r)
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			workspace = ws
		}

		resolved := resolvedCredential{apiKey: raw} // scopes unknown: an API key's grant is not enumerable here
		// With no authorization server there is nothing a bearer could be but a
		// key, whatever it looks like, so an API-key-only deployment behaves
		// exactly as it did before OAuth existed.
		if kind == credentialToken && bridge != nil {
			if bridge.mode {
				// The project exchange logs under this id, as the project sign-in path does.
				r = withRequestID(r)
			}
			var err error
			resolved, err = bridge.resolve(r.Context(), raw, workspace, resourceAudiences(cfg, r))
			if err != nil {
				writeOAuthError(w, r, cfg, err)
				return
			}
		}
		handler.ServeHTTP(w, r.WithContext(withResolvedCredential(r.Context(), resolved)))
	})

	// Probes cannot present a credential, so health lives outside the auth
	// wrapper. Both report the same thing: the process is up. There is no
	// readiness to gate on: the server holds no session state, and a dependency
	// check here would only turn a Skycloak API blip into a self-inflicted outage
	// by failing every replica's probe at once.
	//
	// Only the MCP endpoint is credential-gated, and it is registered as exact
	// patterns rather than a catch-all, so every other path falls through to
	// ServeMux's plain 404. Challenging for a credential everywhere told clients
	// probing `/.well-known/oauth-protected-resource` that this server speaks
	// OAuth, so they attempted Dynamic Client Registration and reported it as
	// rejected rather than asking for the API key we actually want.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", handleHealth)
	mux.HandleFunc("GET /readyz", handleHealth)
	if cfg.oauthEnabled() {
		// Both shapes, because a client that connected to `<origin>/mcp` looks for
		// the document under the path-inserted form.
		mux.Handle(resourceMetadataPath, protectedResourceMetadataHandler(cfg, ""))
		mux.Handle(resourceMetadataPath+"/mcp", protectedResourceMetadataHandler(cfg, "/mcp"))
	}
	if cfg.openAIChallenge != "" {
		mux.HandleFunc("GET /.well-known/openai-apps-challenge", handleOpenAIChallenge(cfg.openAIChallenge))
	}
	if cfg.platformSignInEnabled() {
		signedIn := newPlatformSignInHandler(cfg)
		mux.Handle(resourceMetadataPath+secondPath, platformMetadataHandler(cfg))
		mux.Handle(secondPath, signedIn)
		mux.Handle(secondPath+"/{$}", signedIn)
	}
	mux.Handle("/{$}", authed) // bare origin: what `claude mcp add --transport http` targets
	mux.Handle("/mcp", authed)
	mux.Handle("/mcp/{$}", authed) // trailing slash, which the old catch-all also served
	return mux
}

// handleOpenAIChallenge serves the plugin-directory domain verification token.
// The portal fetches this path and compares the body byte for byte, so it must
// be the bare token: no JSON, no trailing newline, no second token.
func handleOpenAIChallenge(token string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		// A rotated token served from a cache fails verification for as long as
		// the old one lives, and the failure looks like a domain we do not own.
		w.Header().Set("Cache-Control", "no-store")
		_, _ = io.WriteString(w, token)
	}
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"status":"ok"}`))
}

// errNoCredential is returned when a request carries neither supported header.
var errNoCredential = errors.New("missing credential: send `Authorization: Bearer <api-key>` or `API-Key: <api-key>`, or authenticate with OAuth")

// credentialKind distinguishes the two things a bearer can be.
type credentialKind int

const (
	credentialNone credentialKind = iota
	// credentialAPIKey is a Skycloak API key, used upstream as-is.
	credentialAPIKey
	// credentialToken is a realm-issued access token, exchanged for a key.
	credentialToken
	// credentialPlatformKey is a Platform API key, used as-is against the
	// Platform API.
	credentialPlatformKey
)

// apiKeyPrefix is what every Skycloak API key starts with, including the older
// environment-tagged form (`sk_sc_<env>_...`). It is what separates a key from
// an access token on the same header, and it is unambiguous: a JWT is three
// base64url segments and can never begin with it.
const apiKeyPrefix = "sk_sc_"

// classifyCredential extracts the caller's credential and says what it is.
// Bearer is the MCP-standard shape and is preferred; API-Key matches the
// Skycloak REST API and is always a key, never a token.
//
// A Platform key (sk_plt_) is told apart by its prefix. Anything else that is
// not a Platform key is treated as before: an sk_sc_ key is a Managed Keycloak
// key, any other bearer is an access token for the login realm, and the
// API-Key header is a Managed Keycloak key. A credential that is nothing we
// know therefore lands on the Managed Keycloak surface, never the Platform one.
//
// An API key's validity is not checked here: the Skycloak API is the authority,
// and verifying up front would cost a round trip on every request.
func classifyCredential(r *http.Request) (string, credentialKind) {
	if fields := strings.Fields(r.Header.Get("Authorization")); len(fields) == 2 {
		if strings.EqualFold(fields[0], "bearer") {
			if v := strings.TrimSpace(fields[1]); v != "" {
				switch {
				case strings.HasPrefix(v, platform.KeyPrefix):
					return v, credentialPlatformKey
				case strings.HasPrefix(v, apiKeyPrefix):
					return v, credentialAPIKey
				}
				return v, credentialToken
			}
		}
	}
	if key := strings.TrimSpace(r.Header.Get("API-Key")); key != "" {
		if strings.HasPrefix(key, platform.KeyPrefix) {
			return key, credentialPlatformKey
		}
		return key, credentialAPIKey
	}
	return "", credentialNone
}

// platformConfig is the Platform API address with one caller's key.
func (c httpConfig) platformConfig(apiKey string) platform.Config {
	endpoint := c.platformEndpoint
	if endpoint == "" {
		endpoint = platform.DefaultEndpoint
	}
	return platform.Config{Endpoint: endpoint, APIKey: apiKey}
}

// platformSurface registers what a Platform key sees: the Platform tools and
// nothing of Managed Keycloak. Write tools need allowWrites, as elsewhere. The
// client is built from the grant, so each grant's server uses its own key.
func (c httpConfig) platformSurface(opts ...platform.Option) surface {
	return func(server *mcp.Server, g grant) {
		client, err := platform.New(c.platformConfig(g.apiKey), append([]platform.Option{platform.WithUserAgent(c.userAgent)}, opts...)...)
		if err != nil {
			// Unreachable once validate has passed: the endpoint was checked
			// at startup. An empty server is safer than a Managed Keycloak one.
			c.logf("platform client: %v", err)
			return
		}
		tools.RegisterPlatform(server, client, g.allowWrites, tools.WithConsoleURL(c.consoleURL))
	}
}

// projectSurface is what a signed-in session holding only the project product
// gets: its tools, and the workspace they act on.
func (c httpConfig) projectSurface() surface {
	signInTools := c.platformSurface(platform.WithSignIn())
	return func(server *mcp.Server, g grant) {
		signInTools(server, g)
		tools.RegisterWorkspaces(server, tools.Workspace{}, tools.PlatformWorkspace{Current: g.workspace, ManagedUnreachable: g.platformWorkspace.ManagedUnreachable})
	}
}

// keySurface registers the tools for a credential sent to /mcp. The key's own
// prefix picks the surface, so a Platform caller never reaches the Managed
// Keycloak client or the other way round.
func (c httpConfig) keySurface() surface {
	platformTools := c.platformSurface()
	signInTools := c.platformSurface(platform.WithSignIn())
	projectTools := c.projectSurface()
	return func(server *mcp.Server, g grant) {
		if g.projectKey != "" {
			// Both sides of a broker sign-in on one server. Each side's tools are
			// built on that side's own key, so a call can only reach its own side.
			registerManagedTools(server, skycloak.New(c.endpoint, g.apiKey, c.apiVersion, skycloak.WithUserAgent(c.userAgent)), g.allowWrites, g.scopes, g.workspace, g.platformWorkspace)
			projectGrant := g
			projectGrant.apiKey = g.projectKey
			projectGrant.allowWrites = g.allowWrites && !g.projectReadOnly
			signInTools(server, projectGrant)
			return
		}
		if g.project {
			// The project side of a broker sign-in: the same tools as the signed-in
			// path, and never the Managed Keycloak client.
			projectTools(server, g)
			return
		}
		if strings.HasPrefix(g.apiKey, platform.KeyPrefix) {
			platformTools(server, g)
			return
		}
		api := skycloak.New(c.endpoint, g.apiKey, c.apiVersion, skycloak.WithUserAgent(c.userAgent))
		registerManagedTools(server, api, g.allowWrites, g.scopes, g.workspace, g.platformWorkspace)
		tools.RegisterPlatformWorkspaces(server, g.platformWorkspace)
	}
}

// keyServerOptions are what a grant's server starts with: a Platform key
// gets none of the Managed Keycloak instructions or skills.
func keyServerOptions(g grant) mcp.ServerOptions {
	if g.project {
		return projectServerOptions(g)
	}
	if strings.HasPrefix(g.apiKey, platform.KeyPrefix) {
		return mcp.ServerOptions{}
	}
	opts := *managedServerOptions(g.workspace)
	opts.Instructions = g.platformWorkspace.Beside(g.workspace)
	return opts
}

// projectServerOptions are what a signed-in project grant starts with: its
// workspace is named only when it was picked at sign-in, and a Managed Keycloak
// side that did not answer is said.
func projectServerOptions(g grant) mcp.ServerOptions {
	p := tools.PlatformWorkspace{ManagedUnreachable: g.platformWorkspace.ManagedUnreachable}
	if g.workspace.Reason == tools.ReasonPickedAtSignIn {
		p.Current = g.workspace
	}
	return mcp.ServerOptions{Instructions: p.Instructions()}
}

// credentialFromRequest extracts the caller's Skycloak API key.
func credentialFromRequest(r *http.Request) (string, error) {
	value, kind := classifyCredential(r)
	if kind == credentialNone {
		return "", errNoCredential
	}
	return value, nil
}

// workspaceParam returns the workspace the caller asked this request to act on,
// or "" for the caller's only workspace.
//
// The shape is checked here rather than left to the dashboard because this
// value is part of the session-key cache key and a miss costs a round trip to
// the dashboard. Without a check, one caller could spend an unbounded number of
// them by varying the parameter.
func workspaceParam(r *http.Request) (string, error) {
	values := r.URL.Query()["workspace"]
	if len(values) == 0 {
		return "", nil
	}
	raw := strings.TrimSpace(values[len(values)-1])
	if raw == "" {
		return "", nil
	}
	if _, err := uuid.Parse(raw); err != nil {
		return "", fmt.Errorf("invalid workspace query parameter: %q is not a workspace ID", raw)
	}
	return raw, nil
}

// httpAllowWrites returns true if the server is configured to allow writes and
// the request is not in readonly mode.
func httpAllowWrites(serverAllowWrites, readonly bool) bool {
	return serverAllowWrites && !readonly
}

// readonlyMode returns true if the request has a query parameter
// `readonly=true`.
func readonlyMode(r *http.Request) (bool, error) {
	// Go silently drops any query pair containing a semicolon, which would turn
	// `?readonly=true;x=1` into no readonly at all. Refuse rather than fall back
	// to the write-capable default.
	if strings.Contains(r.URL.RawQuery, ";") {
		return false, errors.New("invalid query string: `;` is not a supported separator")
	}
	values, ok := r.URL.Query()["readonly"]
	if !ok {
		return false, nil
	}
	raw := values[len(values)-1]
	switch raw {
	case "true", "false":
		return raw == "true", nil
	default:
		return false, fmt.Errorf("invalid readonly query parameter %q (want true or false)", raw)
	}
}

// platformFromEnv builds the Platform API client when SKYCLOAK_PLATFORM_ENDPOINT
// and SKYCLOAK_PLATFORM_API_KEY are both set, and returns nil when neither is.
// Its errors never contain the key.
func platformFromEnv(getenv func(string) string, userAgent string) (tools.PlatformAPI, error) {
	cfg, enabled, err := platform.ConfigFromEnv(getenv)
	if err != nil || !enabled {
		return nil, err
	}
	client, err := platform.New(cfg, platform.WithUserAgent(userAgent))
	if err != nil {
		return nil, err
	}
	log.Printf("Platform tools enabled against %s", cfg.Endpoint)
	return client, nil
}

// brokerModeFromEnv reads the broker mode setting. Unset is off; a value that
// is not a boolean is an error, so a typo cannot quietly leave the mode off.
func brokerModeFromEnv(get func(string) string) (bool, error) {
	return boolFromEnv(get, envBrokerMode)
}

// renamedBoolFromEnv is boolFromEnv for a setting that has an earlier name,
// which is read only when the current one is unset.
func renamedBoolFromEnv(get func(string) string, name, earlier string) (bool, error) {
	if strings.TrimSpace(get(name)) == "" && strings.TrimSpace(get(earlier)) != "" {
		name = earlier
	}
	return boolFromEnv(get, name)
}

// boolFromEnv reads an on or off setting. Unset is off; a value that is not a
// boolean is an error.
func boolFromEnv(get func(string) string, name string) (bool, error) {
	v := strings.TrimSpace(get(name))
	if v == "" {
		return false, nil
	}
	on, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s=%q is not true or false", name, v)
	}
	return on, nil
}

func getenv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// envAPIVersion overrides the API version the server asks for.
const envAPIVersion = "SKYCLOAK_API_VERSION"

// defaultAPIVersion is the version both transports send: the environment
// override when set, otherwise the version the committed spec declares.
func defaultAPIVersion() string {
	return getenv(envAPIVersion, apiclient.DefaultAPIVersion)
}
