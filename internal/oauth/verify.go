// Package oauth verifies the Keycloak access tokens the hosted HTTP transport
// accepts, and exchanges them for the short-lived Skycloak API key a session
// runs on.
//
// It exists so an MCP client can connect with no credential configured: the
// client discovers the realm from the server's RFC 9728 metadata, runs the
// browser authorization-code flow against it, and presents the resulting access
// token. The server verifies that token here and swaps it, at the dashboard,
// for a workspace-scoped API key.
package oauth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/sync/singleflight"

	"github.com/sky-cloak/skycloak-mcp/internal/grant"
)

// ErrInvalidToken wraps every rejection, so callers can answer 401 without
// matching on message text.
var ErrInvalidToken = errors.New("invalid token")

// VerifyReason names the check a token failed. Every rejection is answered with
// the same 401, so this is what tells an expired token from one signed by
// another realm, or from a key the realm has rotated out.
type VerifyReason string

// Every way a token can be refused, from the shape of the bearer through to the
// claims the realm signed.
const (
	ReasonEmptyToken     VerifyReason = "empty_token"
	ReasonMalformed      VerifyReason = "malformed"
	ReasonBadSignature   VerifyReason = "bad_signature"
	ReasonWrongIssuer    VerifyReason = "wrong_issuer"
	ReasonExpired        VerifyReason = "expired"
	ReasonNotYetValid    VerifyReason = "not_yet_valid"
	ReasonNoKeyID        VerifyReason = "no_key_id"
	ReasonUnknownKeyID   VerifyReason = "unknown_key_id"
	ReasonKeysUnusable   VerifyReason = "signing_keys_unusable"
	ReasonWrongTokenType VerifyReason = "wrong_token_type"
	ReasonNoOpenIDScope  VerifyReason = "no_openid_scope"
	ReasonNoSubject      VerifyReason = "no_subject"
	ReasonNoExpiry       VerifyReason = "no_expiry"
	ReasonNoIssuedAt     VerifyReason = "no_issued_at"
	ReasonWrongAudience  VerifyReason = "wrong_audience"
	ReasonNoSides        VerifyReason = "no_sides"
	ReasonBadWorkspaces  VerifyReason = "bad_workspaces"
	ReasonEnded          VerifyReason = "ended"
	ReasonRejected       VerifyReason = "rejected"
)

// VerifyError is a rejection that carries which check produced it. Detail is
// the underlying message, which never contains the token.
type VerifyError struct {
	Reason VerifyReason
	Detail string
}

func (e *VerifyError) Error() string {
	return fmt.Sprintf("%s (%s): %s", ErrInvalidToken, e.Reason, e.Detail)
}

// Unwrap keeps errors.Is(err, ErrInvalidToken) working for callers that only
// care about the status to answer with.
func (e *VerifyError) Unwrap() error { return ErrInvalidToken }

// Sentinels for the two ways key resolution fails, so a rejection can name them
// rather than being flattened into "unverifiable" by the JWT library.
var (
	errNoKeyID      = errors.New("token header carries no key id")
	errUnknownKeyID = errors.New("unknown signing key id")
)

func rejected(reason VerifyReason, detail string) error {
	return &VerifyError{Reason: reason, Detail: detail}
}

// classify maps a parse failure onto the check that caused it. Key resolution
// is tested first: the library reports both as "unverifiable", which would hide
// a rotated-out key behind an unreachable issuer.
func classify(err error) VerifyReason {
	switch {
	case errors.Is(err, errUnknownKeyID):
		return ReasonUnknownKeyID
	case errors.Is(err, errNoKeyID):
		return ReasonNoKeyID
	case errors.Is(err, jwt.ErrTokenExpired):
		return ReasonExpired
	case errors.Is(err, jwt.ErrTokenNotValidYet):
		return ReasonNotYetValid
	case errors.Is(err, jwt.ErrTokenInvalidIssuer):
		return ReasonWrongIssuer
	case errors.Is(err, jwt.ErrTokenSignatureInvalid):
		return ReasonBadSignature
	case errors.Is(err, jwt.ErrTokenMalformed):
		return ReasonMalformed
	case errors.Is(err, jwt.ErrTokenUnverifiable):
		// The key set itself could not be resolved or the algorithm is one we do
		// not accept: the realm, not the token.
		return ReasonKeysUnusable
	default:
		return ReasonRejected
	}
}

// minRefetchInterval bounds how often the key set may be refetched. A kid sits
// in the unsigned header, so anyone can put anything there; without a floor,
// junk tokens from an unauthenticated caller would turn into a request to
// Keycloak apiece. The floor counts failed attempts too, so an issuer that is
// down does not become an amplifier.
const minRefetchInterval = 30 * time.Second

// maxKeySetAge is how long a fetched key set is trusted before it is refreshed,
// even for a key id already in it. Without it, a key withdrawn from the realm
// (rotated out, or revoked after a compromise) would keep verifying tokens
// until this process restarted, because a known kid never triggers a refetch.
const maxKeySetAge = 10 * time.Minute

// minRSAModulusBits is the smallest signing key accepted from the realm's JWKS.
const minRSAModulusBits = 2048

// verifyLeeway is how far the clocks of this server and the issuer may differ.
const verifyLeeway = 30 * time.Second

// discoveryTimeout bounds the calls to the realm. They sit in the request path,
// so a hanging Keycloak must not hold the caller open.
const discoveryTimeout = 3 * time.Second

// Claims is what the server needs from a verified token: who the caller is.
// Expiry is enforced during verification rather than returned, because every
// request is verified afresh, so there is nothing downstream to age.
type Claims struct {
	// Subject is the Keycloak user id (`sub`). It keys the session-key cache.
	Subject string
	// Sides is what the broker's `sides` claim says the sign-in covers. Only
	// VerifyBroker sets it.
	Sides []string
	// Organization is the console token's `mk_org` claim: the Managed Keycloak
	// organization the sign-in covers, empty when the claim is absent. Only
	// VerifyConsole sets it.
	Organization string
	// WorkspaceID is the console token's `workspace_id` claim, empty when no
	// Platform workspace was picked. Only VerifyConsole sets it.
	WorkspaceID string
	// Scope is the console token's `scope` claim. Only VerifyConsole sets it.
	Scope string
	// Workspaces is the `workspaces` claim: the workspace picked at sign-in for
	// each side. Nil when the token has none; when set, the connection is limited
	// to these. Only VerifyBroker and VerifyAudience set it; the others refuse a
	// token that carries it.
	Workspaces map[string]string
}

// Verifier validates realm-issued access tokens against the realm's published
// signing keys.
//
// The audience is deliberately not checked. The realm allows anonymous Dynamic
// Client Registration, which is what lets an MCP client authenticate with no
// pre-provisioned client id, and every client registered that way ends up with
// the same audience. Requiring it would filter nothing while reading like a
// control. Issuer, expiry and signature are what actually bind a token to this
// realm, and those are enforced.
type Verifier struct {
	issuer string
	hc     *http.Client
	// anySlash is set by IgnoreTrailingSlash.
	anySlash bool

	mu      sync.Mutex
	jwksURI string
	// userinfo is the userinfo endpoint the same metadata names, unchecked and
	// empty when there is none. See userinfoAddress.
	userinfo string
	// metadataRead is when the metadata was last read, or began to be.
	metadataRead time.Time
	keys         map[string]*rsa.PublicKey
	// lastAttempt covers failures too, so an unreachable issuer cannot be used
	// to drive one outbound request per inbound request.
	lastAttempt time.Time
	lastSuccess time.Time
	// group collapses concurrent refetches. Without it, a burst of requests
	// carrying the same unknown kid would each open its own fetch.
	group singleflight.Group
	// clock is overridable so tests can drive the refetch floor.
	clock func() time.Time
}

// NewVerifier returns a Verifier for the given OIDC issuer. hc may be nil.
func NewVerifier(issuer string, hc *http.Client) *Verifier {
	if hc == nil {
		hc = &http.Client{Timeout: discoveryTimeout}
	}
	return &Verifier{
		issuer: strings.TrimRight(issuer, "/"),
		hc:     hc,
		keys:   map[string]*rsa.PublicKey{},
		clock:  time.Now,
	}
}

// IgnoreTrailingSlash makes Verify accept a token that names the issuer with or
// without a trailing slash. Call it before the Verifier is used.
func (v *Verifier) IgnoreTrailingSlash() { v.anySlash = true }

// expectedIssuer is the issuer Verify requires raw to name. The name is read
// before the signature is checked, so it is taken only when it differs from the
// configured issuer by trailing slashes and nothing else.
func (v *Verifier) expectedIssuer(raw string) string {
	if !v.anySlash {
		return v.issuer
	}
	var claims jwt.RegisteredClaims
	if _, _, err := jwt.NewParser().ParseUnverified(raw, &claims); err != nil || strings.TrimRight(claims.Issuer, "/") != v.issuer {
		return v.issuer
	}
	return claims.Issuer
}

// Verify checks a raw access token and returns its claims.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Claims, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, rejected(ReasonEmptyToken, "empty bearer token")
	}

	var claims realmClaims
	_, err := jwt.ParseWithClaims(raw, &claims,
		func(t *jwt.Token) (any, error) { return v.keyFor(ctx, t) },
		parserOptions(v.expectedIssuer(raw))...,
	)
	if err != nil {
		// The token itself never appears in the message: it is a live credential,
		// and this error is returned to the caller and may be logged.
		return nil, rejected(classify(err), err.Error())
	}
	if claims.Subject == "" {
		return nil, rejected(ReasonNoSubject, "token carries no subject")
	}
	if claims.ExpiresAt == nil {
		return nil, rejected(ReasonNoExpiry, "token carries no expiry")
	}
	if err := checkAccessGrant(claims.Type, claims.Scope, true); err != nil {
		return nil, err
	}
	if err := checkNeverPicked(claims.Workspaces); err != nil {
		return nil, err
	}
	return &Claims{Subject: claims.Subject}, nil
}

// checkAccessGrant refuses a token that is not an access token or was granted
// without openid. Realm and broker tokens share it.
func checkAccessGrant(typ string, scope *string, requireOpenID bool) error {
	// The realm signs more than access tokens, and they share an issuer and a
	// signing key. An ID token in particular is handed to browser front-ends and
	// handled far more loosely, so accepting one would let anything that can read
	// a user's ID token act as them here. Keycloak labels the kind in `typ`; a
	// token that declares a kind other than Bearer is not an access token.
	//
	// A token with no `typ` at all is allowed through rather than refused: the
	// claim is not part of the OAuth core, and refusing on its absence would put
	// the whole sign-in at the mercy of a realm setting. Issuer, expiry and
	// signature still bind it.
	if typ != "" && !strings.EqualFold(typ, "Bearer") {
		return rejected(ReasonWrongTokenType, fmt.Sprintf("%q is not an access token", typ))
	}
	// A token granted without `openid` is one Keycloak's userinfo endpoint will
	// refuse, so the exchange that follows cannot succeed. Refusing it here makes
	// that a 401 carrying the challenge, which is what sends the client back
	// through authorization asking for the right scopes; letting it through
	// produces a 403 with nothing to act on, and a client holding a refresh token
	// from a grant made before the scopes were advertised would stay stuck on it
	// until its SSO session lapsed.
	//
	// Absence of the claim is allowed, for the same reason `typ` is: it is not
	// part of the OAuth core, and no sign-in should hinge on a realm setting.
	if requireOpenID && scope != nil && !slices.Contains(strings.Fields(*scope), "openid") {
		return rejected(ReasonNoOpenIDScope, "token was granted without the openid scope")
	}
	return nil
}

// parserOptions is every check the token itself must pass, independent of which
// key verifies it. It is a function rather than inline so a test can exercise
// the algorithm pin on its own: through Verify the pin is masked, because
// keyFor hands back an *rsa.PublicKey and the library rejects an HS256 or
// unsigned token on the key type before the pin is ever consulted.
func parserOptions(issuer string) []jwt.ParserOption {
	return []jwt.ParserOption{
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512"}),
		jwt.WithIssuer(issuer),
		jwt.WithExpirationRequired(),
		jwt.WithLeeway(verifyLeeway),
	}
}

// realmClaims is the registered set plus Keycloak's `typ`, which says what kind
// of token this is (Bearer, ID, Refresh, Offline).
type realmClaims struct {
	jwt.RegisteredClaims
	Type string `json:"typ"`
	// Scope is a pointer so an absent claim is distinguishable from an empty
	// grant. The two mean different things here: one is a realm that does not
	// emit the claim, the other is a token that was granted nothing.
	Scope *string `json:"scope"`
	// Workspaces is read only to be refused: see checkNeverPicked.
	Workspaces json.RawMessage `json:"workspaces"`
}

// keyFor resolves the signing key for a token.
//
// It refetches the key set when the key id is unknown, and also when the set
// has aged past maxKeySetAge, so a key the realm has withdrawn stops verifying
// tokens rather than living on in this cache. Both are rate limited.
func (v *Verifier) keyFor(ctx context.Context, t *jwt.Token) (*rsa.PublicKey, error) {
	kid, _ := t.Header["kid"].(string)
	if kid == "" {
		return nil, errNoKeyID
	}

	v.mu.Lock()
	key, known := v.keys[kid]
	fresh := v.clock().Sub(v.lastSuccess) < maxKeySetAge
	v.mu.Unlock()
	if known && fresh {
		return key, nil
	}

	// Either the key id is new to us or the set has aged out. refetch is both
	// rate limited and coalesced, so calling it here is cheap even under a flood
	// of junk key ids, and a caller that arrives mid-fetch waits for that fetch
	// rather than deciding on the empty map it read a moment earlier.
	err := v.refetch(ctx)

	v.mu.Lock()
	key, known = v.keys[kid]
	v.mu.Unlock()
	if known {
		// Either the refresh confirmed the key, or it did not happen and we still
		// hold it. Serving a slightly stale key beats rejecting every caller
		// because the realm is briefly unreachable.
		return key, nil
	}
	if err != nil {
		return nil, err
	}
	return nil, fmt.Errorf("%w %q", errUnknownKeyID, kid)
}

// refetch reloads the realm's key set, discovering the JWKS URI first if it is
// not known yet. Concurrent callers share one fetch, and a fetch that happened
// very recently is not repeated.
func (v *Verifier) refetch(ctx context.Context) error {
	_, err, _ := v.group.Do("jwks", func() (any, error) {
		v.mu.Lock()
		// The floor lives inside the flight so it is evaluated once per fetch,
		// and is recorded before the attempt: a fetch that fails or hangs still
		// holds off the next caller, which is what stops an unreachable issuer
		// turning every inbound request into an outbound one.
		if v.clock().Sub(v.lastAttempt) < minRefetchInterval {
			v.mu.Unlock()
			return nil, nil
		}
		uri := v.jwksURI
		v.lastAttempt = v.clock()
		v.mu.Unlock()

		// Detached from the initiating request: the result serves every caller
		// waiting on this flight. discoveryTimeout still bounds it.
		fetchCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discoveryTimeout)
		defer cancel()

		if uri == "" {
			found, userinfo, err := v.discover(fetchCtx)
			if err != nil {
				return nil, err
			}
			uri = found
			v.mu.Lock()
			v.nameUserinfo(userinfo)
			v.metadataRead = v.clock()
			v.mu.Unlock()
		}

		keys, err := fetchJWKS(fetchCtx, v.hc, uri)
		if err != nil {
			return nil, err
		}

		v.mu.Lock()
		v.jwksURI = uri
		v.keys = keys
		v.lastSuccess = v.clock()
		v.mu.Unlock()
		return nil, nil
	})
	return err
}

// discoveryURLs lists where the issuer may publish its metadata: the OIDC
// document first, then the RFC 8414 authorization server document, which is
// all an issuer that is not an OpenID provider serves. RFC 8414 puts the
// well-known segment between the host and the issuer's path, so that form is
// tried before the one appended to the issuer.
func discoveryURLs(issuer string) []string {
	const rfc8414 = "/.well-known/oauth-authorization-server"
	urls := []string{issuer + "/.well-known/openid-configuration"}
	if u, err := url.Parse(issuer); err == nil && u.Host != "" {
		if path := strings.TrimRight(u.Path, "/"); path != "" {
			inserted := *u
			inserted.Path = rfc8414 + path
			inserted.RawPath = ""
			urls = append(urls, inserted.String())
		}
	}
	return append(urls, issuer+rfc8414)
}

// userinfoEndpoint is the userinfo endpoint the issuer's metadata names, empty
// when it names none, and an error when a token must not be sent there. The
// metadata was read to verify a token. While that gave no usable endpoint, or the
// endpoint is silent, it is read again, once per LiveCheckInterval and for at most
// timeout: the document that names one may just have failed to load, or the issuer
// may have put it right. Calls that come during such a read go on without it.
func (v *Verifier) userinfoEndpoint(ctx context.Context, now time.Time, timeout time.Duration, silent bool) (string, error) {
	v.mu.Lock()
	address, err := userinfoAddress(v.issuer, v.userinfo)
	due := (address == "" || silent) && now.Sub(v.metadataRead) >= LiveCheckInterval
	if due {
		v.metadataRead = now
	}
	v.mu.Unlock()
	if !due {
		return address, err
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), timeout)
	defer cancel()
	_, found, readErr := v.discover(ctx)
	if readErr != nil {
		return address, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	v.nameUserinfo(found)
	return userinfoAddress(v.issuer, v.userinfo)
}

// nameUserinfo takes the userinfo endpoint a document names. An issuer in trouble
// may serve one that names none, or one a token must not be sent to: neither
// replaces an endpoint that is good. v.mu is held.
func (v *Verifier) nameUserinfo(found string) {
	if found == "" {
		return
	}
	if _, err := userinfoAddress(v.issuer, found); err != nil {
		if known, _ := userinfoAddress(v.issuer, v.userinfo); known != "" {
			return
		}
	}
	v.userinfo = found
}

// discover reads the issuer's metadata from the first location that answers
// with a jwks_uri, and returns that and the userinfo endpoint, if any. When
// none does, the error names every location tried and why it was refused.
func (v *Verifier) discover(ctx context.Context) (jwksURI, userinfo string, err error) {
	var errs []error
	for _, u := range discoveryURLs(v.issuer) {
		var doc struct {
			Issuer  string `json:"issuer"`
			JWKSURI string `json:"jwks_uri"`
			// Any type, so a malformed value cannot fail the key lookup.
			Userinfo any `json:"userinfo_endpoint"`
		}
		err := getJSON(ctx, v.hc, u, &doc)
		if err == nil {
			err = checkMetadata(v.issuer, doc.Issuer, doc.JWKSURI)
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", u, err))
			continue
		}
		if doc.Userinfo != nil {
			userinfo = fmt.Sprint(doc.Userinfo)
		}
		return doc.JWKSURI, userinfo, nil
	}
	return "", "", fmt.Errorf("discover issuer metadata: %w", errors.Join(errs...))
}

// jwk is the subset of a JSON Web Key we need. Only RSA keys are supported:
// Keycloak realms sign with RS256 by default, and an unsupported key type is
// skipped rather than failing the whole set, so one exotic key cannot lock out
// tokens signed by the usable ones.
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func fetchJWKS(ctx context.Context, hc *http.Client, uri string) (map[string]*rsa.PublicKey, error) {
	var set struct {
		Keys []jwk `json:"keys"`
	}
	if err := getJSON(ctx, hc, uri, &set); err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	keys := make(map[string]*rsa.PublicKey, len(set.Keys))
	for _, k := range set.Keys {
		if k.Kty != "RSA" || k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		pub, err := k.rsaPublicKey()
		if err != nil {
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks contains no usable RSA signing key")
	}
	return keys, nil
}

func (k jwk) rsaPublicKey() (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.DecodeString(k.N)
	if err != nil {
		return nil, err
	}
	e, err := base64.RawURLEncoding.DecodeString(k.E)
	if err != nil {
		return nil, err
	}
	exp := new(big.Int).SetBytes(e)
	if !exp.IsInt64() || exp.Int64() > 1<<31-1 || exp.Int64() < 3 {
		return nil, errors.New("implausible RSA exponent")
	}
	modulus := new(big.Int).SetBytes(n)
	// A short modulus is forgeable. The issuer is trusted configuration, but a
	// single weak key in an otherwise good set would quietly become a way to
	// mint tokens this server accepts.
	if modulus.BitLen() < minRSAModulusBits {
		return nil, errors.New("RSA modulus below the minimum size")
	}
	return &rsa.PublicKey{N: modulus, E: int(exp.Int64())}, nil
}

func getJSON(ctx context.Context, hc *http.Client, url string, into any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: status %d", url, resp.StatusCode)
	}
	// Cap the body: this is a network peer, and a key set is small.
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(into)
}

// Sides a broker token can name. They are the broker's values and the server
// only reads them: which side a person has is decided by the broker.
const (
	SideManagedKeycloak = grant.SideManagedKeycloak
	SidePlatform        = grant.SidePlatform
)

// HasSide reports whether the sign-in covers the named side.
func (c *Claims) HasSide(side string) bool { return slices.Contains(c.Sides, side) }

// brokerClaims is the registered set plus the broker's `sides` claim. Sides is
// a pointer so a token that never carried the claim is told apart from one for
// a person who has no side.
type brokerClaims struct {
	jwt.RegisteredClaims
	Sides *[]string `json:"sides"`
	Type  string    `json:"typ"`
	Scope *string   `json:"scope"`
	// Organization and WorkspaceID are the console issuer's claims.
	Organization string `json:"mk_org"`
	WorkspaceID  string `json:"workspace_id"`
	// Workspaces is raw so a claim that is present but wrong is told apart from
	// one that is absent.
	Workspaces json.RawMessage `json:"workspaces"`
}

// VerifyBroker checks an access token issued by the Platform's broker for this
// server.
//
// Unlike a realm token, the audience is enforced: the broker issues the token
// for the hosted address, so a token minted for any other resource is refused
// even when it is correctly signed. audiences lists the resource identifiers
// this server answers as (the bare address and its MCP path). The token must
// also carry the `sides` claim, which the server reads and never decides: a
// token without it did not come through the broker's rules.
func (v *Verifier) VerifyBroker(ctx context.Context, raw string, audiences []string) (*Claims, error) {
	claims, err := v.verifyIssuedFor(ctx, raw, audiences, true)
	if err != nil {
		return nil, err
	}
	if claims.Sides == nil {
		return nil, rejected(ReasonNoSides, "token carries no sides claim")
	}
	if err := checkSubjectAndExpiry(claims); err != nil {
		return nil, err
	}
	picks, err := pickedWorkspaces(claims.Workspaces)
	if err != nil {
		return nil, err
	}
	return &Claims{Subject: claims.Subject, Sides: *claims.Sides, Workspaces: picks}, nil
}

// VerifyAudience checks an access token of the issuer that must have been
// issued for one of audiences: signature against the issuer's keys, issuer,
// audience and expiry, plus the token kind and grant. It asks the issuer
// nothing else, so a token is accepted or refused offline once the keys are
// held.
func (v *Verifier) VerifyAudience(ctx context.Context, raw string, audiences []string) (*Claims, error) {
	claims, err := v.verifyIssuedFor(ctx, raw, audiences, false)
	if err != nil {
		return nil, err
	}
	if err := checkSubjectAndExpiry(claims); err != nil {
		return nil, err
	}
	picks, err := pickedWorkspaces(claims.Workspaces)
	if err != nil {
		return nil, err
	}
	return &Claims{Subject: claims.Subject, Workspaces: picks}, nil
}

// pickedWorkspaces reads the `workspaces` claim: nil when absent, otherwise an
// object naming a workspace ID per side.
func pickedWorkspaces(raw json.RawMessage) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	bad := rejected(ReasonBadWorkspaces, "the workspaces claim is not an object of workspace IDs")
	var picks map[string]string
	if json.Unmarshal(raw, &picks) != nil || picks == nil {
		return nil, bad
	}
	for side, id := range picks {
		parsed, err := uuid.Parse(id)
		if err != nil {
			return nil, bad
		}
		picks[side] = parsed.String()
	}
	return picks, nil
}

// checkNeverPicked refuses the `workspaces` claim from a sign-in where no
// workspace is picked. Ignoring it would serve more than the token says.
func checkNeverPicked(raw json.RawMessage) error {
	if len(raw) > 0 {
		return rejected(ReasonBadWorkspaces, "this sign-in does not take a workspaces claim")
	}
	return nil
}

// consoleKeyIDPrefix starts the key id of every console key that signs MCP
// access tokens.
const consoleKeyIDPrefix = "mcp-"

// VerifyConsole checks an access token of the console issuer for this server.
// It holds the token to what VerifyAudience does and more: RS256 only, a key id
// that starts with "mcp-" and is in the issuer's published key set, and an issued-at time that is
// present and not in the future. The claims the console puts in the token
// (`mk_org`, `workspace_id`, `scope`) are returned for the caller to act on.
func (v *Verifier) VerifyConsole(ctx context.Context, raw string, audiences []string) (*Claims, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, rejected(ReasonEmptyToken, "empty bearer token")
	}
	var claims brokerClaims
	// The later pin replaces the wider one in parserOptions.
	opts := append(parserOptions(v.issuer),
		jwt.WithValidMethods([]string{"RS256"}),
		jwt.WithIssuedAt(),
	)
	_, err := jwt.ParseWithClaims(raw, &claims,
		func(t *jwt.Token) (any, error) {
			// The console publishes more than one signing key. Only the ones it
			// names with the MCP prefix sign access tokens for this server.
			if kid, _ := t.Header["kid"].(string); kid != "" && !strings.HasPrefix(kid, consoleKeyIDPrefix) {
				return nil, fmt.Errorf("%w %q", errUnknownKeyID, kid)
			}
			return v.keyFor(ctx, t)
		},
		opts...,
	)
	if err != nil {
		return nil, rejected(classify(err), err.Error())
	}
	if !slices.ContainsFunc(claims.Audience, func(a string) bool {
		return slices.Contains(audiences, strings.TrimRight(a, "/"))
	}) {
		return nil, rejected(ReasonWrongAudience, "token was not issued for this server")
	}
	if err := checkAccessGrant(claims.Type, claims.Scope, false); err != nil {
		return nil, err
	}
	if err := checkSubjectAndExpiry(&claims); err != nil {
		return nil, err
	}
	if claims.IssuedAt == nil {
		return nil, rejected(ReasonNoIssuedAt, "token carries no issued-at time")
	}
	if err := checkNeverPicked(claims.Workspaces); err != nil {
		return nil, err
	}
	out := &Claims{Subject: claims.Subject, Organization: claims.Organization, WorkspaceID: claims.WorkspaceID}
	if claims.Scope != nil {
		out.Scope = *claims.Scope
	}
	return out, nil
}

// verifyIssuedFor runs the checks VerifyBroker and VerifyAudience share. Only a
// broker token must carry openid; an issuer that is not an OpenID provider
// grants its own scopes.
func (v *Verifier) verifyIssuedFor(ctx context.Context, raw string, audiences []string, requireOpenID bool) (*brokerClaims, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, rejected(ReasonEmptyToken, "empty bearer token")
	}
	var claims brokerClaims
	_, err := jwt.ParseWithClaims(raw, &claims,
		func(t *jwt.Token) (any, error) { return v.keyFor(ctx, t) },
		parserOptions(v.issuer)...,
	)
	if err != nil {
		// The token itself never appears in the message.
		return nil, rejected(classify(err), err.Error())
	}
	if !slices.ContainsFunc(claims.Audience, func(a string) bool {
		return slices.Contains(audiences, strings.TrimRight(a, "/"))
	}) {
		return nil, rejected(ReasonWrongAudience, "token was not issued for this server")
	}
	if err := checkAccessGrant(claims.Type, claims.Scope, requireOpenID); err != nil {
		return nil, err
	}
	return &claims, nil
}

func checkSubjectAndExpiry(claims *brokerClaims) error {
	if claims.Subject == "" {
		return rejected(ReasonNoSubject, "token carries no subject")
	}
	if claims.ExpiresAt == nil {
		return rejected(ReasonNoExpiry, "token carries no expiry")
	}
	return nil
}

// checkMetadata refuses metadata that does not belong to the configured
// issuer. RFC 8414 requires the document's issuer to equal the issuer it was
// fetched for, and the key set it points to must travel over https; plain http
// is accepted only for a loopback host.
func checkMetadata(want, issuer, jwksURI string) error {
	if jwksURI == "" {
		return errors.New("issuer metadata declares no jwks_uri")
	}
	if strings.TrimRight(issuer, "/") != want {
		return errors.New("issuer metadata names a different issuer")
	}
	u, err := url.Parse(jwksURI)
	if err != nil || u.Host == "" {
		return errors.New("issuer metadata has an invalid jwks_uri")
	}
	if u.Scheme == "https" {
		return nil
	}
	if u.Scheme == "http" && isLoopback(u.Hostname()) {
		return nil
	}
	return errors.New("issuer metadata jwks_uri is not https")
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
