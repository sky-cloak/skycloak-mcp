package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

// The HTTP transport is stateless: no session lives in memory, so any replica
// serves any request and a rollout drops nothing. Each request brings its own
// credential, and the tools it sees come from that request's grant. Building a
// server registers every tool and infers a JSON schema per tool, so servers
// are cached per grant instead of being built on every call.
const (
	defaultServerCacheSize = 512
	defaultServerCacheTTL  = 30 * time.Minute
)

// grant is everything that decides which tools a server serves.
type grant struct {
	apiKey      string
	allowWrites bool
	scopes      tools.Scopes // nil when the credential's grant is not enumerable
	workspace   tools.Workspace
	// subject and requestedWorkspace are set on the signed-in path only, where
	// the server renews a refused key for that person and workspace.
	subject            string
	requestedWorkspace string
	// project is true for the project side of a broker sign-in on /mcp, which is
	// served the project tools.
	project bool
	// projectKey is set when a broker sign-in holds a session on both sides:
	// apiKey is then the Managed Keycloak key, projectKey the project one, and
	// the server carries the tools of both, each on its own key.
	projectKey string
	// projectReadOnly is true when the project side's role only reads.
	projectReadOnly bool
	// platformWorkspace is what a two-sided session is told about the project
	// side's workspace.
	platformWorkspace tools.PlatformWorkspace
	// managed is set when apiKey is a Managed Keycloak session key, which the
	// server renews when it is refused.
	managed managedSignIn
}

func grantOf(c resolvedCredential, allowWrites bool) grant {
	return grant{
		apiKey: c.apiKey, allowWrites: allowWrites, scopes: c.scopes, workspace: c.workspace, project: c.project,
		projectKey: c.projectKey, projectReadOnly: c.projectReadOnly, platformWorkspace: c.platformWorkspace,
		managed: c.managed,
	}
}

// fingerprint is a digest of the grant, never the credential itself.
func (g grant) fingerprint() string {
	who := sha256.Sum256([]byte(g.subject + "\x00" + g.requestedWorkspace))
	projectKey := sha256.Sum256([]byte(g.projectKey))
	platformWorkspace := sha256.Sum256([]byte(g.platformWorkspace.Instructions() + "\x00" + g.platformWorkspace.Current.Reason))
	managed := sha256.Sum256(fmt.Appendf(nil, "%p\x00%s\x00%s\x00%s", g.managed.exchanger, g.managed.subject, g.managed.requested, g.managed.organization))
	return grantDigest(g.apiKey, g.allowWrites, g.scopes, g.workspace) + "|" + strconv.FormatBool(g.project) +
		"|" + hex.EncodeToString(projectKey[:8]) + "|" + strconv.FormatBool(g.projectReadOnly) + "|" + hex.EncodeToString(who[:8]) + "|" + hex.EncodeToString(platformWorkspace[:8]) +
		"|" + hex.EncodeToString(managed[:8])
}

// surface registers the tools a grant is allowed on a server. One that cannot
// build its client registers nothing: an empty server is safer than one
// serving another surface's tools.
type surface func(server *mcp.Server, g grant)

type cachedServer struct {
	once     sync.Once // builds this entry exactly once, however many callers race for it
	server   *mcp.Server
	lastUsed time.Time // guarded by serverCache.mu
}

// serverCache hands out one server per grant. Servers are never shared across
// credentials: each closes over its own client, so the tenant boundary is
// structural rather than something handlers must respect.
type serverCache struct {
	mu      sync.Mutex
	entries map[string]*cachedServer
	max     int
	ttl     time.Duration
	build   func(grant) *mcp.Server
	now     func() time.Time
}

func newServerCache(maxEntries int, ttl time.Duration, build func(grant) *mcp.Server) *serverCache {
	return &serverCache{
		entries: make(map[string]*cachedServer, maxEntries),
		max:     maxEntries,
		ttl:     ttl,
		build:   build,
		now:     time.Now,
	}
}

// newSurfaceCache caches servers that start from options and carry a surface.
func newSurfaceCache(options func(grant) mcp.ServerOptions, s surface) *serverCache {
	return newServerCache(defaultServerCacheSize, defaultServerCacheTTL, func(g grant) *mcp.Server {
		opts := options(g)
		server := mcp.NewServer(&mcp.Implementation{Name: "skycloak-mcp", Version: version}, &opts)
		s(server, g)
		return server
	})
}

func (c *serverCache) get(g grant) *mcp.Server {
	key := g.fingerprint()

	c.mu.Lock()
	now := c.now()
	entry, ok := c.entries[key]
	if ok && now.Sub(entry.lastUsed) < c.ttl {
		entry.lastUsed = now
	} else {
		c.evictExpiredLocked(now)
		if len(c.entries) >= c.max {
			c.evictOldestLocked()
		}
		entry = &cachedServer{lastUsed: now}
		c.entries[key] = entry
	}
	c.mu.Unlock()

	// Built outside the lock so one slow build does not stall other callers;
	// the Once collapses concurrent misses for one grant into a single build.
	entry.once.Do(func() { entry.server = c.build(g) })
	return entry.server
}

func (c *serverCache) evictExpiredLocked(now time.Time) {
	for k, e := range c.entries {
		if now.Sub(e.lastUsed) >= c.ttl {
			delete(c.entries, k)
		}
	}
}

func (c *serverCache) evictOldestLocked() {
	var oldestKey string
	var oldest time.Time
	for k, e := range c.entries {
		if oldestKey == "" || e.lastUsed.Before(oldest) {
			oldestKey, oldest = k, e.lastUsed
		}
	}
	if oldestKey != "" {
		delete(c.entries, oldestKey)
	}
}

func (c *serverCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.entries)
}

// grantDigest digests a grant. The key is hashed so no credential is kept as a
// map key, and the scope set and workspace are part of it because they decide
// which tools the server carries and what its instructions say.
func grantDigest(apiKey string, allowWrites bool, scopes tools.Scopes, ws tools.Workspace) string {
	sum := sha256.Sum256([]byte(apiKey))
	wsSum := sha256.Sum256([]byte(ws.ID + "\x00" + ws.Name + "\x00" + ws.Reason))
	return hex.EncodeToString(sum[:]) + "|" + strconv.FormatBool(allowWrites) + "|" + scopeKey(scopes) + "|" + hex.EncodeToString(wsSum[:8])
}

func scopeKey(scopes tools.Scopes) string {
	if scopes == nil {
		return "*"
	}
	names := make([]string, 0, len(scopes))
	for s := range scopes {
		names = append(names, s)
	}
	slices.Sort(names)
	return strings.Join(names, " ")
}
