package main

import (
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

// counting build function: returns a distinct server per call so tests can tell
// a cache hit from a rebuild by identity.
func countingBuilder(calls *int) func(grant) *mcp.Server {
	return func(grant) *mcp.Server {
		*calls++
		return mcp.NewServer(&mcp.Implementation{Name: "t", Version: "t"}, nil)
	}
}

func TestServerCacheReusesServerForSameCredential(t *testing.T) {
	calls := 0
	c := newServerCache(8, time.Minute, countingBuilder(&calls))

	first := c.get(grant{apiKey: "sk_sc_a", allowWrites: false})
	second := c.get(grant{apiKey: "sk_sc_a", allowWrites: false})

	if first != second {
		t.Fatal("same credential produced different servers; the cache is not hitting")
	}
	if calls != 1 {
		t.Fatalf("build called %d times, want 1", calls)
	}
}

func TestServerCacheSeparatesCredentialsAndWriteMode(t *testing.T) {
	calls := 0
	c := newServerCache(8, time.Minute, countingBuilder(&calls))

	// Different credentials must never share a server: that is the tenant
	// boundary. Same credential at different write modes must not share either,
	// or a read-only session would be handed the write-enabled tool set.
	a := c.get(grant{apiKey: "sk_sc_a", allowWrites: false})
	b := c.get(grant{apiKey: "sk_sc_b", allowWrites: false})
	aWrite := c.get(grant{apiKey: "sk_sc_a", allowWrites: true})

	if a == b {
		t.Fatal("different credentials shared a server")
	}
	if a == aWrite {
		t.Fatal("read-only and write-enabled sessions shared a server")
	}
	if calls != 3 {
		t.Fatalf("build called %d times, want 3", calls)
	}
}

// Two callers can hold the same key at different grants only in theory, but the
// cached server carries a tool set, so the scopes it was built for are part of
// its identity. Sharing across them would hand one caller the other's surface.
func TestServerCacheSeparatesScopeSets(t *testing.T) {
	calls := 0
	c := newServerCache(8, time.Minute, countingBuilder(&calls))

	unknown := c.get(grant{apiKey: "sk_sc_a", allowWrites: true})
	readOnly := c.get(grant{apiKey: "sk_sc_a", allowWrites: true, scopes: tools.NewScopes([]string{"clusters:read"})})
	sameReadOnly := c.get(grant{apiKey: "sk_sc_a", allowWrites: true, scopes: tools.NewScopes([]string{"clusters:read"})})
	readWrite := c.get(grant{apiKey: "sk_sc_a", allowWrites: true, scopes: tools.NewScopes([]string{"clusters:read", "clusters:write"})})

	if unknown == readOnly || readOnly == readWrite {
		t.Fatal("servers built for different scope sets were shared")
	}
	if readOnly != sameReadOnly {
		t.Fatal("the same scope set rebuilt the server; the cache key is unstable")
	}
	if calls != 3 {
		t.Fatalf("build called %d times, want 3", calls)
	}
}

func TestServerCacheEvictsLeastRecentlyUsedBeyondMax(t *testing.T) {
	calls := 0
	clock := time.Unix(0, 0)
	c := newServerCache(2, time.Minute, countingBuilder(&calls))
	c.now = func() time.Time { return clock }

	c.get(grant{apiKey: "a", allowWrites: false})
	clock = clock.Add(time.Second)
	c.get(grant{apiKey: "b", allowWrites: false})
	clock = clock.Add(time.Second)
	c.get(grant{apiKey: "a", allowWrites: false}) // refresh a, making b the least recently used
	clock = clock.Add(time.Second)
	c.get(grant{apiKey: "c", allowWrites: false}) // exceeds max -> evicts b

	if got := c.len(); got != 2 {
		t.Fatalf("cache holds %d entries, want 2", got)
	}
	callsBefore := calls
	c.get(grant{apiKey: "a", allowWrites: false})
	if calls != callsBefore {
		t.Fatal("`a` was evicted; least-recently-used should have been `b`")
	}
	c.get(grant{apiKey: "b", allowWrites: false})
	if calls != callsBefore+1 {
		t.Fatal("`b` was not evicted")
	}
}

func TestServerCacheRebuildsAfterIdleTTL(t *testing.T) {
	calls := 0
	clock := time.Unix(0, 0)
	c := newServerCache(8, 30*time.Minute, countingBuilder(&calls))
	c.now = func() time.Time { return clock }

	first := c.get(grant{apiKey: "a", allowWrites: false})
	clock = clock.Add(31 * time.Minute)
	second := c.get(grant{apiKey: "a", allowWrites: false})

	if first == second {
		t.Fatal("expired entry was reused")
	}
	if calls != 2 {
		t.Fatalf("build called %d times, want 2", calls)
	}
}

// The cache is keyed by a digest so a heap dump or a map walk never reveals a
// customer's API key.
func TestServerCacheDoesNotStoreRawCredential(t *testing.T) {
	c := newServerCache(8, time.Minute, countingBuilder(new(int)))
	const secret = "sk_sc_super_secret_value"
	c.get(grant{apiKey: secret, allowWrites: false})

	for k := range c.entries {
		if strings.Contains(k, secret) {
			t.Fatalf("cache key %q contains the raw credential", k)
		}
	}
}

// Building a server is slow. If it happens under the cache's lock, one build
// stalls every other caller, so a flood of unknown credentials serializes the
// whole server. Concurrent misses for distinct keys must proceed in parallel.
func TestServerCacheBuildsConcurrentlyAcrossKeys(t *testing.T) {
	const keys = 8
	var building sync.WaitGroup
	building.Add(keys)
	release := make(chan struct{})

	c := newServerCache(64, time.Minute, func(grant) *mcp.Server {
		building.Done() // announce arrival
		<-release       // hold until every builder has arrived
		return mcp.NewServer(&mcp.Implementation{Name: "t", Version: "t"}, nil)
	})

	var wg sync.WaitGroup
	for i := 0; i < keys; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c.get(grant{apiKey: fmt.Sprintf("key-%d", i), allowWrites: false})
		}(i)
	}

	done := make(chan struct{})
	go func() { building.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		close(release)
		t.Fatal("builds are serialized: not all builders started concurrently")
	}
	close(release)
	wg.Wait()
}

// Concurrent misses for the SAME credential must build once, not once per
// caller, or a burst of new sessions multiplies the cost.
func TestServerCacheBuildsOncePerKeyUnderConcurrency(t *testing.T) {
	var calls atomic.Int32
	c := newServerCache(64, time.Minute, func(grant) *mcp.Server {
		calls.Add(1)
		time.Sleep(20 * time.Millisecond)
		return mcp.NewServer(&mcp.Implementation{Name: "t", Version: "t"}, nil)
	})

	var wg sync.WaitGroup
	servers := make([]*mcp.Server, 16)
	for i := range servers {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			servers[i] = c.get(grant{apiKey: "same-key", allowWrites: false})
		}(i)
	}
	wg.Wait()

	if got := calls.Load(); got != 1 {
		t.Fatalf("build called %d times for one credential, want 1", got)
	}
	for i, s := range servers {
		if s != servers[0] || s == nil {
			t.Fatalf("caller %d got a different (or nil) server", i)
		}
	}
}

// The workspace is written into a server's instructions, so a changed one must
// not be answered with the server built for the old.
func TestServerCacheSeparatesWorkspaces(t *testing.T) {
	var calls int
	c := newServerCache(64, time.Minute, countingBuilder(&calls))
	a := c.get(grant{apiKey: "sk_sc_a", allowWrites: false, workspace: tools.Workspace{ID: "w1", Name: "One", Reason: "owned"}})
	b := c.get(grant{apiKey: "sk_sc_a", allowWrites: false, workspace: tools.Workspace{ID: "w1", Name: "Renamed", Reason: "owned"}})
	again := c.get(grant{apiKey: "sk_sc_a", allowWrites: false, workspace: tools.Workspace{ID: "w1", Name: "One", Reason: "owned"}})
	if a == b || a != again {
		t.Fatalf("workspace not part of the cache key: a==b %v, a==again %v", a == b, a == again)
	}
}

// A signed-in server renews keys for one person and workspace, so those are
// part of the key: the same session key for another subject or requested
// workspace must not reuse it.
func TestServerCacheSeparatesSubjectAndRequestedWorkspace(t *testing.T) {
	var calls int
	c := newServerCache(64, time.Minute, countingBuilder(&calls))
	a := c.get(grant{apiKey: "k", subject: "p1"})
	b := c.get(grant{apiKey: "k", subject: "p2"})
	w := c.get(grant{apiKey: "k", subject: "p1", requestedWorkspace: "w1"})
	again := c.get(grant{apiKey: "k", subject: "p1"})
	if a == b || a == w || a != again || calls != 3 {
		t.Fatalf("subject or requested workspace not part of the cache key (builds %d)", calls)
	}
}

// What a session is told about its project workspace is part of the key.
func TestServerCacheSeparatesPlatformWorkspaces(t *testing.T) {
	var calls int
	c := newServerCache(64, time.Minute, countingBuilder(&calls))
	one, two := tools.Workspace{ID: "w1", Name: "One"}, tools.Workspace{ID: "w2", Name: "Two"}
	for _, p := range []tools.PlatformWorkspace{
		{}, {Current: one}, {Current: two}, {Choices: []tools.Workspace{one}}, {Choices: []tools.Workspace{one, two}},
		{Choices: []tools.Workspace{one}, ReplacesNamed: true}, {Current: one},
	} {
		c.get(grant{apiKey: "k", platformWorkspace: p})
	}
	if calls != 6 {
		t.Fatalf("builds = %d, want one for each of the 6 different ones", calls)
	}
}
