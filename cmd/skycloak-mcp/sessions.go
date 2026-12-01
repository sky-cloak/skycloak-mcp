package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

// The HTTP transport keeps one MCP session per client, in memory, under the
// Mcp-Session-Id the server issues on initialize. A session owns its server, so
// when the caller's grant changes (a sign-in or token exchange that now carries
// other scopes, or a switch between read-only and write access) the tools on
// that one server are replaced and the SDK tells the connected client with
// notifications/tools/list_changed. A client that cached the tool list then
// fetches it again instead of keeping schemas the server no longer serves.
//
// Three things follow from holding state, and each has its own guard:
//
//   - The SDK checks a session's owner only through auth.TokenInfo, which its
//     bearer middleware alone can set, so with a custom credential header the
//     check never runs. The manager records who opened the session and refuses
//     any other credential presenting its id. Without that, replaying an id
//     would act with the original caller's key.
//   - A session id is only known to the process that issued it. After a restart
//     or a release the id is unknown, the answer is 404 "session not found" and
//     the client starts a new session, which is how it picks up the new tools.
//     A second replica would not know the id either, so the hosted deployment
//     must route a client to one replica for the life of its session.
//   - Sessions cost memory, and an API key is not checked upstream before the
//     session opens, so the number of live sessions is capped, both for the
//     process and for each owner, and idle ones are closed. The per-owner cap
//     keeps one caller from taking every place; past it the owner's session
//     with no open connection, or else the one idle the longest, is closed to
//     make room, because a client that
//     reconnects without ending its old session leaves it behind, and an open
//     notification stream can keep that session from ever going idle. It does
//     not stop a caller that presents a different unchecked key each time,
//     which the process cap alone bounds.
const (
	// defaultMaxSessions bounds the live sessions in one process.
	defaultMaxSessions = 1024
	// defaultMaxSessionsPerOwner bounds the live sessions one owner holds, so a
	// single caller cannot fill the process limit.
	defaultMaxSessionsPerOwner = 16
	// defaultSessionIdleTimeout closes a session that sent no request for this
	// long. It matches how long an exchanged session key is worth keeping.
	defaultSessionIdleTimeout = 30 * time.Minute
	// sessionSetupGrace is how long a session may exist before the SDK has
	// connected it. Nothing is served in that window, so it must not be taken
	// for a closed session.
	sessionSetupGrace = time.Minute
)

const sessionIDHeader = "Mcp-Session-Id"

// grant is everything that decides which tools a session serves.
type grant struct {
	apiKey      string
	allowWrites bool
	scopes      tools.Scopes // nil when the credential's grant is not enumerable
	workspace   tools.Workspace
}

func grantOf(c resolvedCredential, allowWrites bool) grant {
	return grant{apiKey: c.apiKey, allowWrites: allowWrites, scopes: c.scopes, workspace: c.workspace}
}

// fingerprint is a digest of the grant. A session whose grant produces another
// fingerprint gets its tools replaced.
func (g grant) fingerprint() string {
	return grantDigest(g.apiKey, g.allowWrites, g.scopes, g.workspace)
}

// owner identifies who a session belongs to, without keeping the credential. A
// signed-in person is identified by the token's subject, because the session
// key their sign-in is exchanged for changes between requests; a key by its
// digest.
func (c resolvedCredential) owner() string {
	if c.subject != "" {
		return "sub:" + c.subject
	}
	sum := sha256.Sum256([]byte(c.apiKey))
	return "key:" + hex.EncodeToString(sum[:])
}

// surface registers the tools a grant is allowed on a session's server. One
// that cannot build its client registers nothing: an empty server is safer than
// one serving another surface's tools.
type surface func(server *mcp.Server, g grant)

// session is one client's server and what it was built from.
type session struct {
	mu          sync.Mutex
	server      *mcp.Server
	surface     surface
	owner       string
	fingerprint string
	registered  registered
	created     time.Time
	// used is when a request last named the session, guarded by the manager's
	// mutex. It decides which of an owner's sessions is closed first.
	used time.Time
}

// registered names what a server currently serves, so a change can take it
// away before the new grant's tools go in.
type registered struct {
	tools, prompts, resources []string
}

type sessionManager struct {
	mu       sync.Mutex
	sessions map[string]*session
	// pending holds sessions that have taken a place but are not yet entered
	// under an id, so concurrent opens cannot all pass the limit check.
	pending  map[*session]struct{}
	max      int
	perOwner int
	now      func() time.Time
}

func newSessionManager(maxSessions, perOwner int) *sessionManager {
	return &sessionManager{
		sessions: make(map[string]*session),
		pending:  make(map[*session]struct{}),
		max:      maxSessions,
		perOwner: perOwner,
		now:      time.Now,
	}
}

// open builds the server for a new session. The session takes its place before
// the server is built and is entered under the id the SDK asks for when it
// connects the server. ok is false when the process holds too many live
// sessions, or this owner does and none of theirs can be closed to make room.
func (m *sessionManager) open(c resolvedCredential, g grant, serverOpts mcp.ServerOptions, s surface) (*mcp.Server, bool) {
	sess := &session{surface: s, owner: c.owner(), fingerprint: g.fingerprint()}
	m.mu.Lock()
	m.pruneLocked()
	if !m.roomLocked(sess.owner) {
		victim := m.evictableLocked(sess.owner)
		if victim == nil {
			m.mu.Unlock()
			return nil, false
		}
		m.dropLocked(victim)
		go victim.close()
	}
	sess.created = m.now()
	sess.used = sess.created
	m.pending[sess] = struct{}{}
	m.mu.Unlock()

	serverOpts.GetSessionID = func() string {
		id := rand.Text()
		m.mu.Lock()
		delete(m.pending, sess)
		sess.used = m.now()
		m.sessions[id] = sess
		m.mu.Unlock()
		return id
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "skycloak-mcp", Version: version}, &serverOpts)
	s(server, g)
	sess.server = server
	sess.registered = listRegistered(server)
	return server, true
}

// roomLocked reports whether the process and the owner can each take one more
// session. Pending sessions count.
func (m *sessionManager) roomLocked(owner string) bool {
	if len(m.sessions)+len(m.pending) >= m.max {
		return false
	}
	held := 0
	for _, s := range m.sessions {
		if s.owner == owner {
			held++
		}
	}
	for s := range m.pending {
		if s.owner == owner {
			held++
		}
	}
	return held < m.perOwner
}

// room reports whether owner can open a session now, counting a session of
// theirs that would be closed to make room.
func (m *sessionManager) room(owner string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked()
	return m.roomLocked(owner) || m.evictableLocked(owner) != nil
}

// evictableLocked returns the owner's session to close first: one with no open
// connection if there is any, otherwise the one idle the longest. It applies
// when the process has a place free and only the owner's cap is reached. It
// returns nil when nothing can be closed to make room.
func (m *sessionManager) evictableLocked(owner string) *session {
	if len(m.sessions)+len(m.pending) >= m.max {
		return nil
	}
	var oldest *session
	oldestOpen := false
	for _, s := range m.sessions {
		if s.owner != owner {
			continue
		}
		open := s.hasConnection()
		if oldest == nil || (oldestOpen && !open) || (open == oldestOpen && s.used.Before(oldest.used)) {
			oldest, oldestOpen = s, open
		}
	}
	return oldest
}

// hasConnection reports whether a client is still connected to the session.
func (s *session) hasConnection() bool {
	if s.server == nil {
		return false
	}
	for range s.server.Sessions() {
		return true
	}
	return false
}

// dropLocked forgets a session so it no longer counts or answers requests.
func (m *sessionManager) dropLocked(sess *session) {
	for id, s := range m.sessions {
		if s == sess {
			delete(m.sessions, id)
		}
	}
}

// close ends every connection of the session's server.
func (s *session) close() {
	if s.server == nil {
		return
	}
	for ss := range s.server.Sessions() {
		_ = ss.Close()
	}
}

// pruneLocked forgets sessions the SDK has closed (an explicit DELETE, or the
// idle timeout) and pending ones that never got connected.
func (m *sessionManager) pruneLocked() {
	for id, s := range m.sessions {
		if s.closed(m.now()) {
			delete(m.sessions, id)
		}
	}
	for s := range m.pending {
		if m.now().Sub(s.created) > sessionSetupGrace {
			delete(m.pending, s)
		}
	}
}

func (s *session) closed(now time.Time) bool {
	if s.server == nil {
		return now.Sub(s.created) > sessionSetupGrace
	}
	for range s.server.Sessions() {
		return false
	}
	return now.Sub(s.created) > sessionSetupGrace
}

// admit decides what a request that names a session may do. It answers the
// request itself and returns false when the id is unknown (404, so the client
// starts over) or belongs to someone else (403). When the request carries a
// grant other than the one the session serves, the session's tools are
// replaced before the request is handled, so the notification and the next
// tools/list agree.
func (m *sessionManager) admit(w http.ResponseWriter, r *http.Request, c resolvedCredential, g grant) bool {
	id := r.Header.Get(sessionIDHeader)
	if id == "" {
		if r.Method == http.MethodPost && !m.room(c.owner()) {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "too many open sessions, try again shortly", http.StatusServiceUnavailable)
			return false
		}
		return true
	}
	m.mu.Lock()
	sess := m.sessions[id]
	if sess != nil && sess.closed(m.now()) {
		delete(m.sessions, id)
		sess = nil
	}
	if sess != nil {
		sess.used = m.now()
	}
	m.mu.Unlock()
	if sess == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return false
	}
	if subtle.ConstantTimeCompare([]byte(sess.owner), []byte(c.owner())) != 1 {
		http.Error(w, "session user mismatch", http.StatusForbidden)
		return false
	}
	// Only a request that can change the tool set needs the swap. A DELETE
	// ends the session and a GET only opens its notification stream.
	if r.Method == http.MethodPost {
		sess.apply(g)
	}
	return true
}

// apply replaces the session's tools when g differs from what it serves. The
// SDK sends one list_changed per kind of list, after a short delay that
// coalesces the removal and the registration below.
func (s *session) apply(g grant) {
	fp := g.fingerprint()
	s.mu.Lock()
	defer s.mu.Unlock()
	if fp == s.fingerprint {
		return
	}
	s.server.RemoveTools(s.registered.tools...)
	s.server.RemovePrompts(s.registered.prompts...)
	s.server.RemoveResources(s.registered.resources...)
	s.surface(s.server, g)
	s.registered = listRegistered(s.server)
	s.fingerprint = fp
}

// listRegistered reads what a server serves through a throwaway in-memory
// client, the only way to enumerate it from outside the SDK.
func listRegistered(server *mcp.Server) registered {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	clientTransport, serverTransport := mcp.NewInMemoryTransports()
	serverSession, err := server.Connect(ctx, serverTransport, nil)
	if err != nil {
		return registered{}
	}
	defer func() { _ = serverSession.Close() }()
	client := mcp.NewClient(&mcp.Implementation{Name: "skycloak-mcp-catalog", Version: version}, nil)
	clientSession, err := client.Connect(ctx, clientTransport, nil)
	if err != nil {
		return registered{}
	}
	defer func() { _ = clientSession.Close() }()

	var out registered
	for t, err := range clientSession.Tools(ctx, nil) {
		if err != nil {
			break
		}
		out.tools = append(out.tools, t.Name)
	}
	for p, err := range clientSession.Prompts(ctx, nil) {
		if err != nil {
			break
		}
		out.prompts = append(out.prompts, p.Name)
	}
	for r, err := range clientSession.Resources(ctx, nil) {
		if err != nil {
			break
		}
		out.resources = append(out.resources, r.URI)
	}
	slices.Sort(out.tools)
	return out
}

// grantDigest digests a grant. The key is hashed so no credential is ever held
// beyond the client that needs it, and the scope set and workspace are part of
// it because they decide which tools the server carries and what its
// instructions say.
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
