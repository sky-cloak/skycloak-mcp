package oauth

import (
	"context"

	"github.com/sky-cloak/skycloak-mcp/internal/grant"
)

// Renew is SessionFor after the API refused stale, a key this sign-in was
// served: every cached entry holding it is dropped and, unless a newer key
// already replaced it, the token is exchanged again. Calls refused at the same
// moment share one renewal. The new session takes the place of the dropped
// entries of its workspace, however they named it.
func (e *Exchanger) Renew(ctx context.Context, token, subject, workspaceID, organization, stale string) (*Session, error) {
	grantKey := grant.Key(token)
	result, err, _ := e.renewals.Do(sessionKey(subject, stale, organization, grantKey), func() (any, error) {
		dropped := map[string]string{} // cache key to the workspace it served
		e.mu.Lock()
		for k, s := range e.sessions {
			if s.APIKey == stale {
				delete(e.sessions, k)
				dropped[k] = s.WorkspaceID
			}
		}
		e.mu.Unlock()
		s, err := e.SessionFor(ctx, token, subject, workspaceID, organization)
		if err != nil {
			return nil, err
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.sessions[sessionKey(subject, workspaceID, organization, grantKey)] != s {
			return s, nil // not cached, so no other entry may hold it
		}
		for k, workspace := range dropped {
			if _, taken := e.sessions[k]; !taken && workspace == s.WorkspaceID {
				e.evictLocked(e.clock())
				e.sessions[k] = s
			}
		}
		return s, nil
	})
	if err != nil {
		return nil, err
	}
	return result.(*Session), nil
}
