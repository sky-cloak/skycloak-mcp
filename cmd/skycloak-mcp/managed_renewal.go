package main

import (
	"context"
	"net/http"
	"strconv"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/oauth"
	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

// managedSignIn is how a Managed Keycloak session key was asked for, so a
// refused one can be asked for again the same way. It is zero for an API key
// the caller sent. It holds no token and no key.
type managedSignIn struct {
	exchanger    *oauth.Exchanger
	subject      string
	requested    string // the workspace the exchange was asked for
	organization string
}

// renewManagedOnRefusal lets each tool call replace a Managed Keycloak session
// key the API refuses with 401, once, with the call's own token, which is read
// from the call's request and never kept. The call is repeated only with a key
// for workspaceID, the workspace of the refused one; otherwise the 401 stands.
func renewManagedOnRefusal(signIn managedSignIn, workspaceID string, logf func(format string, args ...any)) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			extra := req.GetExtra()
			if method != "tools/call" || extra == nil || extra.Header == nil {
				return next(ctx, method, req)
			}
			token, kind := classifyCredential(&http.Request{Header: extra.Header})
			if kind != credentialToken {
				return next(ctx, method, req)
			}
			ctx = skycloak.WithKeyRenewal(ctx, func(ctx context.Context, stale string) (string, error) {
				s, err := signIn.exchanger.Renew(ctx, token, signIn.subject, signIn.requested, signIn.organization, stale)
				if err != nil {
					logf("session key renewal failed: subject=%s err=%s", strconv.Quote(signIn.subject), quoteDetail(err.Error()))
					return "", nil
				}
				if workspaceID == "" || s.WorkspaceID != workspaceID {
					logf("session key renewal not used: subject=%s the new key is for another workspace", strconv.Quote(signIn.subject))
					return "", nil
				}
				return s.APIKey, nil
			})
			return next(ctx, method, req)
		}
	}
}
