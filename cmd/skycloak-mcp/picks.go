package main

import (
	"errors"

	"github.com/google/uuid"

	"github.com/sky-cloak/skycloak-mcp/internal/oauth"
	"github.com/sky-cloak/skycloak-mcp/internal/tools"
)

// A token may carry the workspace the person picked at sign-in for each side.
// The connection is then limited to those picks: the products enforce it, and
// this server asks for nothing else and says how to switch.
var (
	errOtherWorkspace = errors.New("this connection is limited to the workspace picked at sign-in: sign in again to switch, or remove ?workspace= from the server address")
	errNoPick         = errors.New("no workspace was picked at sign-in for what this address serves: sign in again to pick one")
)

// pickedSides narrows the sides an address would serve to those a workspace was
// picked for, and refuses a named workspace that is none of their picks. A
// sign-in with no picks keeps every side.
func pickedSides(claims *oauth.Claims, named string, served ...string) ([]string, error) {
	if claims.Workspaces == nil {
		return served, nil
	}
	var sides []string
	namedIsPicked := named == ""
	for _, side := range served {
		pick := claims.Workspaces[side]
		if pick == "" {
			continue
		}
		sides = append(sides, side)
		namedIsPicked = namedIsPicked || sameWorkspace(named, pick)
	}
	switch {
	case len(sides) == 0:
		return nil, errNoPick
	case !namedIsPicked:
		return nil, errOtherWorkspace
	}
	return sides, nil
}

// sameWorkspace compares two workspace IDs however each is written.
func sameWorkspace(a, b string) bool {
	x, errA := uuid.Parse(a)
	y, errB := uuid.Parse(b)
	return errA == nil && errB == nil && x == y
}

// pickedAs marks ws as the workspace picked at sign-in, when there is a pick.
// The exchangers refuse an answer for any other workspace.
func pickedAs(ws tools.Workspace, pick string) tools.Workspace {
	if pick != "" {
		ws.Reason = tools.ReasonPickedAtSignIn
	}
	return ws
}
