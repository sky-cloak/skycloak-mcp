package main

import (
	"cmp"
	"errors"
	"fmt"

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
	errPickRefused    = errors.New("access to the workspace picked at sign-in was refused: sign in again to pick another")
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

// pickFailure says to sign in again when a picked workspace is refused, rather
// than pointing at the server address.
func pickFailure(pick string, err error) error {
	if pick == "" || !refusedWorkspace(err) {
		return err
	}
	return fmt.Errorf("%w (%w)", errPickRefused, err)
}

// pickedAs marks ws as the workspace picked at sign-in, when there is a pick.
func pickedAs(ws tools.Workspace, pick string) tools.Workspace {
	if pick == "" {
		return ws
	}
	ws.ID = cmp.Or(ws.ID, pick)
	ws.Reason = tools.ReasonPickedAtSignIn
	return ws
}
