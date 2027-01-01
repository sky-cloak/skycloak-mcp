package tools

import (
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

var acme = platform.Project{ID: "p1", Name: "acme-x1", DisplayName: "Acme", Region: "us", State: "active"}

func TestDeleteProjectAsOwnerReportsRestoreDeadline(t *testing.T) {
	for _, confirm := range []string{"Acme", "acme-x1"} {
		var calls []string
		res, out, err := deleteProjectHandler(stubPlatform{project: acme, deleteCalls: &calls})(t.Context(), nil, DeleteProjectInput{ProjectID: "p1", Confirm: confirm})
		if err != nil || res.IsError {
			t.Fatalf("confirm %q: res=%+v err=%v", confirm, res, err)
		}
		if len(calls) != 1 || calls[0] != "p1" {
			t.Fatalf("confirm %q: delete calls = %v", confirm, calls)
		}
		if !out.Deleted || out.RestoreBy != "2027-01-08T12:00:00Z" {
			t.Fatalf("out = %+v", out)
		}
		if txt := resultText(res); !strings.Contains(txt, "2027-01-08T12:00:00Z") || !strings.Contains(txt, "skycloak_restore_project") {
			t.Fatalf("text = %q", txt)
		}
	}
}

func TestDeleteProjectRefusesAMissingOrWrongConfirmWithoutDeleting(t *testing.T) {
	for name, confirm := range map[string]string{
		"missing":        "",
		"wrong":          "Other",
		"wrong case":     "acme",
		"padded":         " Acme",
		"id as confirm":  "p1",
		"partial a slug": "acme-x",
	} {
		var calls []string
		res, out, _ := deleteProjectHandler(stubPlatform{project: acme, deleteCalls: &calls})(t.Context(), nil, DeleteProjectInput{ProjectID: "p1", Confirm: confirm})
		if !res.IsError || out.Deleted {
			t.Errorf("%s: res=%+v out=%+v", name, res, out)
		}
		if len(calls) != 0 {
			t.Errorf("%s: a delete reached the API: %v", name, calls)
		}
		txt := resultText(res)
		if !strings.Contains(txt, "Nothing was deleted") || !strings.Contains(txt, "confirm") {
			t.Errorf("%s: text = %q", name, txt)
		}
		if strings.Contains(txt, acme.DisplayName) || (acme.Name != "" && strings.Contains(txt, acme.Name)) {
			t.Errorf("%s: the refusal hands back the project's name or slug: %q", name, txt)
		}
	}
}

// An admin, a viewer and an Owner who did not tick the box are all refused by
// the API with a 403 for the sign-in, and each is told the same way out.
func TestDeleteAndRestoreRefusedWithoutTheOwnersOptIn(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 403, Code: "forbidden", Message: "The API key's scopes do not allow this.", SignIn: true}
	for _, who := range []string{"admin", "viewer", "owner without the box ticked"} {
		api := stubPlatform{project: acme, deleteErr: refusal, restoreErr: refusal}
		res, out, _ := deleteProjectHandler(api)(t.Context(), nil, DeleteProjectInput{ProjectID: "p1", Confirm: "Acme"})
		if !res.IsError || out.Deleted {
			t.Fatalf("%s delete: res=%+v out=%+v", who, res, out)
		}
		for _, txt := range []string{resultText(res), resultText(mustRestore(t, api))} {
			if !strings.Contains(txt, "An Owner must reconnect it and tick that box") {
				t.Errorf("%s: text = %q", who, txt)
			}
		}
	}
}

func mustRestore(t *testing.T, api PlatformAPI) *mcp.CallToolResult {
	t.Helper()
	res, _, _ := restoreProjectHandler(api)(t.Context(), nil, RestoreProjectInput{ProjectID: "p1"})
	if !res.IsError {
		t.Fatalf("restore was not refused: %+v", res)
	}
	return res
}

func TestRestoreProjectAsOwner(t *testing.T) {
	res, out, err := restoreProjectHandler(stubPlatform{restored: acme})(t.Context(), nil, RestoreProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError || out.ID != "p1" {
		t.Fatalf("res=%+v out=%+v err=%v", res, out, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "Restored project") {
		t.Fatalf("text = %q", txt)
	}
}

func TestRestoreOutsideTheWindowSaysSo(t *testing.T) {
	conflict := &platform.APIError{StatusCode: 409, Code: "conflict", SignIn: true}
	res, _, _ := restoreProjectHandler(stubPlatform{restoreErr: conflict})(t.Context(), nil, RestoreProjectInput{ProjectID: "p1"})
	if txt := resultText(res); !res.IsError || !strings.Contains(txt, "within 7 days") {
		t.Fatalf("text = %q", txt)
	}
}

func TestDeleteAndRestoreToolsNeedWrites(t *testing.T) {
	for _, name := range platformToolNames(t, stubPlatform{}, false) {
		if name == "skycloak_delete_project" || name == "skycloak_restore_project" {
			t.Fatalf("%s is registered without writes", name)
		}
	}
}

// A sign-in 403 with another code, such as a suspended workspace, is not cured
// by reconnecting, so it must not get the reconnect-and-tick refusal.
func TestDeleteAndRestoreOtherSignIn403sKeepTheirOwnMessage(t *testing.T) {
	suspended := &platform.APIError{StatusCode: 403, Code: "workspace_suspended", Message: "The workspace is suspended.", SignIn: true}
	api := stubPlatform{project: acme, deleteErr: suspended, restoreErr: suspended}
	del, _, _ := deleteProjectHandler(api)(t.Context(), nil, DeleteProjectInput{ProjectID: "p1", Confirm: "Acme"})
	for _, txt := range []string{resultText(del), resultText(mustRestore(t, api))} {
		if strings.Contains(txt, "reconnect") || !strings.Contains(txt, "The workspace is suspended.") {
			t.Errorf("text = %q", txt)
		}
	}
}

// The lookup before the confirm check is a read: its failure is worded as a
// read failure, not as a delete refusal, and nothing is deleted.
func TestDeleteLookupFailureIsWordedAsARead(t *testing.T) {
	var calls []string
	notFound := &platform.APIError{StatusCode: 404, Code: "not_found", Message: "No such project."}
	res, out, _ := deleteProjectHandler(stubPlatform{err: notFound, deleteCalls: &calls})(t.Context(), nil, DeleteProjectInput{ProjectID: "p1", Confirm: "Acme"})
	txt := resultText(res)
	if !res.IsError || out.Deleted || len(calls) != 0 || !strings.HasPrefix(txt, "Not found.") || strings.Contains(txt, "reconnect") {
		t.Fatalf("res=%+v out=%+v calls=%v", res, out, calls)
	}
}

// A second restore of an active project is refused with a conflict, so the
// tool is not idempotent.
func TestRestoreIsNotMarkedIdempotent(t *testing.T) {
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, stubPlatform{}, true)
	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(t.Context(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ss.Close() }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cs.Close() }()
	for tool, err := range cs.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		if tool.Name == "skycloak_restore_project" && tool.Annotations.IdempotentHint {
			t.Fatal("restore is marked idempotent")
		}
	}
}
