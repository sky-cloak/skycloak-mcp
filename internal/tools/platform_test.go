package tools

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

type stubPlatform struct {
	projects []platform.Project
	// the regions the API offers; sampleRegions when nil
	regions    []platform.Region
	regionsErr error
	project    platform.Project
	err        error
	// Nil in the registration tests, which never call a broker method; the
	// broker handlers are tested against a stubBroker of their own.
	*stubBroker
	// Nil likewise; the look handlers are tested against a stubLook.
	*stubLook
	// Nil likewise; the link option handlers are tested against a stubSettings.
	*stubSettings
	// Nil likewise; the session handlers are tested against a stubSessions.
	*stubSessions
	// Nil likewise; the match handler is tested against a stubMatch.
	*stubMatch

	// what the last create, get or apps call was made with
	gotName, gotRegion, gotID *string

	apps       []platform.App
	createdApp platform.CreatedApp
	// set when a project read should fail while the rest works
	projectErr error
	// what the last app create was called with
	gotApp *appCall
	// what the last app update was called with, and what it answers
	gotUpdate  *appUpdateCall
	updatedApp platform.App
	// what the last delete and restore calls were made with, and what they answer
	deleteCalls *[]string
	restored    platform.Project
	deleteErr   error
	restoreErr  error
}

func (s stubPlatform) CreateProject(_ context.Context, name, region string) (platform.Project, error) {
	if s.gotName != nil {
		*s.gotName, *s.gotRegion = name, region
	}
	return s.project, s.err
}

func (s stubPlatform) GetProject(_ context.Context, id string) (platform.Project, error) {
	if s.gotID != nil {
		*s.gotID = id
	}
	return s.project, s.err
}

func (s stubPlatform) DeleteProject(_ context.Context, id string) (platform.DeletedProject, error) {
	if s.deleteCalls != nil {
		*s.deleteCalls = append(*s.deleteCalls, id)
	}
	return platform.DeletedProject{RestoreBy: time.Date(2027, 1, 8, 12, 0, 0, 0, time.UTC)}, s.deleteErr
}

func (s stubPlatform) RestoreProject(context.Context, string) (platform.Project, error) {
	return s.restored, s.restoreErr
}

// sampleRegions are the regions a stub offers unless a test sets its own.
var sampleRegions = []platform.Region{
	{Code: "us", Name: "United States", DataCountry: "United States"},
	{Code: "eu", Name: "Europe", DataCountry: "Germany"},
}

func (s stubPlatform) ListRegions(context.Context) ([]platform.Region, error) {
	if s.regionsErr != nil {
		return nil, s.regionsErr
	}
	if s.regions != nil {
		return s.regions, nil
	}
	return sampleRegions, nil
}

func (s stubPlatform) ListProjects(context.Context) ([]platform.Project, error) {
	if s.projectErr != nil {
		return nil, s.projectErr
	}
	return s.projects, s.err
}

func platformToolNames(t *testing.T, api PlatformAPI, allowWrites bool) []string {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, api, allowWrites)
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
	var names []string
	for tool, err := range cs.Tools(t.Context(), nil) {
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, tool.Name)
	}
	return names
}

func TestRegisterPlatformOnlyWhenConfigured(t *testing.T) {
	if got := platformToolNames(t, nil, true); len(got) != 0 {
		t.Fatalf("tools registered with no Platform client: %v", got)
	}
	got := platformToolNames(t, stubPlatform{}, true)
	slices.Sort(got)
	if !slices.Equal(got, platformWriteTools) {
		t.Fatalf("tools = %v, want %v", got, platformWriteTools)
	}
}

func TestListProjectsHandler(t *testing.T) {
	want := []platform.Project{{ID: "p1", Name: "acme-prod", DisplayName: "Production", Region: "us"}}
	res, out, err := listProjectsHandler(stubPlatform{projects: want})(t.Context(), nil, NoInput{})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(out.Projects) != 1 || out.Projects[0] != want[0] {
		t.Fatalf("out = %+v", out)
	}
	if txt := resultText(res); !strings.Contains(txt, "acme-prod") {
		t.Fatalf("text = %q", txt)
	}
}

func TestListProjectsHandlerRefusal(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 403, Code: "workspace_suspended", Message: "The workspace is suspended."}
	res, _, err := listProjectsHandler(stubPlatform{err: refusal})(t.Context(), nil, NoInput{})
	if err != nil {
		t.Fatalf("a refusal must be a tool error, not a protocol error: %v", err)
	}
	if !res.IsError {
		t.Fatal("IsError = false")
	}
	txt := resultText(res)
	for _, want := range []string{"403", "workspace_suspended", "The workspace is suspended."} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestListProjectsHandlerTransportFailure(t *testing.T) {
	res, _, err := listProjectsHandler(stubPlatform{err: errors.New("dial tcp: refused")})(t.Context(), nil, NoInput{})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "refused") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

type appCall struct {
	projectID, name, clientType  string
	redirectURIs, postLogoutURIs []string
}

func (s stubPlatform) ListApps(_ context.Context, id string) ([]platform.App, error) {
	if s.gotID != nil {
		*s.gotID = id
	}
	return s.apps, s.err
}

func (s stubPlatform) CreateApp(_ context.Context, id, name, clientType string, uris, logout []string) (platform.CreatedApp, error) {
	if s.gotApp != nil {
		*s.gotApp = appCall{id, name, clientType, uris, logout}
	}
	return s.createdApp, s.err
}

type appUpdateCall struct {
	projectID, appID             string
	redirectURIs, postLogoutURIs []string
}

func (s stubPlatform) UpdateApp(_ context.Context, projectID, appID string, uris, logout []string) (platform.App, error) {
	if s.gotUpdate != nil {
		*s.gotUpdate = appUpdateCall{projectID, appID, uris, logout}
	}
	return s.updatedApp, s.err
}

// The tools the second API client registers, sorted, without and with writes.
var (
	platformReadTools  = []string{"skycloak_get_broker_setting", "skycloak_get_link_options", "skycloak_get_look", "skycloak_get_look_background_image", "skycloak_get_look_draft", "skycloak_get_project", "skycloak_list_look_changes", "skycloak_list_look_presets", "skycloak_list_project_apps", "skycloak_list_project_sessions", "skycloak_list_projects", "skycloak_list_providers", "skycloak_list_regions", "skycloak_list_user_sessions", "skycloak_match_look"}
	platformWriteTools = []string{"skycloak_add_github_provider", "skycloak_add_google_provider", "skycloak_apply_look_preset", "skycloak_create_app", "skycloak_create_project", "skycloak_delete_look_background_image", "skycloak_delete_project", "skycloak_delete_provider", "skycloak_discard_look_draft", "skycloak_end_user_session", "skycloak_get_broker_setting", "skycloak_get_link_options", "skycloak_get_look", "skycloak_get_look_background_image", "skycloak_get_look_draft", "skycloak_get_project", "skycloak_list_look_changes", "skycloak_list_look_presets", "skycloak_list_project_apps", "skycloak_list_project_sessions", "skycloak_list_projects", "skycloak_list_providers", "skycloak_list_regions", "skycloak_list_user_sessions", "skycloak_match_look", "skycloak_preview_look", "skycloak_publish_look", "skycloak_remove_look_image", "skycloak_remove_project_logo", "skycloak_restore_previous_look", "skycloak_restore_project", "skycloak_revert_look_field", "skycloak_save_look_draft", "skycloak_set_broker_setting", "skycloak_set_link_options", "skycloak_set_look_image", "skycloak_sign_out_user_everywhere", "skycloak_update_app", "skycloak_upload_look_background_image"}
)

func TestRegisterPlatformGatesWrites(t *testing.T) {
	for _, tc := range []struct {
		allowWrites bool
		want        []string
	}{{false, platformReadTools}, {true, platformWriteTools}} {
		got := platformToolNames(t, stubPlatform{}, tc.allowWrites)
		slices.Sort(got)
		if !slices.Equal(got, tc.want) {
			t.Errorf("allowWrites=%v: tools = %v, want %v", tc.allowWrites, got, tc.want)
		}
	}
}

// A signed-in person refused on scope is told it is their role, not a key setting.
func TestSignInScopeRefusalSaysAnAdminMustDoIt(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 403, Code: "forbidden", Message: "The API key's scopes do not allow this.", SignIn: true}
	res, _, _ := listProjectsHandler(stubPlatform{err: refusal})(t.Context(), nil, NoInput{})
	if txt := resultText(res); !res.IsError || !strings.Contains(txt, "an admin must do this") {
		t.Fatalf("text = %q", txt)
	}
	// A key someone configured keeps today's wording.
	refusal.SignIn = false
	if txt := resultText(platformToolError(refusal)); strings.Contains(txt, "an admin must do this") || !strings.Contains(txt, "may not do this") {
		t.Fatalf("text = %q", txt)
	}
	// A suspended workspace is not a matter of role.
	suspended := &platform.APIError{StatusCode: 403, Code: "workspace_suspended", Message: "The workspace is suspended.", SignIn: true}
	if txt := resultText(platformToolError(suspended)); strings.Contains(txt, "an admin must do this") {
		t.Fatalf("text = %q", txt)
	}
}
