package tools

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// stubLook records what the look tools send and answers what the test set.
type stubLook struct {
	look    platform.Look
	draft   platform.LookDraft
	changes platform.LookChanges
	presets []platform.LookPreset
	err     error
	linkErr error
	linked  platform.Look

	calls    []string
	saved    platform.Look
	image    platform.BackgroundImage
	sentType string
	sentData []byte
}

func (s *stubLook) GetLook(_ context.Context, p string) (platform.Look, error) {
	s.calls = append(s.calls, "get "+p)
	return s.look, s.err
}

func (s *stubLook) GetLookDraft(_ context.Context, p string) (platform.LookDraft, error) {
	s.calls = append(s.calls, "draft "+p)
	return s.draft, s.err
}

func (s *stubLook) CreateLookPreviewLink(_ context.Context, p string, l platform.Look, screen string) (platform.LookPreviewLink, error) {
	s.calls = append(s.calls, "preview-link "+p+" "+screen)
	s.linked = l
	if s.linkErr != nil {
		return platform.LookPreviewLink{}, s.linkErr
	}
	return platform.LookPreviewLink{URL: "https://api.example.test/preview-link/" + screen + "/signed", ExpiresAt: "2026-12-16T10:15:00Z"}, nil
}

func (s *stubLook) SaveLookDraft(_ context.Context, p string, l platform.Look) (platform.LookDraft, error) {
	s.calls = append(s.calls, "save "+p)
	s.saved = l
	return platform.LookDraft{Look: l, ChangeCount: 1}, s.err
}

func (s *stubLook) DiscardLookDraft(_ context.Context, p string) (platform.LookDraft, error) {
	s.calls = append(s.calls, "discard "+p)
	return s.draft, s.err
}

func (s *stubLook) RemoveLogo(_ context.Context, p string) (platform.Look, error) {
	s.calls = append(s.calls, "remove-logo "+p)
	l := s.look
	l.LogoURL = ""
	return l, s.err
}

func (s *stubLook) SetLookImage(_ context.Context, p, kind, ct string, data []byte) (platform.Look, error) {
	s.calls = append(s.calls, "set-image "+p+" "+kind)
	s.sentType, s.sentData = ct, data
	l := s.look
	l.LogoIconDarkURL = "https://id.example.test/icon-dark"
	return l, s.err
}

func (s *stubLook) RemoveLookImage(_ context.Context, p, kind string) (platform.Look, error) {
	s.calls = append(s.calls, "remove-image "+p+" "+kind)
	return s.look, s.err
}

func (s *stubLook) UploadBackgroundImage(_ context.Context, p, ct string, data []byte) (platform.BackgroundImage, error) {
	s.calls = append(s.calls, "upload-image "+p)
	s.sentType, s.sentData = ct, data
	return platform.BackgroundImage{ContentType: ct, Width: 1, Height: 1, Size: len(data)}, s.err
}

func (s *stubLook) GetBackgroundImage(_ context.Context, p string) (platform.BackgroundImage, error) {
	s.calls = append(s.calls, "get-image "+p)
	return s.image, s.err
}

func (s *stubLook) DeleteBackgroundImage(_ context.Context, p string) error {
	s.calls = append(s.calls, "delete-image "+p)
	return s.err
}

func (s *stubLook) ListLookChanges(_ context.Context, p string) (platform.LookChanges, error) {
	s.calls = append(s.calls, "changes "+p)
	return s.changes, s.err
}

func (s *stubLook) RevertLookField(_ context.Context, p, f string) (platform.LookDraft, error) {
	s.calls = append(s.calls, "revert "+p+" "+f)
	return s.draft, s.err
}

func (s *stubLook) ListLookPresets(_ context.Context, p string) ([]platform.LookPreset, error) {
	s.calls = append(s.calls, "presets "+p)
	return s.presets, s.err
}

func (s *stubLook) ApplyLookPreset(_ context.Context, p, id string) (platform.LookDraft, error) {
	s.calls = append(s.calls, "apply "+p+" "+id)
	return s.draft, s.err
}

func (s *stubLook) PublishLook(_ context.Context, p string) (platform.Look, error) {
	s.calls = append(s.calls, "publish "+p)
	return s.look, s.err
}

func (s *stubLook) RestorePreviousLook(_ context.Context, p string) (platform.Look, error) {
	s.calls = append(s.calls, "restore "+p)
	return s.look, s.err
}

func newStubLook() *stubLook {
	l := platform.Look{PrimaryColor: "#112233", AccentColor: "#1d64f2", BackgroundColor: "#ffffff", TextColor: "#18181b", Font: "inter", Layout: "card", Corners: "rounded", ProductName: "Acme", Links: []platform.LookLink{{Label: "Terms", URL: "https://example.test/terms"}}}
	return &stubLook{
		look:    l,
		draft:   platform.LookDraft{Look: l, ChangeCount: 2},
		changes: platform.LookChanges{ChangeCount: 1, Changes: []platform.LookChange{{Field: "productName", Live: nil, Draft: "Acme"}}},
		presets: []platform.LookPreset{{ID: "ink", Name: "Ink", PrimaryColor: "#111111", Font: "inter", Light: platform.LookColors{Page: "#ffffff", Card: "#fafafa", Text: "#111111", Link: "#2255cc", Focus: "#3377ee", Button: "#111111", Hover: "#333333"}, Dark: platform.LookColors{Page: "#050505", Hover: "#cccccc"}}},
	}
}

var lookReadTools = []string{"skycloak_get_look", "skycloak_get_look_background_image", "skycloak_get_look_draft", "skycloak_list_look_changes", "skycloak_list_look_presets"}

var lookWriteTools = []string{"skycloak_apply_look_preset", "skycloak_delete_look_background_image", "skycloak_discard_look_draft", "skycloak_preview_look", "skycloak_publish_look", "skycloak_remove_look_image", "skycloak_restore_previous_look", "skycloak_revert_look_field", "skycloak_save_look_draft", "skycloak_set_look_image", "skycloak_upload_look_background_image"}

// Read-only, the look write tools are not offered at all; with writes, every look tool is.
func TestLookToolsGatedOnWrites(t *testing.T) {
	ro := platformToolNames(t, stubPlatform{}, false)
	for _, n := range lookReadTools {
		if !slices.Contains(ro, n) {
			t.Errorf("read tool %s missing in read-only mode", n)
		}
	}
	for _, n := range lookWriteTools {
		if slices.Contains(ro, n) {
			t.Errorf("write tool %s offered in read-only mode", n)
		}
	}
	rw := platformToolNames(t, stubPlatform{}, true)
	for _, n := range append(slices.Clone(lookReadTools), lookWriteTools...) {
		if !slices.Contains(rw, n) {
			t.Errorf("tool %s missing with writes", n)
		}
	}
}

// Every look tool, called through a server, refuses a project the API refuses
// and passes the API's status, code and message through as a tool error.
func TestLookToolsPassAPIErrorsThrough(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 403, Code: "forbidden", Message: "The API key's scopes do not allow this."}
	l := newStubLook()
	l.err = refusal
	cs := lookSession(t, l)
	args := map[string]map[string]any{
		"skycloak_get_look":                     {},
		"skycloak_get_look_draft":               {},
		"skycloak_get_look_background_image":    {},
		"skycloak_upload_look_background_image": {"image_base64": pngBase64},
		"skycloak_delete_look_background_image": {},
		"skycloak_list_look_changes":            {},
		"skycloak_list_look_presets":            {},
		"skycloak_save_look_draft":              {"primary_color": "#000000"},
		"skycloak_revert_look_field":            {"field": "font"},
		"skycloak_discard_look_draft":           {},
		"skycloak_apply_look_preset":            {"preset_id": "ink"},
		"skycloak_preview_look":                 {},
		"skycloak_publish_look":                 {"confirm": true},
		"skycloak_restore_previous_look":        {"confirm": true},
		"skycloak_set_look_image":               {"image": "logo_icon", "image_base64": pngBase64, "confirm": true},
		"skycloak_remove_look_image":            {"image": "favicon_dark", "confirm": true},
	}
	for name, a := range args {
		a["project_id"] = "p1"
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: a})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		txt := resultText(res)
		if !res.IsError || !strings.Contains(txt, "403") || !strings.Contains(txt, "forbidden") || !strings.Contains(txt, "scopes do not allow") {
			t.Errorf("%s: res=%v text=%q", name, res.IsError, txt)
		}
	}
}

func lookSession(t *testing.T, l *stubLook) *mcp.ClientSession {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, stubPlatform{stubLook: l}, true)
	ct, st := mcp.NewInMemoryTransports()
	ss, err := s.Connect(t.Context(), st, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ss.Close() })
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "0"}, nil).Connect(t.Context(), ct, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cs.Close() })
	return cs
}

func TestGetLook(t *testing.T) {
	l := newStubLook()
	res, out, err := getLookHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError || out.PrimaryColor != "#112233" || !strings.Contains(resultText(res), "brand color #112233") {
		t.Fatalf("res=%+v out=%+v err=%v", res, out, err)
	}
	if res, _, _ := getLookHandler(l)(t.Context(), nil, ProjectInput{}); !res.IsError {
		t.Fatal("no project_id was accepted")
	}
}

func TestGetLookDraftSaysNothingIsLive(t *testing.T) {
	l := newStubLook()
	l.draft.Contrast = []platform.LookContrast{{Mode: "light", Foreground: "text", Background: "page", Ratio: 2.1, Minimum: 4.5}}
	res, out, err := getLookDraftHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError || out.ChangeCount != 2 {
		t.Fatalf("res=%+v out=%+v err=%v", res, out, err)
	}
	txt := resultText(res)
	for _, want := range []string{"2 field(s) differ", "Low contrast (light): text on page is 2.10, needs 4.5", "Nothing is live until"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestListLookChanges(t *testing.T) {
	l := newStubLook()
	res, out, _ := listLookChangesHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if res.IsError || out.ChangeCount != 1 || !strings.Contains(resultText(res), "productName: live (none), draft Acme") {
		t.Fatalf("res=%q out=%+v", resultText(res), out)
	}
}

func TestListLookPresets(t *testing.T) {
	l := newStubLook()
	res, out, _ := listLookPresetsHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if res.IsError || len(out.Presets) != 1 || !strings.Contains(resultText(res), "Ink (ink)") || !strings.Contains(resultText(res), "dark: page #050505") || !strings.Contains(resultText(res), "light: page #ffffff, card #fafafa, text #111111, link #2255cc, focus #3377ee, button #111111, hover #333333") || !strings.Contains(resultText(res), "hover #cccccc") {
		t.Fatalf("res=%q out=%+v", resultText(res), out)
	}
}

// A save changes only the fields given: the rest come from the draft as it is.
func TestSaveLookDraftKeepsFieldsNotGiven(t *testing.T) {
	l := newStubLook()
	l.draft.Look.LogoPosition = "outside"
	color, accent, links := "#000000", "", []platform.LookLink{}
	res, _, err := saveLookDraftHandler(l)(t.Context(), nil, SaveLookDraftInput{ProjectID: "p1", PrimaryColor: &color, AccentColor: &accent, Links: &links})
	if err != nil || res.IsError {
		t.Fatalf("res=%q err=%v", resultText(res), err)
	}
	if !slices.Equal(l.calls, []string{"draft p1", "save p1"}) {
		t.Fatalf("calls = %v", l.calls)
	}
	s := l.saved
	if s.LogoPosition != "outside" || s.PrimaryColor != "#000000" || s.AccentColor != "" || len(s.Links) != 0 || s.Font != "inter" || s.ProductName != "Acme" || s.TextColor != "#18181b" {
		t.Fatalf("saved = %+v", s)
	}
	if !strings.Contains(resultText(res), "Nothing is live until") {
		t.Fatalf("text %q", resultText(res))
	}
}

func TestSaveLookDraftNeedsAField(t *testing.T) {
	l := newStubLook()
	res, _, _ := saveLookDraftHandler(l)(t.Context(), nil, SaveLookDraftInput{ProjectID: "p1"})
	if !res.IsError || len(l.calls) != 0 {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
}

// A refusal of the save itself, such as a bad color, comes back as it was.
func TestSaveLookDraftRefusal(t *testing.T) {
	l := &refusingSave{stubLook: newStubLook()}
	color := "red"
	res, _, _ := saveLookDraftHandler(l)(t.Context(), nil, SaveLookDraftInput{ProjectID: "p1", PrimaryColor: &color})
	if txt := resultText(res); !res.IsError || !strings.Contains(txt, "400") || !strings.Contains(txt, "primaryColor") {
		t.Fatalf("text %q", txt)
	}
}

type refusingSave struct{ *stubLook }

func (r *refusingSave) SaveLookDraft(context.Context, string, platform.Look) (platform.LookDraft, error) {
	return platform.LookDraft{}, &platform.APIError{StatusCode: 400, Code: "invalid", Field: "primaryColor", Message: "Not a hex color."}
}

func TestRevertLookField(t *testing.T) {
	l := newStubLook()
	res, _, _ := revertLookFieldHandler(l)(t.Context(), nil, RevertLookFieldInput{ProjectID: "p1", Field: "font"})
	if res.IsError || !slices.Equal(l.calls, []string{"revert p1 font"}) {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
	l.calls = nil
	res, _, _ = revertLookFieldHandler(l)(t.Context(), nil, RevertLookFieldInput{ProjectID: "p1", Field: "logo"})
	if !res.IsError || len(l.calls) != 0 {
		t.Fatalf("an unknown field was sent: %v", l.calls)
	}
}

func TestDiscardLookDraft(t *testing.T) {
	l := newStubLook()
	res, _, _ := discardLookDraftHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if res.IsError || !slices.Equal(l.calls, []string{"discard p1"}) || !strings.Contains(resultText(res), "live look did not change") {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
}

func TestRemoveProjectLogo(t *testing.T) {
	l := newStubLook()
	l.look.LogoURL = "https://id.example.test/logo.png"
	res, out, _ := removeProjectLogoHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1", Confirm: true})
	text := resultText(res)
	if res.IsError || !slices.Equal(l.calls, []string{"remove-logo p1"}) || out.LogoURL != "" || strings.Contains(text, "logo https") {
		t.Fatalf("res=%q out=%+v calls=%v", text, out, l.calls)
	}
	if strings.Contains(strings.ToLower(text), "tenant") {
		t.Fatalf("text says tenant: %q", text)
	}
	l.calls = nil
	res, _, _ = removeProjectLogoHandler(l)(t.Context(), nil, ConfirmLookInput{Confirm: true})
	if !res.IsError || len(l.calls) != 0 {
		t.Fatalf("a call with no project was sent: %v", l.calls)
	}
	res, _, _ = removeProjectLogoHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1"})
	if !res.IsError || len(l.calls) != 0 || !strings.Contains(resultText(res), "confirm=true") {
		t.Fatalf("a call without confirm was sent: %v", l.calls)
	}
}

// A refusal shows the API's own message.
func TestRemoveProjectLogoRefusal(t *testing.T) {
	l := newStubLook()
	l.err = &platform.APIError{StatusCode: 404, Code: "not_found", Message: "No such project."}
	res, _, _ := removeProjectLogoHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1", Confirm: true})
	if !res.IsError || !strings.Contains(resultText(res), "No such project.") {
		t.Fatalf("res=%q", resultText(res))
	}
	l.err = &platform.APIError{StatusCode: 403, Code: "forbidden", Message: "The key may not change this project."}
	res, _, _ = removeProjectLogoHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1", Confirm: true})
	if !res.IsError || !strings.Contains(resultText(res), "may not change this project") {
		t.Fatalf("res=%q", resultText(res))
	}
}

func TestApplyLookPreset(t *testing.T) {
	l := newStubLook()
	res, _, _ := applyLookPresetHandler(l)(t.Context(), nil, ApplyLookPresetInput{ProjectID: "p1", PresetID: "ink"})
	if res.IsError || !slices.Equal(l.calls, []string{"apply p1 ink"}) || !strings.Contains(resultText(res), "Nothing is live until") {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
	l.calls = nil
	res, _, _ = applyLookPresetHandler(l)(t.Context(), nil, ApplyLookPresetInput{ProjectID: "p1", PresetID: "neon"})
	if !res.IsError || len(l.calls) != 0 {
		t.Fatalf("an unknown preset was sent: %v", l.calls)
	}
}

// A preview reads the draft, renders nothing and refuses a target or scheme it does not know.
func TestPreviewLookReadsTheDraftOnly(t *testing.T) {
	l := newStubLook()
	res, out, err := previewLookHandler(l, "")(t.Context(), nil, PreviewLookInput{ProjectID: "p1", Scheme: "dark"})
	if err != nil || res.IsError {
		t.Fatalf("res=%q err=%v", resultText(res), err)
	}
	if !slices.Equal(l.calls, []string{"draft p1", "preview-link p1 page"}) {
		t.Fatalf("calls = %v", l.calls)
	}
	if out.Target != "page" || out.Scheme != "dark" || !strings.Contains(resultText(res), "Nothing is live") {
		t.Fatalf("out=%+v text=%q", out, resultText(res))
	}
	for _, in := range []PreviewLookInput{{ProjectID: "p1", Target: "home"}, {ProjectID: "p1", Scheme: "blue"}, {}} {
		l.calls = nil
		if res, _, _ := previewLookHandler(l, "")(t.Context(), nil, in); !res.IsError || len(l.calls) != 0 {
			t.Fatalf("in=%+v was sent: %v", in, l.calls)
		}
	}
}

func TestPublishLookNeedsConfirm(t *testing.T) {
	l := newStubLook()
	res, _, _ := publishLookHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1"})
	if !res.IsError || len(l.calls) != 0 || !strings.Contains(resultText(res), "confirm=true") {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
	res, out, _ := publishLookHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1", Confirm: true})
	if res.IsError || out.PrimaryColor != "#112233" || !slices.Equal(l.calls, []string{"publish p1"}) || !strings.Contains(resultText(res), "skycloak_restore_previous_look") {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
}

func TestRestorePreviousLookNeedsConfirm(t *testing.T) {
	l := newStubLook()
	res, _, _ := restorePreviousLookHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1"})
	if !res.IsError || len(l.calls) != 0 {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
	res, _, _ = restorePreviousLookHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1", Confirm: true})
	if res.IsError || !slices.Equal(l.calls, []string{"restore p1"}) {
		t.Fatalf("res=%q calls=%v", resultText(res), l.calls)
	}
}

// Restoring a project that never changed its look is the API's 409, passed through.
func TestRestorePreviousLookConflict(t *testing.T) {
	l := newStubLook()
	l.err = &platform.APIError{StatusCode: 409, Code: "conflict", Message: "The project has no previous look."}
	res, _, _ := restorePreviousLookHandler(l)(t.Context(), nil, ConfirmLookInput{ProjectID: "p1", Confirm: true})
	if txt := resultText(res); !res.IsError || !strings.Contains(txt, "Conflict") || !strings.Contains(txt, "no previous look") {
		t.Fatalf("text %q", txt)
	}
}

// failingLook fails the test if any API method is called.
type failingLook struct {
	LookAPI
	t *testing.T
}

func (f failingLook) PublishLook(context.Context, string) (platform.Look, error) {
	f.t.Fatal("PublishLook called without confirm")
	return platform.Look{}, nil
}

func (f failingLook) RestorePreviousLook(context.Context, string) (platform.Look, error) {
	f.t.Fatal("RestorePreviousLook called without confirm")
	return platform.Look{}, nil
}

// Publish and restore, with confirm left out or false, refuse without calling the API.
func TestLiveLookToolsRefuseWithoutConfirm(t *testing.T) {
	api := failingLook{t: t}
	for name, h := range map[string]mcp.ToolHandlerFor[ConfirmLookInput, platform.Look]{
		"publish": publishLookHandler(api),
		"restore": restorePreviousLookHandler(api),
	} {
		for _, in := range []ConfirmLookInput{{ProjectID: "p1"}, {ProjectID: "p1", Confirm: false}} {
			res, _, err := h(t.Context(), nil, in)
			if err != nil || !res.IsError || !strings.Contains(resultText(res), "confirm=true") {
				t.Fatalf("%s: res=%q err=%v", name, resultText(res), err)
			}
		}
	}
	// Through a server, a call with no confirm argument at all is refused the same way.
	l := newStubLook()
	cs := lookSession(t, l)
	for _, name := range []string{"skycloak_publish_look", "skycloak_restore_previous_look"} {
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: map[string]any{"project_id": "p1"}})
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !res.IsError {
			t.Fatalf("%s: no confirm was accepted", name)
		}
	}
	if len(l.calls) != 0 {
		t.Fatalf("the API was called without confirm: %v", l.calls)
	}
}

func TestSaveLookDraftSetsBadge(t *testing.T) {
	l := newStubLook()
	l.look.ShowBadge, l.draft.Look.ShowBadge = true, true
	off := false
	res, out, err := saveLookDraftHandler(l)(t.Context(), nil, SaveLookDraftInput{ProjectID: "p1", ShowBadge: &off})
	if err != nil || res.IsError {
		t.Fatalf("res=%q err=%v", resultText(res), err)
	}
	if l.saved.ShowBadge || out.Look.ShowBadge || strings.Contains(resultText(res), "kept") {
		t.Fatalf("saved=%+v text=%q", l.saved, resultText(res))
	}
	// Left out, the draft's value is sent back unchanged.
	color := "#000000"
	if _, _, err := saveLookDraftHandler(l)(t.Context(), nil, SaveLookDraftInput{ProjectID: "p1", PrimaryColor: &color}); err != nil || !l.saved.ShowBadge {
		t.Fatalf("saved=%+v err=%v", l.saved, err)
	}
}

// keepsBadge answers a save as a server does that keeps the badge on.
type keepsBadge struct{ *stubLook }

func (k *keepsBadge) SaveLookDraft(ctx context.Context, p string, l platform.Look) (platform.LookDraft, error) {
	l.ShowBadge = true
	return k.stubLook.SaveLookDraft(ctx, p, l)
}

func TestSaveLookDraftReportsKeptBadge(t *testing.T) {
	l := &keepsBadge{newStubLook()}
	off := false
	res, out, _ := saveLookDraftHandler(l)(t.Context(), nil, SaveLookDraftInput{ProjectID: "p1", ShowBadge: &off})
	if res.IsError || !out.Look.ShowBadge || !strings.Contains(resultText(res), "The server kept show_badge at true.") {
		t.Fatalf("res=%q out=%+v", resultText(res), out.Look)
	}
}

func TestGetLookReturnsBadge(t *testing.T) {
	l := newStubLook()
	l.look.ShowBadge, l.look.MayRemoveBadge = true, false
	_, out, _ := getLookHandler(l)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if !out.ShowBadge || out.MayRemoveBadge {
		t.Fatalf("look = %+v", out)
	}
}

func TestLookLogoPosition(t *testing.T) {
	l := newStubLook()
	cs := lookSession(t, l)
	for _, position := range []string{"outside", "inside"} {
		res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{
			Name:      "skycloak_save_look_draft",
			Arguments: map[string]any{"project_id": "p1", "logo_position": position},
		})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError || l.saved.LogoPosition != position || !strings.Contains(resultText(res), "logo position "+position) {
			t.Fatalf("saved = %+v, text = %q", l.saved, resultText(res))
		}
	}
	l.calls = nil
	res, _, err := revertLookFieldHandler(l)(t.Context(), nil, RevertLookFieldInput{ProjectID: "p1", Field: "logoPosition"})
	if err != nil || res.IsError || !slices.Equal(l.calls, []string{"revert p1 logoPosition"}) {
		t.Fatalf("calls = %v, err = %v", l.calls, err)
	}
}

func TestLookWriteToolsInREADME(t *testing.T) {
	data, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	readme := string(data)
	for _, name := range lookWriteTools {
		_, rest, found := strings.Cut(readme, "| `"+name+"` |")
		row, _, _ := strings.Cut(rest, "\n")
		if !found || !strings.HasSuffix(row, "| yes |") {
			t.Errorf("README should list %s as a write tool", name)
		}
		if name == "skycloak_save_look_draft" && !strings.Contains(row, "`logo_position`") {
			t.Error("README should list logo_position for skycloak_save_look_draft")
		}
	}
}
