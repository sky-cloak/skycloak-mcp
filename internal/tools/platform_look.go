package tools

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// LookAPI is the part of the Platform client the look tools use: the look of a
// project's hosted sign-in page and emails, its draft and its presets.
type LookAPI interface {
	GetLook(ctx context.Context, projectID string) (platform.Look, error)
	GetLookDraft(ctx context.Context, projectID string) (platform.LookDraft, error)
	CreateLookPreviewLink(ctx context.Context, projectID string, look platform.Look, screen string) (platform.LookPreviewLink, error)
	SaveLookDraft(ctx context.Context, projectID string, look platform.Look) (platform.LookDraft, error)
	DiscardLookDraft(ctx context.Context, projectID string) (platform.LookDraft, error)
	ListLookChanges(ctx context.Context, projectID string) (platform.LookChanges, error)
	RevertLookField(ctx context.Context, projectID, field string) (platform.LookDraft, error)
	ListLookPresets(ctx context.Context, projectID string) ([]platform.LookPreset, error)
	ApplyLookPreset(ctx context.Context, projectID, presetID string) (platform.LookDraft, error)
	PublishLook(ctx context.Context, projectID string) (platform.Look, error)
	RestorePreviousLook(ctx context.Context, projectID string) (platform.Look, error)
	RemoveLogo(ctx context.Context, projectID string) (platform.Look, error)
	SetLookImage(ctx context.Context, projectID, kind, contentType string, data []byte) (platform.Look, error)
	RemoveLookImage(ctx context.Context, projectID, kind string) (platform.Look, error)
	UploadBackgroundImage(ctx context.Context, projectID, contentType string, data []byte) (platform.BackgroundImage, error)
	GetBackgroundImage(ctx context.Context, projectID string) (platform.BackgroundImage, error)
	DeleteBackgroundImage(ctx context.Context, projectID string) error
}

// notLive is said by every draft tool, so a model never reports a draft change as live.
const notLive = "Nothing is live until the draft is published with skycloak_publish_look."

func registerPlatformLook(s *mcp.Server, api LookAPI, allowWrites bool, consoleURL string) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_look",
		Description: "Read the live look of a project's hosted sign-in page and its emails: brand color, accent, background and text colors, font, layout, corners, logo position, product name, links, badge, logo and dark logo, and the contrast of the logo the dark page shows.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get look"},
	}, getLookHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_look_draft",
		Description: "Read a project's look draft: the look it would have once published, how many fields differ from the live look, the colors it gives the page in light and dark mode, how well each pair of colors reads, and the contrast of the logo the dark page shows. With no draft it is the live look with no changes. " + notLive,
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get look draft"},
	}, getLookDraftHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_look_changes",
		Description: "List each field in which a project's look draft differs from the live look, with the live and the draft value.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List look changes"},
	}, listLookChangesHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_look_presets",
		Description: "List the look presets a draft can start from (classic, ink, paper, lagoon, bloom), each with its colors and font, and the colors it gives the page in light and dark mode.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List look presets"},
	}, listLookPresetsHandler(api))

	addTool(s, &mcp.Tool{
		Name:        "skycloak_get_look_background_image",
		Description: "Read the background image of a project's look draft, which is the live one until the draft sets another: its type, size and dimensions. A draft with no image answers not found. The split and full layouts show it on the hosted sign-in pages once the draft is published.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get look background image"},
	}, getBackgroundImageHandler(api))

	if !allowWrites {
		return
	}
	addTool(s, &mcp.Tool{
		Name: "skycloak_save_look_draft",
		Description: "Change fields of a project's look draft: brand color, accent, background and text colors, font, layout, corners, logo position, product name, links and badge. Fields left out keep their draft value. " +
			"An empty accent, background or text color drops the override, so the color is derived from the brand color again; an empty product name removes it; an empty links list removes the links. show_badge false asks to hide the badge on the hosted sign-in pages; the server may keep it on, and the answer holds the value it kept. " +
			"The logo is not part of the draft and cannot be changed here. " + notLive,
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), IdempotentHint: true, Title: "Save look draft"},
	}, saveLookDraftHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_upload_look_background_image",
		Description: "Set the background image of a project's look draft from base64 bytes of a PNG or JPEG of at most 2 MB, replacing the draft's image. The file must really be of that type. The split and full layouts show it, and publishing either layout needs one. " + notLive,
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), IdempotentHint: true, Title: "Upload look background image"},
	}, uploadBackgroundImageHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_delete_look_background_image",
		Description: "Take the background image out of a project's look draft, so publishing the draft removes the live image too. A draft with no image is left as it is. " + notLive,
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), IdempotentHint: true, Title: "Delete look background image"},
	}, deleteBackgroundImageHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_revert_look_field",
		Description: "Set one field of a project's look draft back to its live value. " + notLive,
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), IdempotentHint: true, Title: "Revert look field"},
	}, revertLookFieldHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_discard_look_draft",
		Description: "Discard a project's look draft, so the draft is the live look again. The live look does not change.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), IdempotentHint: true, Title: "Discard look draft"},
	}, discardLookDraftHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_apply_look_preset",
		Description: "Write a preset's colors and font into a project's look draft. The logo, product name and links stay as they are. " + notLive,
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(false), IdempotentHint: true, Title: "Apply look preset"},
	}, applyLookPresetHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_preview_look",
		Description: "Return a link to the project's Look tab in the console, where the look draft shows on the sign-in page, the other hosted pages and the emails, with a one-line summary: draft or live, layout and contrast result. It returns no HTML. The link opens for a person signed in to the console, and the other pages and emails are picked in the Look tab, so every target gives the same console link. It also returns a draft preview link for the draft and the target asked for, with the time it expires. The draft link is read-only, needs no sign-in, can be shared, and works for 15 minutes; it cannot be taken back before then, so share it with care. Nothing is saved and nothing goes live. Give the person the links when they ask to see the look.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Preview look"},
	}, previewLookHandler(api, consoleURL))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_publish_look",
		Description: "Make a project's look draft the live look at once, on the hosted sign-in page and in the emails. The look it replaces is kept for skycloak_restore_previous_look. Ask the person first and pass confirm=true only once they agree.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), Title: "Publish look"},
	}, publishLookHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_restore_previous_look",
		Description: "Put back the look that was live before the last publish, restore or replacement; a second restore returns to where it began. The draft stays as it is. Changes the live page at once, so ask the person first and pass confirm=true only once they agree.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), Title: "Restore previous look"},
	}, restorePreviousLookHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_remove_project_logo",
		Description: "Remove a project's logo: the hosted sign-in pages and the emails sent from then on show the product name, or nothing, in its place. Takes effect at once and does not touch the look draft. The stored file is kept and its old address still serves it, so an email already sent keeps showing it. A project with no logo is left as it is. Needs confirm=true, given only after the person agrees. Returns the live look.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), IdempotentHint: true, Title: "Remove project logo"},
	}, removeProjectLogoHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_set_look_image",
		Description: "Set one image of a project's live look from base64 bytes of a PNG, JPEG or SVG of at most 512 KB: the logo, the square logo icon or the favicon, each for light or dark mode. Dark mode falls back to the light image, the logo icon to the logo and the favicon to the logo icon. The dark logo shows on the hosted sign-in pages only; emails keep the logo. Takes effect at once on the hosted sign-in pages and new emails and does not touch the look draft; every other image stays as it is. Needs confirm=true, given only after the person agrees. Returns the live look.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), IdempotentHint: true, Title: "Set look image"},
	}, setLookImageHandler(api))
	addTool(s, &mcp.Tool{
		Name:        "skycloak_remove_look_image",
		Description: "Remove one image of a project's live look: the logo, the square logo icon or the favicon, each for light or dark mode. The page then uses the fallback (dark mode the light image, the logo icon the logo, the favicon the logo icon). Takes effect at once and does not touch the look draft; the stored file is kept, so an email already sent keeps showing it. An image that is not set is left as it is. Needs confirm=true, given only after the person agrees. Returns the live look.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), DestructiveHint: ptr(true), IdempotentHint: true, Title: "Remove look image"},
	}, removeLookImageHandler(api))
}

func lookText(s string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: s}}}
}

// draftText says what the draft is, how far it is from the live look, which
// color pairs do not read, and that none of it is live.
func draftText(lead string, d platform.LookDraft) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\nDraft: %s.\n%d field(s) differ from the live look.", lead, d.Look, d.ChangeCount)
	for _, c := range d.Contrast {
		if !c.Passes {
			fmt.Fprintf(&b, "\nLow contrast (%s): %s on %s is %.2f, needs %.1f.", c.Mode, c.Foreground, c.Background, c.Ratio, c.Minimum)
		}
	}
	b.WriteString("\n" + notLive)
	return b.String()
}

func getLookHandler(api LookAPI) mcp.ToolHandlerFor[ProjectInput, platform.Look] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, platform.Look, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.Look{}, nil
		}
		l, err := api.GetLook(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.Look{}, nil
		}
		return lookText("Live look: " + l.String() + "."), l, nil
	}
}

func getLookDraftHandler(api LookAPI) mcp.ToolHandlerFor[ProjectInput, platform.LookDraft] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, platform.LookDraft, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.LookDraft{}, nil
		}
		d, err := api.GetLookDraft(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.LookDraft{}, nil
		}
		return lookText(draftText("Look draft.", d)), d, nil
	}
}

func listLookChangesHandler(api LookAPI) mcp.ToolHandlerFor[ProjectInput, platform.LookChanges] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, platform.LookChanges, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.LookChanges{}, nil
		}
		ch, err := api.ListLookChanges(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.LookChanges{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d change(s) in the draft.", ch.ChangeCount)
		for _, c := range ch.Changes {
			fmt.Fprintf(&b, "\n- %s: live %v, draft %v", c.Field, valueText(c.Live), valueText(c.Draft))
		}
		return lookText(b.String()), ch, nil
	}
}

// colorsText lists every color one mode gives the page.
func colorsText(c platform.LookColors) string {
	return fmt.Sprintf("page %s, card %s, text %s, link %s, focus %s, button %s, hover %s", c.Page, c.Card, c.Text, c.Link, c.Focus, c.Button, c.Hover)
}

func valueText(v any) string {
	if v == nil {
		return "(none)"
	}
	return fmt.Sprint(v)
}

// ListLookPresetsOutput is the structured preset list.
type ListLookPresetsOutput struct {
	Presets []platform.LookPreset `json:"presets"`
}

func listLookPresetsHandler(api LookAPI) mcp.ToolHandlerFor[ProjectInput, ListLookPresetsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, ListLookPresetsOutput, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), ListLookPresetsOutput{}, nil
		}
		ps, err := api.ListLookPresets(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), ListLookPresetsOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d preset(s).", len(ps))
		for _, p := range ps {
			fmt.Fprintf(&b, "\n- %s (%s): brand %s, accent %s, background %s, text %s, font %s", p.Name, p.ID, p.PrimaryColor, p.AccentColor, p.BackgroundColor, p.TextColor, p.Font)
			fmt.Fprintf(&b, "; light: %s; dark: %s", colorsText(p.Light), colorsText(p.Dark))
		}
		return lookText(b.String()), ListLookPresetsOutput{Presets: ps}, nil
	}
}

// SaveLookDraftInput is the input of skycloak_save_look_draft. Every field but
// the project is optional; one left out keeps the draft's value.
type SaveLookDraftInput struct {
	ProjectID       string               `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	PrimaryColor    *string              `json:"primary_color,omitempty" jsonschema:"the brand color of buttons and links, as # and six hex digits"`
	AccentColor     *string              `json:"accent_color,omitempty" jsonschema:"the color of links and focus rings, as # and six hex digits; empty to derive it from the brand color"`
	BackgroundColor *string              `json:"background_color,omitempty" jsonschema:"the page's background color, as # and six hex digits; empty to derive it"`
	TextColor       *string              `json:"text_color,omitempty" jsonschema:"the color of text, as # and six hex digits; empty to derive it"`
	Font            *string              `json:"font,omitempty" jsonschema:"system, inter, lato, merriweather, montserrat or roboto"`
	Layout          *string              `json:"layout,omitempty" jsonschema:"card, split or full"`
	Corners         *string              `json:"corners,omitempty" jsonschema:"rounded, square or pill"`
	LogoPosition    *string              `json:"logo_position,omitempty" jsonschema:"inside (default) or outside the card, above it"`
	ProductName     *string              `json:"product_name,omitempty" jsonschema:"the product name shown on the page and in the emails, at most 60 characters; empty for none"`
	Links           *[]platform.LookLink `json:"links,omitempty" jsonschema:"the links at the foot of the page and the emails, at most five, each an https address; empty for none. Replaces the whole list"`
	ShowBadge       *bool                `json:"show_badge,omitempty" jsonschema:"whether the hosted sign-in pages show the badge; false asks to hide it, and the server may keep it on, so read the value in the answer"`
}

func (in SaveLookDraftInput) empty() bool {
	return in.PrimaryColor == nil && in.AccentColor == nil && in.BackgroundColor == nil && in.TextColor == nil &&
		in.Font == nil && in.Layout == nil && in.Corners == nil && in.LogoPosition == nil && in.ProductName == nil && in.Links == nil && in.ShowBadge == nil
}

// apply lays the given fields over a draft's look.
func (in SaveLookDraftInput) apply(l platform.Look) platform.Look {
	set := func(dst *string, src *string) {
		if src != nil {
			*dst = strings.TrimSpace(*src)
		}
	}
	set(&l.PrimaryColor, in.PrimaryColor)
	set(&l.AccentColor, in.AccentColor)
	set(&l.BackgroundColor, in.BackgroundColor)
	set(&l.TextColor, in.TextColor)
	set(&l.Font, in.Font)
	set(&l.Layout, in.Layout)
	set(&l.Corners, in.Corners)
	set(&l.LogoPosition, in.LogoPosition)
	set(&l.ProductName, in.ProductName)
	if in.Links != nil {
		l.Links = slices.Clone(*in.Links)
	}
	if in.ShowBadge != nil {
		l.ShowBadge = *in.ShowBadge
	}
	return l
}

func saveLookDraftHandler(api LookAPI) mcp.ToolHandlerFor[SaveLookDraftInput, platform.LookDraft] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SaveLookDraftInput) (*mcp.CallToolResult, platform.LookDraft, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.LookDraft{}, nil
		case in.empty():
			return errResult("Give at least one field to change, such as primary_color or font."), platform.LookDraft{}, nil
		}
		// The API replaces the whole draft, so the fields not given are read first and sent back.
		cur, err := api.GetLookDraft(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.LookDraft{}, nil
		}
		d, err := api.SaveLookDraft(ctx, in.ProjectID, in.apply(cur.Look))
		if err != nil {
			return platformToolError(err), platform.LookDraft{}, nil
		}
		lead := "Saved the look draft."
		if in.ShowBadge != nil && *in.ShowBadge != d.Look.ShowBadge {
			lead += " The server kept show_badge at " + strconv.FormatBool(d.Look.ShowBadge) + "."
		}
		return lookText(draftText(lead, d)), d, nil
	}
}

// RevertLookFieldInput is the input of skycloak_revert_look_field.
type RevertLookFieldInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Field     string `json:"field" jsonschema:"the field to set back: primaryColor, accentColor, backgroundColor, textColor, font, layout, corners, logoPosition, productName, links or showBadge"`
}

func revertLookFieldHandler(api LookAPI) mcp.ToolHandlerFor[RevertLookFieldInput, platform.LookDraft] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in RevertLookFieldInput) (*mcp.CallToolResult, platform.LookDraft, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.LookDraft{}, nil
		case !slices.Contains(platform.LookFields, in.Field):
			return errResult("field must be one of " + strings.Join(platform.LookFields, ", ")), platform.LookDraft{}, nil
		}
		d, err := api.RevertLookField(ctx, in.ProjectID, in.Field)
		if err != nil {
			return platformToolError(err), platform.LookDraft{}, nil
		}
		return lookText(draftText("Set "+in.Field+" back to its live value.", d)), d, nil
	}
}

func discardLookDraftHandler(api LookAPI) mcp.ToolHandlerFor[ProjectInput, platform.LookDraft] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ProjectInput) (*mcp.CallToolResult, platform.LookDraft, error) {
		if in.ProjectID == "" {
			return errResult("project_id is required"), platform.LookDraft{}, nil
		}
		d, err := api.DiscardLookDraft(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.LookDraft{}, nil
		}
		return lookText("Discarded the look draft; the draft is the live look again. The live look did not change."), d, nil
	}
}

// ApplyLookPresetInput is the input of skycloak_apply_look_preset.
type ApplyLookPresetInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	PresetID  string `json:"preset_id" jsonschema:"the preset: classic, ink, paper, lagoon or bloom"`
}

func applyLookPresetHandler(api LookAPI) mcp.ToolHandlerFor[ApplyLookPresetInput, platform.LookDraft] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ApplyLookPresetInput) (*mcp.CallToolResult, platform.LookDraft, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.LookDraft{}, nil
		case !slices.Contains(platform.LookPresetIDs, in.PresetID):
			return errResult("preset_id must be one of " + strings.Join(platform.LookPresetIDs, ", ")), platform.LookDraft{}, nil
		}
		d, err := api.ApplyLookPreset(ctx, in.ProjectID, in.PresetID)
		if err != nil {
			return platformToolError(err), platform.LookDraft{}, nil
		}
		return lookText(draftText("Applied the "+in.PresetID+" preset to the look draft.", d)), d, nil
	}
}

// PreviewLookInput is the input of skycloak_preview_look.
type PreviewLookInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Target    string `json:"target,omitempty" jsonschema:"what to render: page (the sign-in page, the default), sign_up, password_reset, two_step_code, email_code, email_reset or email_invite"`
	Scheme    string `json:"scheme,omitempty" jsonschema:"light or dark; left out, it follows the device"`
}

// PreviewLookOutput is the link to the Look tab and the summary of the draft.
type PreviewLookOutput struct {
	Target      string `json:"target"`
	Scheme      string `json:"scheme,omitempty"`
	ConsoleURL  string `json:"console_url,omitempty" jsonschema:"link to the project's Look tab in the console; it opens for a person signed in to the console; empty when the server has no console address"`
	DraftURL    string `json:"draft_preview_url,omitempty" jsonschema:"link that shows the look draft on the target in a browser; read-only, needs no sign-in, can be shared and works for 15 minutes; empty when it could not be made"`
	DraftExpiry string `json:"draft_preview_expires_at,omitempty" jsonschema:"when the draft preview link stops working, as an RFC 3339 time"`
	Status      string `json:"status" jsonschema:"draft when the look draft differs from the live look, live when it does not"`
	ChangeCount int    `json:"change_count" jsonschema:"how many fields differ from the live look"`
	Layout      string `json:"layout" jsonschema:"the layout of the look draft"`
	Contrast    string `json:"contrast" jsonschema:"pass when every pair of colors reads, otherwise fail"`
	Summary     string `json:"summary" jsonschema:"one line: draft or live, layout and contrast result"`
}

func previewLookHandler(api LookAPI, consoleURL string) mcp.ToolHandlerFor[PreviewLookInput, PreviewLookOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in PreviewLookInput) (*mcp.CallToolResult, PreviewLookOutput, error) {
		if in.Target == "" {
			in.Target = "page"
		}
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), PreviewLookOutput{}, nil
		case !slices.Contains(platform.LookPreviewTargets, in.Target):
			return errResult("target must be one of " + strings.Join(platform.LookPreviewTargets, ", ")), PreviewLookOutput{}, nil
		case in.Scheme != "" && in.Scheme != "light" && in.Scheme != "dark":
			return errResult("scheme must be light or dark, or left out"), PreviewLookOutput{}, nil
		}
		d, err := api.GetLookDraft(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), PreviewLookOutput{}, nil
		}
		out := PreviewLookOutput{
			Target:      in.Target,
			Scheme:      in.Scheme,
			ConsoleURL:  lookTabLink(consoleURL, in.ProjectID),
			Status:      "live",
			ChangeCount: d.ChangeCount,
			Layout:      d.Look.Layout,
			Contrast:    "pass",
		}
		if d.ChangeCount > 0 {
			out.Status = "draft"
		}
		for _, c := range d.Contrast {
			if !c.Passes {
				out.Contrast = "fail"
				break
			}
		}
		out.Summary = fmt.Sprintf("Look %s (%d field(s) differ from the live look), layout %s, contrast %s.", out.Status, out.ChangeCount, out.Layout, out.Contrast)
		text := out.Summary
		if out.ConsoleURL != "" {
			text += "\nOpen the Look tab in the console, signed in, to see it on each page and email: " + out.ConsoleURL
		} else {
			text += "\nThe server has no console address, so there is no link; open the project's Look tab in the console."
		}
		link, err := api.CreateLookPreviewLink(ctx, in.ProjectID, d.Look, in.Target)
		if err != nil {
			text += "\nThe draft preview link could not be made: " + err.Error()
		} else {
			out.DraftURL, out.DraftExpiry = link.URL, link.ExpiresAt
			text += "\nOpen the draft on this " + in.Target + " screen in any browser, no sign-in needed, read-only, shareable, until " + link.ExpiresAt + " (15 minutes): " + link.URL
		}
		return lookText(text + "\n" + notLive), out, nil
	}
}

// ConfirmLookInput is the input of the tools that change the live look.
type ConfirmLookInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Confirm   bool   `json:"confirm" jsonschema:"true only once the person has agreed to change the live look"`
}

func publishLookHandler(api LookAPI) mcp.ToolHandlerFor[ConfirmLookInput, platform.Look] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ConfirmLookInput) (*mcp.CallToolResult, platform.Look, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.Look{}, nil
		case !in.Confirm:
			return errResult("Refusing to publish: the live sign-in page and emails would change at once. Ask the person, then call again with confirm=true."), platform.Look{}, nil
		}
		l, err := api.PublishLook(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.Look{}, nil
		}
		return lookText("Published. Live look: " + l.String() + ". To undo, call skycloak_restore_previous_look."), l, nil
	}
}

func removeProjectLogoHandler(api LookAPI) mcp.ToolHandlerFor[ConfirmLookInput, platform.Look] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ConfirmLookInput) (*mcp.CallToolResult, platform.Look, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.Look{}, nil
		case !in.Confirm:
			return errResult("Refusing to remove the logo: the live sign-in page and emails would change at once, and no tool puts the logo back. Ask the person, then call again with confirm=true."), platform.Look{}, nil
		}
		l, err := api.RemoveLogo(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.Look{}, nil
		}
		return lookText("The project has no logo now. Live look: " + l.String() + "."), l, nil
	}
}

func restorePreviousLookHandler(api LookAPI) mcp.ToolHandlerFor[ConfirmLookInput, platform.Look] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ConfirmLookInput) (*mcp.CallToolResult, platform.Look, error) {
		switch {
		case in.ProjectID == "":
			return errResult("project_id is required"), platform.Look{}, nil
		case !in.Confirm:
			return errResult("Refusing to restore: the live sign-in page and emails would change at once. Ask the person, then call again with confirm=true."), platform.Look{}, nil
		}
		l, err := api.RestorePreviousLook(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), platform.Look{}, nil
		}
		return lookText("Restored the previous look. Live look: " + l.String() + "."), l, nil
	}
}
