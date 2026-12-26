package platform

import (
	"bytes"
	"context"
	"fmt"
	"image"
	_ "image/jpeg" // register the decoders GetBackgroundImage reads sizes with
	_ "image/png"
	"net/http"
	"time"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// LookLink is a link at the foot of a project's sign-in page and emails.
type LookLink struct {
	Label string `json:"label" jsonschema:"the link's text, 1 to 40 characters"`
	URL   string `json:"url" jsonschema:"where it leads, an https address"`
}

// Look is how a project's hosted sign-in page and its emails look.
type Look struct {
	PrimaryColor    string     `json:"primary_color" jsonschema:"the brand color of buttons and links, as # and six hex digits"`
	AccentColor     string     `json:"accent_color,omitempty" jsonschema:"the color of highlights and focus rings"`
	BackgroundColor string     `json:"background_color,omitempty" jsonschema:"the page's background color"`
	TextColor       string     `json:"text_color,omitempty" jsonschema:"the color of text"`
	Font            string     `json:"font,omitempty" jsonschema:"the typeface: system, inter, lato, merriweather, montserrat or roboto"`
	Layout          string     `json:"layout,omitempty" jsonschema:"the page's shape: card, split or full"`
	Corners         string     `json:"corners,omitempty" jsonschema:"the corner style: rounded, square or pill"`
	LogoPosition    string     `json:"logo_position,omitempty" jsonschema:"inside (default) or outside the card, above it"`
	ProductName     string     `json:"product_name,omitempty" jsonschema:"the product name shown on the page and in the emails"`
	Links           []LookLink `json:"links" jsonschema:"the links at the foot of the page and the emails"`
	ShowBadge       bool       `json:"show_badge" jsonschema:"whether the hosted sign-in pages show the badge; this is the value the server keeps, which may stay true when the setting cannot be turned off"`
	MayRemoveBadge  bool       `json:"may_remove_badge" jsonschema:"whether the badge can be turned off; read-only"`
	LogoURL         string     `json:"logo_url,omitempty" jsonschema:"where the live logo is served; the draft cannot change it"`
	LogoDarkURL     string     `json:"logo_dark_url,omitempty" jsonschema:"where the live logo for dark mode is served; empty when not set"`

	// DarkPageLogoContrast is nil when there is no logo or its colors cannot be worked out.
	DarkPageLogoContrast *LookContrast `json:"dark_page_logo_contrast,omitempty" jsonschema:"how well the logo the dark sign-in page shows (the dark logo when set, otherwise the logo) reads on the dark page color; left out when there is no logo or its colors cannot be worked out"`

	LogoIconURL     string `json:"logo_icon_url,omitempty" jsonschema:"where the live logo icon for light mode is served; empty when not set"`
	LogoIconDarkURL string `json:"logo_icon_dark_url,omitempty" jsonschema:"where the live logo icon for dark mode is served; empty when not set"`
	FaviconURL      string `json:"favicon_url,omitempty" jsonschema:"where the live favicon for light mode is served; empty when not set"`
	FaviconDarkURL  string `json:"favicon_dark_url,omitempty" jsonschema:"where the live favicon for dark mode is served; empty when not set"`
	UpdatedAt       string `json:"updated_at,omitempty" jsonschema:"when the look last changed"`
}

// LookColors are the colors one mode of a draft gives the sign-in page.
type LookColors struct {
	Page   string `json:"page"`
	Card   string `json:"card"`
	Text   string `json:"text"`
	Link   string `json:"link"`
	Focus  string `json:"focus"`
	Button string `json:"button"`
	Hover  string `json:"hover"`
}

// LookPalette is a draft's colors in light and dark mode.
type LookPalette struct {
	Light LookColors `json:"light"`
	Dark  LookColors `json:"dark"`
}

// LookContrast is how well one color of the draft reads on another.
type LookContrast struct {
	Mode       string  `json:"mode" jsonschema:"light or dark"`
	Foreground string  `json:"foreground" jsonschema:"the color read"`
	Background string  `json:"background" jsonschema:"what it is read on"`
	Ratio      float32 `json:"ratio"`
	Minimum    float32 `json:"minimum"`
	Passes     bool    `json:"passes"`
}

// LookDraft is a project's look draft and how far it is from the live look.
type LookDraft struct {
	Look        Look           `json:"look" jsonschema:"the look the project would have once the draft is published"`
	ChangeCount int            `json:"change_count" jsonschema:"how many fields differ from the live look"`
	Palette     LookPalette    `json:"palette" jsonschema:"the colors the draft gives the sign-in page"`
	Contrast    []LookContrast `json:"contrast" jsonschema:"how well each pair of colors reads"`
}

// LookChange is one field in which the draft differs from the live look.
type LookChange struct {
	Field string `json:"field"`
	Live  any    `json:"live" jsonschema:"the live value"`
	Draft any    `json:"draft" jsonschema:"the draft's value"`
}

// LookChanges are the fields of the draft that differ from the live look.
type LookChanges struct {
	ChangeCount int          `json:"change_count"`
	Changes     []LookChange `json:"changes"`
}

// LookPreset is a named look a draft can start from.
type LookPreset struct {
	ID              string     `json:"id"`
	Name            string     `json:"name"`
	PrimaryColor    string     `json:"primary_color"`
	AccentColor     string     `json:"accent_color"`
	BackgroundColor string     `json:"background_color"`
	TextColor       string     `json:"text_color"`
	Font            string     `json:"font"`
	Light           LookColors `json:"light" jsonschema:"the colors a sign-in page shows in light mode with the preset applied"`
	Dark            LookColors `json:"dark" jsonschema:"the colors a sign-in page shows in dark mode with the preset applied"`
}

// LookFields are the fields a draft can differ in, as revert takes them.
var LookFields = []string{"primaryColor", "accentColor", "backgroundColor", "textColor", "font", "layout", "corners", "logoPosition", "productName", "links", "showBadge"}

// LookPresetIDs are the presets a draft can start from.
var LookPresetIDs = []string{"classic", "ink", "paper", "lagoon", "bloom"}

// LookPreviewTargets are what a preview can render.
var LookPreviewTargets = []string{"page", "sign_up", "password_reset", "two_step_code", "email_code", "email_reset", "email_invite"}

func lookFromAPI(b *platformclient.Branding) Look {
	out := Look{
		PrimaryColor:    b.PrimaryColor,
		AccentColor:     b.AccentColor,
		BackgroundColor: b.BackgroundColor,
		TextColor:       b.TextColor,
		Font:            string(b.Font),
		Layout:          string(b.Layout),
		Corners:         string(b.Corners),
		LogoPosition:    deref((*string)(b.LogoPosition)),
		ProductName:     deref(b.ProductName),
		LogoURL:         deref(b.LogoUrl),
		LogoDarkURL:     nullableString(b.LogoDarkUrl),
		LogoIconURL:     nullableString(b.LogoIconUrl),
		LogoIconDarkURL: nullableString(b.LogoIconDarkUrl),
		FaviconURL:      nullableString(b.FaviconUrl),
		FaviconDarkURL:  nullableString(b.FaviconDarkUrl),
		Links:           []LookLink{},
		ShowBadge:       b.ShowBadge == nil || *b.ShowBadge,
		MayRemoveBadge:  b.MayRemoveBadge != nil && *b.MayRemoveBadge,
	}
	for _, l := range b.Links {
		out.Links = append(out.Links, LookLink{Label: l.Label, URL: l.Url})
	}
	if c, err := b.DarkPageLogoContrast.Get(); err == nil {
		lc := contrastFromAPI(c)
		out.DarkPageLogoContrast = &lc
	}
	if b.UpdatedAt != nil {
		out.UpdatedAt = b.UpdatedAt.UTC().Format(time.RFC3339)
	}
	return out
}

func linksToAPI(links []LookLink) []platformclient.BrandingLink {
	out := []platformclient.BrandingLink{}
	for _, l := range links {
		out = append(out, platformclient.BrandingLink{Label: l.Label, Url: l.URL})
	}
	return out
}

func optional(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// lookToAPI is a look as a whole branding, which a preview renders.
func lookToAPI(l Look) platformclient.Branding {
	return platformclient.Branding{
		PrimaryColor:    l.PrimaryColor,
		AccentColor:     l.AccentColor,
		BackgroundColor: l.BackgroundColor,
		TextColor:       l.TextColor,
		Font:            platformclient.Font(l.Font),
		Layout:          platformclient.BrandingLayout(l.Layout),
		Corners:         platformclient.BrandingCorners(l.Corners),
		LogoPosition:    (*platformclient.BrandingLogoPosition)(optional(l.LogoPosition)),
		ProductName:     optional(l.ProductName),
		Links:           linksToAPI(l.Links),
		ShowBadge:       &l.ShowBadge,
	}
}

// lookToDraftInput is a look as a draft save takes it: an empty accent,
// background or text color, layout or corner style is left out, which the API
// reads as its default.
func lookToDraftInput(l Look) platformclient.BrandingDraftInput {
	in := platformclient.BrandingDraftInput{
		PrimaryColor:    l.PrimaryColor,
		AccentColor:     optional(l.AccentColor),
		BackgroundColor: optional(l.BackgroundColor),
		TextColor:       optional(l.TextColor),
		Font:            platformclient.Font(l.Font),
		LogoPosition:    (*platformclient.BrandingLogoPosition)(optional(l.LogoPosition)),
		ProductName:     optional(l.ProductName),
		Links:           linksToAPI(l.Links),
		ShowBadge:       &l.ShowBadge,
	}
	if l.Layout != "" {
		v := platformclient.BrandingLayout(l.Layout)
		in.Layout = &v
	}
	if l.Corners != "" {
		v := platformclient.BrandingCorners(l.Corners)
		in.Corners = &v
	}
	return in
}

func colorsFromAPI(c platformclient.BrandingPaletteColors) LookColors {
	return LookColors{Page: c.Page, Card: c.Card, Text: c.Text, Link: c.Link, Focus: c.Focus, Button: c.Button, Hover: c.Hover}
}

func contrastFromAPI(c platformclient.BrandingContrast) LookContrast {
	return LookContrast{
		Mode: string(c.Mode), Foreground: c.Foreground, Background: c.Background,
		Ratio: c.Ratio, Minimum: c.Minimum, Passes: c.Passes,
	}
}

func draftFromAPI(d *platformclient.BrandingDraft) LookDraft {
	out := LookDraft{
		Look:        lookFromAPI(&d.Branding),
		ChangeCount: int(d.ChangeCount),
		Palette:     LookPalette{Light: colorsFromAPI(d.Palette.Light), Dark: colorsFromAPI(d.Palette.Dark)},
		Contrast:    []LookContrast{},
	}
	for _, c := range d.Contrast {
		out.Contrast = append(out.Contrast, contrastFromAPI(c))
	}
	return out
}

// project resolves the workspace and parses a project ID, which every look call needs.
func (c *Client) project(ctx context.Context, projectID string) (platformclient.Id, platformclient.Id, error) {
	pid, err := parseID("project_id", projectID)
	if err != nil {
		return platformclient.Id{}, platformclient.Id{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return platformclient.Id{}, platformclient.Id{}, err
	}
	return ws, pid, nil
}

// GetLook reads a project's live look.
func (c *Client) GetLook(ctx context.Context, projectID string) (Look, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	resp, err := c.gen.ProjectBrandingReadWithResponse(ctx, ws, pid)
	if err != nil {
		return Look{}, err
	}
	if resp.JSON200 == nil {
		return Look{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return lookFromAPI(resp.JSON200), nil
}

// GetLookDraft reads a project's look draft, which is the live look when it has none.
func (c *Client) GetLookDraft(ctx context.Context, projectID string) (LookDraft, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookDraft{}, err
	}
	resp, err := c.gen.ProjectBrandingDraftReadWithResponse(ctx, ws, pid)
	if err != nil {
		return LookDraft{}, err
	}
	if resp.JSON200 == nil {
		return LookDraft{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return draftFromAPI(resp.JSON200), nil
}

// SaveLookDraft replaces a project's look draft. The live look does not change.
func (c *Client) SaveLookDraft(ctx context.Context, projectID string, look Look) (LookDraft, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookDraft{}, err
	}
	resp, err := c.gen.ProjectBrandingDraftSaveWithResponse(ctx, ws, pid, lookToDraftInput(look))
	if err != nil {
		return LookDraft{}, err
	}
	if resp.JSON200 == nil {
		return LookDraft{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return draftFromAPI(resp.JSON200), nil
}

// DiscardLookDraft drops a project's look draft, so the draft is the live look again.
func (c *Client) DiscardLookDraft(ctx context.Context, projectID string) (LookDraft, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookDraft{}, err
	}
	resp, err := c.gen.ProjectBrandingDraftDiscardWithResponse(ctx, ws, pid)
	if err != nil {
		return LookDraft{}, err
	}
	if resp.JSON200 == nil {
		return LookDraft{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return draftFromAPI(resp.JSON200), nil
}

// ListLookChanges lists the fields in which the draft differs from the live look.
func (c *Client) ListLookChanges(ctx context.Context, projectID string) (LookChanges, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookChanges{}, err
	}
	resp, err := c.gen.ProjectBrandingChangesListWithResponse(ctx, ws, pid)
	if err != nil {
		return LookChanges{}, err
	}
	if resp.JSON200 == nil {
		return LookChanges{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	out := LookChanges{ChangeCount: int(resp.JSON200.ChangeCount), Changes: []LookChange{}}
	for _, ch := range resp.JSON200.Changes {
		var live any
		if ch.Live.IsSpecified() && !ch.Live.IsNull() {
			live, _ = ch.Live.Get()
		}
		out.Changes = append(out.Changes, LookChange{Field: string(ch.Field), Live: live, Draft: ch.Draft})
	}
	return out, nil
}

// RevertLookField sets one field of the draft back to its live value.
func (c *Client) RevertLookField(ctx context.Context, projectID, field string) (LookDraft, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookDraft{}, err
	}
	resp, err := c.gen.ProjectBrandingDraftRevertWithResponse(ctx, ws, pid, platformclient.BrandingRevert{Field: platformclient.BrandingField(field)})
	if err != nil {
		return LookDraft{}, err
	}
	if resp.JSON200 == nil {
		return LookDraft{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return draftFromAPI(resp.JSON200), nil
}

// ListLookPresets lists the presets a draft can start from.
func (c *Client) ListLookPresets(ctx context.Context, projectID string) ([]LookPreset, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return nil, err
	}
	resp, err := c.gen.ProjectBrandingPresetsListWithResponse(ctx, ws, pid)
	if err != nil {
		return nil, err
	}
	if resp.JSON200 == nil {
		return nil, c.statusError(resp.HTTPResponse, resp.Body)
	}
	out := []LookPreset{}
	for _, p := range resp.JSON200.Presets {
		out = append(out, LookPreset{
			ID: string(p.Id), Name: p.Name, PrimaryColor: p.PrimaryColor, AccentColor: p.AccentColor,
			BackgroundColor: p.BackgroundColor, TextColor: p.TextColor, Font: string(p.Font),
			Light: colorsFromAPI(p.Light), Dark: colorsFromAPI(p.Dark),
		})
	}
	return out, nil
}

// ApplyLookPreset writes a preset's colors and font into the draft.
func (c *Client) ApplyLookPreset(ctx context.Context, projectID, presetID string) (LookDraft, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookDraft{}, err
	}
	resp, err := c.gen.ProjectBrandingPresetsApplyWithResponse(ctx, ws, pid, platformclient.BrandingPresetApply{PresetId: platformclient.BrandingPresetId(presetID)})
	if err != nil {
		return LookDraft{}, err
	}
	if resp.JSON200 == nil {
		return LookDraft{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return draftFromAPI(resp.JSON200), nil
}

// PreviewLook renders a page or email with look and saves nothing. It answers
// one HTML document. scheme is light, dark or empty to follow the device.
func (c *Client) PreviewLook(ctx context.Context, projectID string, look Look, target, scheme string) (string, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return "", err
	}
	body := platformclient.BrandingPreview{Branding: lookToAPI(look), Target: platformclient.PreviewTarget(target)}
	if scheme != "" {
		s := platformclient.PreviewScheme(scheme)
		body.Scheme = &s
	}
	resp, err := c.gen.ProjectBrandingPreviewWithResponse(ctx, ws, pid, body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode() != 200 {
		return "", c.statusError(resp.HTTPResponse, resp.Body)
	}
	return string(resp.Body), nil
}

// LookPreviewLink is a link that shows a draft look on one screen in a browser.
type LookPreviewLink struct {
	URL       string `json:"url"`
	ExpiresAt string `json:"expires_at"`
}

// CreateLookPreviewLink makes a link that shows look on one screen, which is one
// of LookPreviewTargets, and saves nothing. The link needs no sign-in and stops
// working when ExpiresAt passes.
func (c *Client) CreateLookPreviewLink(ctx context.Context, projectID string, look Look, screen string) (LookPreviewLink, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return LookPreviewLink{}, err
	}
	body := platformclient.BrandingPreviewLinkRequest{Branding: lookToAPI(look), Screen: platformclient.PreviewLinkScreen(screen)}
	resp, err := c.gen.ProjectBrandingCreatePreviewLinkWithResponse(ctx, ws, pid, body)
	if err != nil {
		return LookPreviewLink{}, err
	}
	if resp.JSON200 == nil {
		return LookPreviewLink{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return LookPreviewLink{URL: resp.JSON200.Url, ExpiresAt: resp.JSON200.ExpiresAt.UTC().Format(time.RFC3339)}, nil
}

// PublishLook makes the draft the live look and keeps the one it replaces for a restore.
func (c *Client) PublishLook(ctx context.Context, projectID string) (Look, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	resp, err := c.gen.ProjectBrandingPublishWithResponse(ctx, ws, pid)
	if err != nil {
		return Look{}, err
	}
	if resp.JSON200 == nil {
		return Look{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return lookFromAPI(resp.JSON200), nil
}

// RestorePreviousLook puts back the look that was live before the last change to it.
func (c *Client) RestorePreviousLook(ctx context.Context, projectID string) (Look, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	resp, err := c.gen.ProjectBrandingRestorePreviousWithResponse(ctx, ws, pid)
	if err != nil {
		return Look{}, err
	}
	if resp.JSON200 == nil {
		return Look{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return lookFromAPI(resp.JSON200), nil
}

// RemoveLogo clears a project's live logo and returns the look as it now is. The
// stored file is kept. A project with no logo answers the same.
func (c *Client) RemoveLogo(ctx context.Context, projectID string) (Look, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return Look{}, err
	}
	resp, err := c.gen.ProjectBrandingDeleteLogoWithResponse(ctx, ws, pid)
	if err != nil {
		return Look{}, err
	}
	if resp.JSON200 == nil {
		return Look{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return lookFromAPI(resp.JSON200), nil
}

// String names a look in one line, for tool text.
func (l Look) String() string {
	s := fmt.Sprintf("brand color %s, accent %s, background %s, text %s, font %s, layout %s, corners %s",
		l.PrimaryColor, l.AccentColor, l.BackgroundColor, l.TextColor, l.Font, l.Layout, l.Corners)
	if l.LogoPosition != "" {
		s += ", logo position " + l.LogoPosition
	}
	if l.ProductName != "" {
		s += ", product name " + l.ProductName
	}
	if len(l.Links) > 0 {
		s += fmt.Sprintf(", %d link(s)", len(l.Links))
	}
	if !l.ShowBadge {
		s += ", badge off"
	}
	if l.LogoURL != "" {
		s += ", logo " + l.LogoURL
	}
	if l.LogoDarkURL != "" {
		s += ", dark logo " + l.LogoDarkURL
	}
	if c := l.DarkPageLogoContrast; c != nil {
		shown, result := "logo", "fails"
		if l.LogoDarkURL != "" {
			shown = "dark logo"
		}
		if c.Passes {
			result = "passes"
		}
		s += fmt.Sprintf(", %s contrast on the dark page %.2f (needs %.1f, %s)", shown, c.Ratio, c.Minimum, result)
	}
	for _, img := range []struct{ name, url string }{{"logo icon", l.LogoIconURL}, {"dark logo icon", l.LogoIconDarkURL}, {"favicon", l.FaviconURL}, {"dark favicon", l.FaviconDarkURL}} {
		if img.url != "" {
			s += ", " + img.name + " " + img.url
		}
	}
	return s
}

// BackgroundImage is a project's draft background image, as stored.
type BackgroundImage struct {
	ContentType string `json:"content_type" jsonschema:"image/png or image/jpeg"`
	Width       int    `json:"width" jsonschema:"the image's width in pixels"`
	Height      int    `json:"height" jsonschema:"the image's height in pixels"`
	Size        int    `json:"size" jsonschema:"the file's size in bytes"`
}

// MaxBackgroundImageBytes is the largest background image the API takes.
const MaxBackgroundImageBytes = 2 << 20

// UploadBackgroundImage stores data, a PNG or JPEG of the given content type, as
// the draft's background image. The live look does not change until a publish.
func (c *Client) UploadBackgroundImage(ctx context.Context, projectID, contentType string, data []byte) (BackgroundImage, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return BackgroundImage{}, err
	}
	resp, err := c.gen.ProjectBrandingBackgroundImageUploadWithBodyWithResponse(ctx, ws, pid, contentType, bytes.NewReader(data))
	if err != nil {
		return BackgroundImage{}, err
	}
	if resp.JSON200 == nil {
		return BackgroundImage{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	return BackgroundImage{
		ContentType: string(resp.JSON200.ContentType),
		Width:       int(resp.JSON200.Width),
		Height:      int(resp.JSON200.Height),
		Size:        int(resp.JSON200.Size),
	}, nil
}

// GetBackgroundImage reads the file of the draft's background image, which is
// the live one until the draft sets another, and says what it is. A draft with
// no image answers the API's 404.
func (c *Client) GetBackgroundImage(ctx context.Context, projectID string) (BackgroundImage, error) {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return BackgroundImage{}, err
	}
	resp, err := c.gen.ProjectBrandingBackgroundImageReadWithResponse(ctx, ws, pid)
	if err != nil {
		return BackgroundImage{}, err
	}
	if resp.StatusCode() != http.StatusOK {
		return BackgroundImage{}, c.statusError(resp.HTTPResponse, resp.Body)
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(resp.Body))
	if err != nil {
		return BackgroundImage{}, fmt.Errorf("read the background image: %w", err)
	}
	return BackgroundImage{
		ContentType: resp.HTTPResponse.Header.Get("Content-Type"),
		Width:       cfg.Width,
		Height:      cfg.Height,
		Size:        len(resp.Body),
	}, nil
}

// DeleteBackgroundImage takes the background image out of the draft. A draft
// with none answers the same.
func (c *Client) DeleteBackgroundImage(ctx context.Context, projectID string) error {
	ws, pid, err := c.project(ctx, projectID)
	if err != nil {
		return err
	}
	resp, err := c.gen.ProjectBrandingBackgroundImageDeleteWithResponse(ctx, ws, pid)
	if err != nil {
		return err
	}
	if resp.StatusCode() != http.StatusNoContent {
		return c.statusError(resp.HTTPResponse, resp.Body)
	}
	return nil
}
