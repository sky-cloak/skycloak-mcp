package tools

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/google/uuid"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// appTypes are the kinds of app that can be created: one that keeps a client
// secret (a server), and one that cannot (a browser or mobile app).
var appTypes = []string{"confidential", "public"}

func registerPlatformApps(s *mcp.Server, api PlatformAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_project_apps",
		Description: "List the apps of one project, with each app's client ID, type, redirect URIs and post-logout redirect URIs. Client secrets are never listed.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List project apps"},
	}, listProjectAppsHandler(api))
	if allowWrites {
		addTool(s, &mcp.Tool{
			Name:        "skycloak_create_app",
			Description: "Create an app in a project: a name, a type (confidential for a server that can keep a secret, public for a browser or mobile app) the redirect URIs users are sent back to after sign-in, and optionally post-logout redirect URIs, the addresses users are sent back to after sign-out. A post-logout address must match exactly what the app sends at sign-out, with no slash added or removed. A confidential app's client secret is returned once and is not shown again, so store it now. The result includes a connection template with the issuer, client ID and redirect URIs.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), Title: "Create app"},
		}, createAppHandler(api))
	}
}

// ListProjectAppsInput is the input of skycloak_list_project_apps.
type ListProjectAppsInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID"`
}

// ListProjectAppsOutput is the structured app list.
type ListProjectAppsOutput struct {
	Apps []platform.App `json:"apps"`
}

// CreateAppInput is the input of skycloak_create_app.
type CreateAppInput struct {
	ProjectID              string   `json:"project_id" jsonschema:"the project ID"`
	Name                   string   `json:"name" jsonschema:"the app's name, shown to users on the sign-in page"`
	Type                   string   `json:"type" jsonschema:"confidential for an app that can keep a client secret, such as a server, or public for one that cannot, such as a browser or mobile app. Permanent."`
	RedirectURIs           []string `json:"redirect_uris" jsonschema:"the exact addresses users are sent back to after sign-in, at least one"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris,omitempty" jsonschema:"optional: the addresses users are sent back to after sign-out. Each must match exactly what the app sends as post_logout_redirect_uri at sign-out, character for character, so a trailing slash counts."`
}

// CreateAppOutput is the created app and its connection template.
type CreateAppOutput struct {
	platform.CreatedApp
	Connection ConnectionTemplate `json:"connection" jsonschema:"what the app needs to connect to the project"`
	Note       string             `json:"note,omitempty" jsonschema:"what to do with the client secret"`
}

// ConnectionTemplate is what an OIDC app needs to sign users in against a
// project. Empty fields are left out of the text, and a client ID that is not
// known yet shows as a placeholder.
type ConnectionTemplate struct {
	Issuer       string   `json:"issuer,omitempty" jsonschema:"the project's token issuer"`
	ClientID     string   `json:"client_id,omitempty" jsonschema:"the app's client ID"`
	RedirectURIs []string `json:"redirect_uris,omitempty" jsonschema:"the app's redirect URIs"`
}

// clientIDPlaceholder stands in for the client ID where the template is not
// about one app yet.
const clientIDPlaceholder = "<client id of an app, see skycloak_list_project_apps>"

// Text renders the template as environment variables, which every OIDC
// library can be pointed at. The client secret is not part of it: it is
// shown once, apart, and must not be copied into a file by accident.
func (c ConnectionTemplate) Text() string {
	var b strings.Builder
	b.WriteString("Connection template:")
	if c.Issuer != "" {
		fmt.Fprintf(&b, "\nOIDC_ISSUER=%s", c.Issuer)
	}
	id := c.ClientID
	if id == "" {
		id = clientIDPlaceholder
	}
	fmt.Fprintf(&b, "\nOIDC_CLIENT_ID=%s", id)
	if len(c.RedirectURIs) > 0 {
		// Libraries expect one redirect URI, so the first is the value and
		// the rest are listed apart.
		fmt.Fprintf(&b, "\nOIDC_REDIRECT_URI=%s", c.RedirectURIs[0])
		if len(c.RedirectURIs) > 1 {
			fmt.Fprintf(&b, "\n# other redirect URIs: %s", strings.Join(c.RedirectURIs[1:], " "))
		}
	}
	return b.String()
}

func listProjectAppsHandler(api PlatformAPI) mcp.ToolHandlerFor[ListProjectAppsInput, ListProjectAppsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ListProjectAppsInput) (*mcp.CallToolResult, ListProjectAppsOutput, error) {
		apps, err := api.ListApps(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), ListProjectAppsOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d app(s).", len(apps))
		for _, a := range apps {
			fmt.Fprintf(&b, "\n- %s", a.Name)
			if a.Type != "" {
				fmt.Fprintf(&b, ", %s", a.Type)
			}
			if a.ClientID != "" {
				fmt.Fprintf(&b, ", client id %s", a.ClientID)
			}
			if len(a.RedirectURIs) > 0 {
				fmt.Fprintf(&b, ", redirect URIs %s", strings.Join(a.RedirectURIs, " "))
			}
			if len(a.PostLogoutRedirectURIs) > 0 {
				fmt.Fprintf(&b, ", post-logout redirect URIs %s", strings.Join(a.PostLogoutRedirectURIs, " "))
			}
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, ListProjectAppsOutput{Apps: apps}, nil
	}
}

// normalizeProjectID applies the same normalisation as the client: surrounding
// spaces are dropped and a UUID is compared in its canonical lower-case form.
func normalizeProjectID(s string) string {
	s = strings.TrimSpace(s)
	if u, err := uuid.Parse(s); err == nil {
		return u.String()
	}
	return s
}

// projectByID finds one project in the key's project list.
func projectByID(ctx context.Context, api PlatformAPI, id string) (platform.Project, error) {
	projects, err := api.ListProjects(ctx)
	if err != nil {
		return platform.Project{}, err
	}
	want := normalizeProjectID(id)
	for _, p := range projects {
		if normalizeProjectID(p.ID) == want {
			return p, nil
		}
	}
	return platform.Project{}, fmt.Errorf("project %q not found", id)
}

func createAppHandler(api PlatformAPI) mcp.ToolHandlerFor[CreateAppInput, CreateAppOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in CreateAppInput) (*mcp.CallToolResult, CreateAppOutput, error) {
		name := strings.TrimSpace(in.Name)
		if name == "" {
			return errResult("name is required."), CreateAppOutput{}, nil
		}
		typ := strings.ToLower(strings.TrimSpace(in.Type))
		if !slices.Contains(appTypes, typ) {
			return errResult(fmt.Sprintf("type must be one of %s, got %q.", strings.Join(appTypes, ", "), in.Type)), CreateAppOutput{}, nil
		}
		var uris []string
		for _, u := range in.RedirectURIs {
			if u = strings.TrimSpace(u); u != "" {
				uris = append(uris, u)
			}
		}
		if len(uris) == 0 {
			return errResult("redirect_uris needs at least one address."), CreateAppOutput{}, nil
		}
		// Sign-out addresses are matched exactly, so they are sent as given;
		// only blank entries are dropped.
		var logoutURIs []string
		for _, u := range in.PostLogoutRedirectURIs {
			if strings.TrimSpace(u) != "" {
				logoutURIs = append(logoutURIs, u)
			}
		}
		app, err := api.CreateApp(ctx, in.ProjectID, name, typ, uris, logoutURIs)
		if err != nil {
			return platformToolError(err), CreateAppOutput{}, nil
		}
		tmpl := ConnectionTemplate{ClientID: app.ClientID, RedirectURIs: app.RedirectURIs}
		// The app exists and its secret cannot be read again, so a failed
		// project read must not turn into a failed result: the template just
		// has no issuer, and says so.
		var issuerNote string
		p, perr := projectByID(ctx, api, in.ProjectID)
		switch {
		case perr != nil:
			issuerNote = "\nThe project's issuer could not be read, get it with skycloak_list_projects."
		case p.Issuer == "":
			issuerNote = "\nThe project has no issuer yet, get it with skycloak_list_projects once it has one."
		default:
			tmpl.Issuer = p.Issuer
		}
		out := CreateAppOutput{CreatedApp: app, Connection: tmpl}
		var b strings.Builder
		fmt.Fprintf(&b, "Created app %s (%s).", app.Name, typ)
		if app.ID != "" {
			fmt.Fprintf(&b, "\n- id: %s", app.ID)
		}
		fmt.Fprintf(&b, "\n- client id: %s", app.ClientID)
		if len(app.PostLogoutRedirectURIs) > 0 {
			fmt.Fprintf(&b, "\n- post-logout redirect URIs: %s", strings.Join(app.PostLogoutRedirectURIs, " "))
		}
		if app.ClientSecret != "" {
			out.Note = "The client secret is shown only now and is not shown again. Store it before you go on."
			fmt.Fprintf(&b, "\n- client secret: %s\n%s", app.ClientSecret, out.Note)
		}
		fmt.Fprintf(&b, "\n\n%s%s", tmpl.Text(), issuerNote)
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, out, nil
	}
}
