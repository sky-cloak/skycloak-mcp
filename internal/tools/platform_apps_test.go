package tools

import (
	"slices"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

var sampleApp = platform.App{
	ID: "a1", Name: "Web", ClientID: "client-1", Type: "confidential", Protocol: "oidc",
	RedirectURIs: []string{"https://app.example.test/callback", "http://localhost:3000/callback"},
}

func TestAppToolsAreRegistered(t *testing.T) {
	got := platformToolNames(t, stubPlatform{}, true)
	for _, want := range []string{"skycloak_list_project_apps", "skycloak_create_app"} {
		if !slices.Contains(got, want) {
			t.Errorf("%s not registered: %v", want, got)
		}
	}
}

func TestListProjectAppsHandler(t *testing.T) {
	var id string
	res, out, err := listProjectAppsHandler(stubPlatform{apps: []platform.App{sampleApp}, gotID: &id})(t.Context(), nil, ListProjectAppsInput{ProjectID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if id != "p1" || len(out.Apps) != 1 {
		t.Fatalf("id=%q out=%+v", id, out)
	}
	txt := resultText(res)
	for _, want := range []string{"1 app(s)", "Web", "confidential", "client id client-1", "https://app.example.test/callback"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestListProjectAppsHandlerRefusal(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 404, Code: "not_found", Message: "No such project."}
	res, _, err := listProjectAppsHandler(stubPlatform{err: refusal})(t.Context(), nil, ListProjectAppsInput{ProjectID: "p1"})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "404") || !strings.Contains(txt, "No such project.") {
		t.Fatalf("text = %q", txt)
	}
}

func TestCreateAppDescriptionPointsToRevealExpiry(t *testing.T) {
	tool := advertisedTools(t)["skycloak_create_app"]
	if tool == nil {
		t.Fatal("skycloak_create_app is not registered")
	}
	if !strings.Contains(tool.Description, "reveal_expires_at") || strings.Contains(tool.Description, "10 minutes") {
		t.Errorf("description should use the returned expiry: %q", tool.Description)
	}
}

const testRevealLink = "https://console.example.test/reveal/r1"

func TestCreateAppHandlerReturnsRevealLinkAndTemplate(t *testing.T) {
	var call appCall
	api := stubPlatform{
		projects:   []platform.Project{sampleProject},
		createdApp: platform.CreatedApp{App: sampleApp, RevealLink: testRevealLink},
		gotApp:     &call,
	}
	res, out, err := createAppHandler(api)(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: " Web ", Type: "Confidential",
		RedirectURIs: []string{" https://app.example.test/callback ", "", "http://localhost:3000/callback"},
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if call.projectID != "p1" || call.name != "Web" || call.clientType != "confidential" ||
		!slices.Equal(call.redirectURIs, sampleApp.RedirectURIs) {
		t.Fatalf("called with %+v", call)
	}
	txt := resultText(res)
	for _, want := range []string{
		"client id: client-1",
		"reveal link: " + testRevealLink,
		"not shown in the chat",
		"OIDC_ISSUER=https://acme-x1.eu.example.test",
		"OIDC_CLIENT_ID=client-1",
		"OIDC_REDIRECT_URI=https://app.example.test/callback\n# other redirect URIs: http://localhost:3000/callback",
	} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
	if strings.Contains(txt, "client secret:") {
		t.Errorf("text shows a client secret line: %q", txt)
	}
	if out.RevealLink != testRevealLink || out.Note == "" {
		t.Errorf("out = %+v", out)
	}
	if out.Connection.Issuer != sampleProject.Issuer || out.Connection.ClientID != "client-1" || len(out.Connection.RedirectURIs) != 2 {
		t.Errorf("connection = %+v", out.Connection)
	}
}

func TestCreateAppHandlerPublicAppHasNoSecret(t *testing.T) {
	pub := sampleApp
	pub.Type = "public"
	api := stubPlatform{projects: []platform.Project{sampleProject}, createdApp: platform.CreatedApp{App: pub}}
	res, out, err := createAppHandler(api)(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "public", RedirectURIs: pub.RedirectURIs,
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); strings.Contains(txt, "secret") || out.Note != "" {
		t.Errorf("a public app mentions a secret: %q", txt)
	}
}

// The app is already created, so a project read that fails must still hand
// the reveal link over.
func TestCreateAppHandlerKeepsLinkWhenIssuerReadFails(t *testing.T) {
	api := stubPlatform{
		createdApp: platform.CreatedApp{App: sampleApp, RevealLink: testRevealLink},
		projectErr: &platform.APIError{StatusCode: 500},
	}
	res, out, err := createAppHandler(api)(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "confidential", RedirectURIs: sampleApp.RedirectURIs,
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	txt := resultText(res)
	if !strings.Contains(txt, testRevealLink) || !strings.Contains(txt, "issuer could not be read") || strings.Contains(txt, "OIDC_ISSUER") {
		t.Errorf("text = %q", txt)
	}
	if out.Connection.Issuer != "" {
		t.Errorf("connection = %+v", out.Connection)
	}
}

func TestCreateAppHandlerConfidentialAppReportsMissingRevealLink(t *testing.T) {
	api := stubPlatform{projects: []platform.Project{sampleProject}, createdApp: platform.CreatedApp{App: sampleApp}}
	res, out, err := createAppHandler(api)(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "confidential", RedirectURIs: sampleApp.RedirectURIs,
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(out.Note, "No reveal link") || strings.Contains(strings.ToLower(out.Note), "console") || !strings.Contains(out.Note, "Open the project, select this app and generate a new client secret") || !strings.Contains(txt, out.Note) {
		t.Errorf("text = %q, note = %q", txt, out.Note)
	}
}

func TestCreateAppHandlerRefusesBadInput(t *testing.T) {
	uris := []string{"https://app.example.test/callback"}
	for _, in := range []CreateAppInput{
		{ProjectID: "p1", Name: " ", Type: "public", RedirectURIs: uris},
		{ProjectID: "p1", Name: "Web", Type: "native", RedirectURIs: uris},
		{ProjectID: "p1", Name: "Web", RedirectURIs: uris},
		{ProjectID: "p1", Name: "Web", Type: "public"},
		{ProjectID: "p1", Name: "Web", Type: "public", RedirectURIs: []string{" "}},
	} {
		var call appCall
		res, _, err := createAppHandler(stubPlatform{gotApp: &call})(t.Context(), nil, in)
		if err != nil || !res.IsError {
			t.Errorf("input %+v: res=%+v err=%v", in, res, err)
		}
		if call.name != "" {
			t.Errorf("input %+v reached the API", in)
		}
	}
}

func TestCreateAppHandlerRefusal(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 400, Code: "invalid_request", Field: "redirectUris", Message: "Redirect URIs must be https."}
	res, _, err := createAppHandler(stubPlatform{err: refusal})(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "public", RedirectURIs: []string{"ftp://x"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	txt := resultText(res)
	for _, want := range []string{"400", "invalid_request", "redirectUris", "Redirect URIs must be https."} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestConnectionTemplate(t *testing.T) {
	got := ConnectionTemplate{Issuer: "https://x.test", ClientID: "c", RedirectURIs: []string{"https://a/cb"}}.Text()
	want := "Connection template:\nOIDC_ISSUER=https://x.test\nOIDC_CLIENT_ID=c\nOIDC_REDIRECT_URI=https://a/cb"
	if got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got := (ConnectionTemplate{Issuer: "https://x.test"}).Text(); !strings.Contains(got, "OIDC_CLIENT_ID=<") || strings.Contains(got, "REDIRECT") {
		t.Fatalf("project-only template = %q", got)
	}
}

// A project read that succeeds with no issuer is reported as a missing issuer,
// not as a failed read.
func TestCreateAppHandlerSaysIssuerIsMissing(t *testing.T) {
	api := stubPlatform{
		createdApp: platform.CreatedApp{App: sampleApp, RevealLink: testRevealLink},
		projects:   []platform.Project{{ID: "p1", DisplayName: "Acme", Region: "eu"}},
	}
	res, _, err := createAppHandler(api)(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "confidential", RedirectURIs: sampleApp.RedirectURIs,
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	txt := resultText(res)
	if !strings.Contains(txt, "has no issuer") || strings.Contains(txt, "could not be read") || strings.Contains(txt, "OIDC_ISSUER") {
		t.Errorf("text = %q", txt)
	}
}

func TestCreateAppHandlerMatchesProjectIDAfterNormalising(t *testing.T) {
	id := "0b8c2f6e-3f4a-4b7e-9d1c-5a6e7f8091a2"
	proj := sampleProject
	proj.ID = id
	res, out, err := createAppHandler(stubPlatform{projects: []platform.Project{proj}, createdApp: platform.CreatedApp{App: sampleApp}})(t.Context(), nil, CreateAppInput{
		ProjectID: "  " + strings.ToUpper(id) + " ", Name: "Web", Type: "public", RedirectURIs: sampleApp.RedirectURIs,
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if out.Connection.Issuer != proj.Issuer {
		t.Fatalf("issuer = %q, want %q", out.Connection.Issuer, proj.Issuer)
	}
}

func TestCreateAppHandlerSendsPostLogoutURIsAsGiven(t *testing.T) {
	var call appCall
	api := stubPlatform{
		projects:   []platform.Project{sampleProject},
		createdApp: platform.CreatedApp{App: platform.App{Name: "Web", ClientID: "client-1", PostLogoutRedirectURIs: []string{"http://localhost:3000"}}},
		gotApp:     &call,
	}
	res, _, err := createAppHandler(api)(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "public",
		RedirectURIs:           []string{"http://localhost:3000/callback"},
		PostLogoutRedirectURIs: []string{"http://localhost:3000", "", "http://localhost:3000/out/"},
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if want := []string{"http://localhost:3000", "http://localhost:3000/out/"}; !slices.Equal(call.postLogoutURIs, want) {
		t.Fatalf("sent %q, want %q", call.postLogoutURIs, want)
	}
	if txt := resultText(res); !strings.Contains(txt, "post-logout redirect URIs: http://localhost:3000") {
		t.Fatalf("text = %q", txt)
	}
}

func TestCreateAppHandlerOmitsPostLogoutURIsWhenNoneGiven(t *testing.T) {
	var call appCall
	api := stubPlatform{projects: []platform.Project{sampleProject}, createdApp: platform.CreatedApp{App: sampleApp}, gotApp: &call}
	res, _, err := createAppHandler(api)(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "public", RedirectURIs: []string{"https://app.example.test/callback"},
	})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if call.postLogoutURIs != nil {
		t.Fatalf("sent %q, want none", call.postLogoutURIs)
	}
}

func TestCreateAppHandlerPostLogoutRefusalNamesFieldAndReason(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 400, Code: "invalid_request", Field: "postLogoutRedirectUris", Message: "Post-logout addresses must be absolute."}
	res, _, err := createAppHandler(stubPlatform{err: refusal})(t.Context(), nil, CreateAppInput{
		ProjectID: "p1", Name: "Web", Type: "public",
		RedirectURIs: []string{"https://app.example.test/callback"}, PostLogoutRedirectURIs: []string{"/out"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "postLogoutRedirectUris") || !strings.Contains(txt, "must be absolute") {
		t.Fatalf("text = %q", txt)
	}
}

func TestListProjectAppsHandlerShowsPostLogoutURIs(t *testing.T) {
	app := platform.App{Name: "Web", ClientID: "client-1", PostLogoutRedirectURIs: []string{"http://localhost:3000"}}
	res, _, err := listProjectAppsHandler(stubPlatform{apps: []platform.App{app}})(t.Context(), nil, ListProjectAppsInput{ProjectID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "post-logout redirect URIs http://localhost:3000") {
		t.Fatalf("text = %q", txt)
	}
}

func TestUpdateAppHandlerSendsOnlyTheListsGiven(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		in                       UpdateAppInput
		wantRedirect, wantLogout []string
	}{
		{"post-logout only", UpdateAppInput{PostLogoutRedirectURIs: []string{"http://localhost:3000", "", "http://localhost:3000/out/"}},
			nil, []string{"http://localhost:3000", "http://localhost:3000/out/"}},
		{"redirect only", UpdateAppInput{RedirectURIs: []string{" https://app.example.test/callback ", ""}},
			[]string{"https://app.example.test/callback"}, nil},
		{"both", UpdateAppInput{RedirectURIs: []string{"https://app.example.test/callback"}, PostLogoutRedirectURIs: []string{"https://app.example.test/"}},
			[]string{"https://app.example.test/callback"}, []string{"https://app.example.test/"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var call appUpdateCall
			updated := platform.App{ID: "a1", Name: "Web", ClientID: "client-1", RedirectURIs: []string{"https://app.example.test/callback"}, PostLogoutRedirectURIs: []string{"https://app.example.test/"}}
			tc.in.ProjectID, tc.in.AppID = "p1", "a1"
			res, out, err := updateAppHandler(stubPlatform{gotUpdate: &call, updatedApp: updated})(t.Context(), nil, tc.in)
			if err != nil || res.IsError {
				t.Fatalf("res=%+v err=%v", res, err)
			}
			if call.projectID != "p1" || call.appID != "a1" {
				t.Fatalf("called with %+v", call)
			}
			// A list left out must reach the client as nil, so it stays unchanged.
			if !slices.Equal(call.redirectURIs, tc.wantRedirect) || (tc.wantRedirect == nil) != (call.redirectURIs == nil) {
				t.Errorf("redirect URIs sent %q, want %q", call.redirectURIs, tc.wantRedirect)
			}
			if !slices.Equal(call.postLogoutURIs, tc.wantLogout) || (tc.wantLogout == nil) != (call.postLogoutURIs == nil) {
				t.Errorf("post-logout URIs sent %q, want %q", call.postLogoutURIs, tc.wantLogout)
			}
			if out.ID != "a1" {
				t.Fatalf("out = %+v", out)
			}
			txt := resultText(res)
			for _, want := range []string{"Updated app Web", "redirect URIs: https://app.example.test/callback", "post-logout redirect URIs: https://app.example.test/"} {
				if !strings.Contains(txt, want) {
					t.Errorf("text %q lacks %q", txt, want)
				}
			}
		})
	}
}

func TestUpdateAppHandlerNeedsAList(t *testing.T) {
	var call appUpdateCall
	res, _, err := updateAppHandler(stubPlatform{gotUpdate: &call})(t.Context(), nil, UpdateAppInput{
		ProjectID: "p1", AppID: "a1", RedirectURIs: []string{" "},
	})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "redirect_uris") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if call.appID != "" {
		t.Fatalf("API called with nothing to change: %+v", call)
	}
}

func TestUpdateAppHandlerRefusalNamesFieldAndReason(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 400, Code: "invalid_request", Field: "postLogoutRedirectUris", Message: "Post-logout addresses must be absolute."}
	res, _, err := updateAppHandler(stubPlatform{err: refusal})(t.Context(), nil, UpdateAppInput{
		ProjectID: "p1", AppID: "a1", PostLogoutRedirectURIs: []string{"/out"},
	})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "400") || !strings.Contains(txt, "postLogoutRedirectUris") || !strings.Contains(txt, "must be absolute") {
		t.Fatalf("text = %q", txt)
	}
}

func TestUpdateAppNeedsWrites(t *testing.T) {
	if slices.Contains(platformToolNames(t, stubPlatform{}, false), "skycloak_update_app") {
		t.Fatal("skycloak_update_app registered without --allow-writes")
	}
	if !slices.Contains(platformToolNames(t, stubPlatform{}, true), "skycloak_update_app") {
		t.Fatal("skycloak_update_app not registered with --allow-writes")
	}
}
