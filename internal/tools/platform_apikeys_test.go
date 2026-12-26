package tools

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// stubKeys answers the API key tool and records what it sent.
type stubKeys struct {
	key platform.CreatedKey
	err error

	templates    []platform.KeyTemplate
	templatesErr error

	got         platform.NewAPIKey
	createCalls int
}

func (s *stubKeys) KeyTemplates(context.Context) ([]platform.KeyTemplate, error) {
	return s.templates, s.templatesErr
}

func (s *stubKeys) CreateAPIKey(_ context.Context, in platform.NewAPIKey) (platform.CreatedKey, error) {
	s.createCalls++
	s.got = in
	return s.key, s.err
}

func TestCreateAPIKeyHandler(t *testing.T) {
	s := &stubKeys{key: platform.CreatedKey{ID: "k1", Name: "CI", Prefix: "sk_plt_ab", Scopes: []string{"apps:read"}, ProjectID: "p1", ExpiresAt: "2027-01-31T00:00:00Z", Secret: "sk_plt_secret"}}
	res, out, err := createAPIKeyHandler(s)(t.Context(), nil, CreateAPIKeyInput{Name: " CI ", Scopes: []string{" apps:read ", ""}, ProjectID: " p1 ", ExpiresAt: " 2027-01-31T00:00:00Z "})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if s.got.Name != "CI" || s.got.ProjectID != "p1" || len(s.got.Scopes) != 1 || s.got.Scopes[0] != "apps:read" {
		t.Fatalf("sent %+v", s.got)
	}
	if s.got.ExpiresAt == nil || s.got.ExpiresAt.Format("2006-01-02") != "2027-01-31" {
		t.Fatalf("expires = %v", s.got.ExpiresAt)
	}
	if out.Secret != "sk_plt_secret" || out.Note == "" {
		t.Fatalf("out = %+v", out)
	}
	txt := resultText(res)
	for _, want := range []string{"secret: sk_plt_secret", "not shown again", "project_id: p1", "expires_at: 2027-01-31T00:00:00Z"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestCreateAPIKeyHandlerChecksItsInput(t *testing.T) {
	scopes := []string{"apps:read"}
	for name, in := range map[string]CreateAPIKeyInput{
		"no name":           {Scopes: scopes},
		"no scopes":         {Name: "CI"},
		"blank scopes only": {Name: "CI", Scopes: []string{" "}},
		"bad expiry":        {Name: "CI", Scopes: scopes, ExpiresAt: "tomorrow"},
	} {
		s := &stubKeys{}
		res, _, _ := createAPIKeyHandler(s)(t.Context(), nil, in)
		if !res.IsError || s.createCalls != 0 {
			t.Errorf("%s: accepted (calls %d)", name, s.createCalls)
		}
	}
}

func TestCreateAPIKeyHandlerKeepsTheRefusal(t *testing.T) {
	for _, tc := range []struct {
		signIn        bool
		want, without string
	}{
		{true, "only an Owner can create an API key", "Admin"},
		{false, "the Platform API key may not do this", "only an Owner can create"},
	} {
		s := &stubKeys{err: &platform.APIError{StatusCode: 403, Code: "forbidden", Message: "Refused by the API.", SignIn: tc.signIn}}
		res, out, _ := createAPIKeyHandler(s)(t.Context(), nil, CreateAPIKeyInput{Name: "CI", Scopes: []string{"api_keys:write"}})
		txt := resultText(res)
		if !res.IsError || out.Secret != "" || !strings.Contains(txt, tc.want) || !strings.Contains(txt, "Refused by the API.") || strings.Contains(txt, tc.without) {
			t.Errorf("sign-in %v: res = %q out = %+v", tc.signIn, txt, out)
		}
	}
}

var readOnlyTemplate = platform.KeyTemplate{ID: "read_only", Name: "Read only", Description: "Change nothing.", Scopes: []string{"apps:read", "users:read"}}

func TestCreateAPIKeyHandlerFillsScopesFromATemplate(t *testing.T) {
	for _, template := range []string{"read_only", " Read Only "} {
		s := &stubKeys{templates: []platform.KeyTemplate{readOnlyTemplate}}
		res, _, _ := createAPIKeyHandler(s)(t.Context(), nil, CreateAPIKeyInput{Name: "CI", Template: template})
		if res.IsError || !slices.Equal(s.got.Scopes, readOnlyTemplate.Scopes) {
			t.Errorf("%q: res = %q sent %+v", template, resultText(res), s.got)
		}
	}
}

func TestCreateAPIKeyHandlerRefusesATemplate(t *testing.T) {
	for name, tc := range map[string]struct {
		in   CreateAPIKeyInput
		err  error
		want string
	}{
		"with scopes": {CreateAPIKeyInput{Name: "CI", Template: "read_only", Scopes: []string{"apps:write"}}, nil, "not both"},
		"unknown":     {CreateAPIKeyInput{Name: "CI", Template: "nope"}, nil, "read_only"},
		"unreadable":  {CreateAPIKeyInput{Name: "CI", Template: "read_only"}, &platform.APIError{StatusCode: 403, Code: "forbidden"}, "from a list of scopes"},
	} {
		s := &stubKeys{templates: []platform.KeyTemplate{readOnlyTemplate}, templatesErr: tc.err}
		res, _, _ := createAPIKeyHandler(s)(t.Context(), nil, tc.in)
		if !res.IsError || s.createCalls != 0 || !strings.Contains(resultText(res), tc.want) {
			t.Errorf("%s: res = %q calls = %d", name, resultText(res), s.createCalls)
		}
	}
}

func TestListAPIKeyTemplatesHandler(t *testing.T) {
	s := &stubKeys{templates: []platform.KeyTemplate{readOnlyTemplate}}
	res, out, err := listAPIKeyTemplatesHandler(s)(t.Context(), nil, struct{}{})
	if err != nil || res.IsError || len(out.Templates) != 1 {
		t.Fatalf("res = %+v out = %+v err = %v", res, out, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "read_only (Read only)") || !strings.Contains(txt, "apps:read, users:read") {
		t.Errorf("text = %q", txt)
	}
	s.templatesErr = &platform.APIError{StatusCode: 403, Code: "forbidden"}
	res, out, _ = listAPIKeyTemplatesHandler(s)(t.Context(), nil, struct{}{})
	if !res.IsError || out.Templates == nil || !strings.Contains(resultText(res), "refused to list") {
		t.Errorf("res = %q out = %+v", resultText(res), out)
	}
}
