package tools

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// stubKeys answers the API key tools and records what they sent.
type stubKeys struct {
	templates []platform.KeyTemplate
	key       platform.CreatedKey
	err       error

	gotName, gotTemplate string
	gotScopes            []string
	createCalls          int
}

func (s *stubKeys) ListKeyTemplates(context.Context) ([]platform.KeyTemplate, error) {
	return s.templates, s.err
}

func (s *stubKeys) CreateAPIKey(_ context.Context, name, template string, scopes []string) (platform.CreatedKey, error) {
	s.createCalls++
	s.gotName, s.gotTemplate, s.gotScopes = name, template, scopes
	return s.key, s.err
}

func TestListKeyTemplatesHandler(t *testing.T) {
	s := &stubKeys{templates: []platform.KeyTemplate{{ID: "read_only", Name: "Read only", Description: "Reads everything.", Scopes: []string{"apps:read", "users:read"}}}}
	res, out, err := listKeyTemplatesHandler(s)(t.Context(), nil, NoInput{})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(out.Templates) != 1 || out.Templates[0].ID != "read_only" {
		t.Fatalf("out = %+v", out)
	}
	txt := resultText(res)
	for _, want := range []string{"1 template(s)", "read_only (Read only)", "apps:read, users:read"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestListKeyTemplatesHandlerKeepsTheRefusal(t *testing.T) {
	s := &stubKeys{err: &platform.APIError{StatusCode: 403, Code: "forbidden", Message: "Only an Owner."}}
	res, _, _ := listKeyTemplatesHandler(s)(t.Context(), nil, NoInput{})
	if !res.IsError || !strings.Contains(resultText(res), "403") {
		t.Fatalf("res = %q", resultText(res))
	}
}

func TestCreateAPIKeyHandlerFromTemplate(t *testing.T) {
	s := &stubKeys{key: platform.CreatedKey{ID: "k1", Name: "CI", Prefix: "sk_plt_ab", Scopes: []string{"apps:read"}, Secret: "sk_plt_secret"}}
	res, out, err := createAPIKeyHandler(s)(t.Context(), nil, CreateAPIKeyInput{Name: " CI ", Template: " read_only "})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if s.gotName != "CI" || s.gotTemplate != "read_only" || len(s.gotScopes) != 0 {
		t.Fatalf("sent name=%q template=%q scopes=%v", s.gotName, s.gotTemplate, s.gotScopes)
	}
	if out.Secret != "sk_plt_secret" || out.Note == "" {
		t.Fatalf("out = %+v", out)
	}
	txt := resultText(res)
	if !strings.Contains(txt, "secret: sk_plt_secret") || !strings.Contains(txt, "not shown again") {
		t.Fatalf("text = %q", txt)
	}
}

func TestCreateAPIKeyHandlerFromScopes(t *testing.T) {
	s := &stubKeys{key: platform.CreatedKey{Name: "CI", Scopes: []string{"apps:read"}, Secret: "x"}}
	res, _, _ := createAPIKeyHandler(s)(t.Context(), nil, CreateAPIKeyInput{Name: "CI", Scopes: []string{" apps:read ", ""}})
	if res.IsError {
		t.Fatalf("res = %q", resultText(res))
	}
	if s.gotTemplate != "" || len(s.gotScopes) != 1 || s.gotScopes[0] != "apps:read" {
		t.Fatalf("sent template=%q scopes=%v", s.gotTemplate, s.gotScopes)
	}
}

func TestCreateAPIKeyHandlerChecksItsInput(t *testing.T) {
	for name, in := range map[string]CreateAPIKeyInput{
		"no name":            {Template: "read_only"},
		"neither":            {Name: "CI"},
		"blank scopes only":  {Name: "CI", Scopes: []string{" "}},
		"template and scope": {Name: "CI", Template: "read_only", Scopes: []string{"apps:read"}},
	} {
		s := &stubKeys{}
		res, _, _ := createAPIKeyHandler(s)(t.Context(), nil, in)
		if !res.IsError || s.createCalls != 0 {
			t.Errorf("%s: accepted (calls %d)", name, s.createCalls)
		}
	}
}

func TestCreateAPIKeyHandlerKeepsTheRefusal(t *testing.T) {
	s := &stubKeys{err: errors.Join(&platform.APIError{StatusCode: 403, Code: "forbidden", Message: "Only an Owner grants api_keys:write."})}
	res, out, _ := createAPIKeyHandler(s)(t.Context(), nil, CreateAPIKeyInput{Name: "CI", Scopes: []string{"api_keys:write"}})
	if !res.IsError || !strings.Contains(resultText(res), "Only an Owner") || out.Secret != "" {
		t.Fatalf("res = %q out = %+v", resultText(res), out)
	}
}
