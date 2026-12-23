package tools

import (
	"context"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// stubSettings answers the link option tools and records what they sent.
type stubSettings struct {
	options platform.LinkOptions
	err     error

	gotProject            string
	gotReset, gotRecovery *bool
	setCalls              int
}

func (s *stubSettings) GetLinkOptions(_ context.Context, project string) (platform.LinkOptions, error) {
	s.gotProject = project
	return s.options, s.err
}

func (s *stubSettings) SetLinkOptions(_ context.Context, project string, reset, recovery *bool) (platform.LinkOptions, error) {
	s.setCalls++
	s.gotProject, s.gotReset, s.gotRecovery = project, reset, recovery
	o := s.options
	if reset != nil {
		o.PasswordResetLink = *reset
	}
	if recovery != nil {
		o.PasskeyRecoveryLink = *recovery
	}
	return o, s.err
}

func TestGetLinkOptionsHandler(t *testing.T) {
	s := &stubSettings{options: platform.LinkOptions{PasswordResetLink: false, PasskeyRecoveryLink: true}}
	res, out, err := getLinkOptionsHandler(s)(t.Context(), nil, ProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if out.PasswordResetLink || !out.PasskeyRecoveryLink || s.gotProject != "p1" {
		t.Fatalf("out = %+v project = %q", out, s.gotProject)
	}
	txt := resultText(res)
	if !strings.Contains(txt, "hides its Forgot password link") || !strings.Contains(txt, "shows its passkey recovery link") {
		t.Fatalf("text = %q", txt)
	}
}

func TestLinkOptionsNeedAProject(t *testing.T) {
	s := &stubSettings{}
	if res, _, _ := getLinkOptionsHandler(s)(t.Context(), nil, ProjectInput{}); !res.IsError {
		t.Error("get without project_id was accepted")
	}
	off := false
	if res, _, _ := setLinkOptionsHandler(s)(t.Context(), nil, SetLinkOptionsInput{PasswordResetLink: &off}); !res.IsError || s.setCalls != 0 {
		t.Error("set without project_id was accepted")
	}
}

func TestSetLinkOptionsHandlerSendsWhatWasNamed(t *testing.T) {
	off := false
	s := &stubSettings{options: platform.LinkOptions{PasswordResetLink: true, PasskeyRecoveryLink: true}}
	res, out, err := setLinkOptionsHandler(s)(t.Context(), nil, SetLinkOptionsInput{ProjectID: "p1", PasskeyRecoveryLink: &off})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if s.gotReset != nil || s.gotRecovery == nil || *s.gotRecovery {
		t.Fatalf("sent reset=%v recovery=%v", s.gotReset, s.gotRecovery)
	}
	if !out.PasswordResetLink || out.PasskeyRecoveryLink {
		t.Fatalf("out = %+v", out)
	}
	if txt := resultText(res); !strings.Contains(txt, "hides its passkey recovery link") || !strings.Contains(txt, "still works at its address") {
		t.Fatalf("text = %q", txt)
	}
}

func TestSetLinkOptionsHandlerNeedsAnOption(t *testing.T) {
	s := &stubSettings{}
	res, _, _ := setLinkOptionsHandler(s)(t.Context(), nil, SetLinkOptionsInput{ProjectID: "p1"})
	if !res.IsError || s.setCalls != 0 {
		t.Fatalf("res=%+v calls=%d", res, s.setCalls)
	}
}

func TestLinkOptionsHandlersSurfaceRefusal(t *testing.T) {
	on := true
	s := &stubSettings{err: &platform.APIError{StatusCode: 404, Message: "no such project"}}
	if res, _, _ := getLinkOptionsHandler(s)(t.Context(), nil, ProjectInput{ProjectID: "p1"}); !res.IsError || !strings.Contains(resultText(res), "Not found") {
		t.Errorf("get: %q", resultText(res))
	}
	if res, _, _ := setLinkOptionsHandler(s)(t.Context(), nil, SetLinkOptionsInput{ProjectID: "p1", PasswordResetLink: &on}); !res.IsError || !strings.Contains(resultText(res), "Not found") {
		t.Errorf("set: %q", resultText(res))
	}
}

func TestLinkOptionsWordingSaysProject(t *testing.T) {
	for _, txt := range []string{linkOptionsText(platform.LinkOptions{}), linkOptionsText(platform.LinkOptions{PasswordResetLink: true, PasskeyRecoveryLink: true})} {
		if strings.Contains(strings.ToLower(txt), "tenant") || !strings.Contains(txt, "project") {
			t.Errorf("text = %q", txt)
		}
	}
}
