package tools

import (
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

var sampleProject = platform.Project{
	ID: "p1", Name: "acme-x1", DisplayName: "Acme", Region: "eu", State: "active",
	Address: "acme-x1.eu.example.test", Issuer: "https://acme-x1.eu.example.test",
}

func TestCreateProjectHandler(t *testing.T) {
	var name, region, id string
	api := stubPlatform{project: sampleProject, gotName: &name, gotRegion: &region, gotID: &id}
	res, out, err := createProjectHandler(api)(t.Context(), nil, CreateProjectInput{Name: " Acme ", Region: "EU"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if name != "Acme" || region != "eu" {
		t.Fatalf("called with %q, %q", name, region)
	}
	if out != sampleProject {
		t.Fatalf("out = %+v", out)
	}
	txt := resultText(res)
	for _, want := range []string{"https://acme-x1.eu.example.test", "acme-x1.eu.example.test", "issuer", "sign-in address"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestCreateProjectHandlerRefusesBadInput(t *testing.T) {
	for _, in := range []CreateProjectInput{
		{Name: "Acme", Region: "ap"},
		{Name: "Acme"},
		{Name: " ", Region: "us"},
	} {
		var name, region, id string
		api := stubPlatform{gotName: &name, gotRegion: &region, gotID: &id}
		res, _, err := createProjectHandler(api)(t.Context(), nil, in)
		if err != nil || !res.IsError {
			t.Errorf("input %+v: res=%+v err=%v", in, res, err)
		}
		if name != "" {
			t.Errorf("input %+v reached the API", in)
		}
	}
}

func TestCreateProjectHandlerRefusal(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 409, Code: "project_limit_reached", Message: "The plan allows no more projects."}
	res, _, err := createProjectHandler(stubPlatform{err: refusal})(t.Context(), nil, CreateProjectInput{Name: "Acme", Region: "us"})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	txt := resultText(res)
	for _, want := range []string{"409", "project_limit_reached", "The plan allows no more projects."} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestGetProjectHandler(t *testing.T) {
	var name, region, id string
	api := stubPlatform{project: sampleProject, gotName: &name, gotRegion: &region, gotID: &id}
	res, out, err := getProjectHandler(api)(t.Context(), nil, GetProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if id != "p1" || out.Issuer != sampleProject.Issuer || out.Address != sampleProject.Address {
		t.Fatalf("id=%q out=%+v", id, out)
	}
	txt := resultText(res)
	for _, want := range []string{"issuer: https://acme-x1.eu.example.test", "sign-in address: acme-x1.eu.example.test"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestGetProjectHandlerRefusal(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 404, Code: "not_found", Message: "No such project."}
	res, _, err := getProjectHandler(stubPlatform{err: refusal})(t.Context(), nil, GetProjectInput{ProjectID: "p1"})
	if err != nil || !res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "404") || !strings.Contains(txt, "No such project.") {
		t.Fatalf("text = %q", txt)
	}
}

func TestGetProjectSaysIssuerMissing(t *testing.T) {
	p := sampleProject
	p.Issuer = ""
	res, _, err := getProjectHandler(stubPlatform{project: p})(t.Context(), nil, GetProjectInput{ProjectID: "p1"})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if txt := resultText(res); !strings.Contains(txt, "issuer: missing") {
		t.Fatalf("text %q does not say the issuer is missing", txt)
	}
}
