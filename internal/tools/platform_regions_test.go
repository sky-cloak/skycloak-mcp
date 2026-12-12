package tools

import (
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

func TestListRegionsHandler(t *testing.T) {
	res, out, err := listRegionsHandler(stubPlatform{})(t.Context(), nil, NoInput{})
	if err != nil || res.IsError {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	if len(out.Regions) != 2 || out.Regions[1].DataCountry != "Germany" {
		t.Fatalf("out = %+v", out)
	}
	txt := resultText(res)
	for _, want := range []string{"2 region(s).", "- us: United States, data in United States", "- eu: Europe, data in Germany"} {
		if !strings.Contains(txt, want) {
			t.Errorf("text %q lacks %q", txt, want)
		}
	}
}

func TestListRegionsHandlerRefusal(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 401, Code: "unauthorized", Message: "The API key is invalid."}
	res, _, err := listRegionsHandler(stubPlatform{regionsErr: refusal})(t.Context(), nil, NoInput{})
	if err != nil || !res.IsError || !strings.Contains(resultText(res), "401") {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

// A region the API adds is accepted without a change here, and one it does
// not offer is refused with the codes it does.
func TestCreateProjectUsesTheRegionsTheAPIOffers(t *testing.T) {
	regions := append([]platform.Region{{Code: "ca", Name: "Canada", DataCountry: "Canada"}}, sampleRegions...)
	var name, region, id string
	api := stubPlatform{project: sampleProject, regions: regions, gotName: &name, gotRegion: &region, gotID: &id}
	res, _, err := createProjectHandler(api)(t.Context(), nil, CreateProjectInput{Name: "Acme", Region: " CA "})
	if err != nil || res.IsError || region != "ca" {
		t.Fatalf("res=%+v err=%v region=%q", res, err, region)
	}

	region = ""
	res, _, err = createProjectHandler(stubPlatform{regions: sampleRegions, gotName: &name, gotRegion: &region, gotID: &id})(t.Context(), nil, CreateProjectInput{Name: "Acme", Region: "ca"})
	if err != nil || !res.IsError || region != "" {
		t.Fatalf("res=%+v err=%v region=%q", res, err, region)
	}
	if txt := resultText(res); !strings.Contains(txt, "us, eu") || !strings.Contains(txt, "skycloak_list_regions") {
		t.Errorf("text = %q", txt)
	}
}

func TestCreateProjectFailsWhenRegionsCannotBeRead(t *testing.T) {
	var name, region, id string
	refusal := &platform.APIError{StatusCode: 429, Code: "rate_limited", Message: "Slow down."}
	api := stubPlatform{regionsErr: refusal, gotName: &name, gotRegion: &region, gotID: &id}
	res, _, err := createProjectHandler(api)(t.Context(), nil, CreateProjectInput{Name: "Acme", Region: "us"})
	if err != nil || !res.IsError || name != "" {
		t.Fatalf("res=%+v err=%v name=%q", res, err, name)
	}
}

func TestCreateProjectRefusesWhenNoRegionsAreOffered(t *testing.T) {
	var name, region, id string
	api := stubPlatform{regions: []platform.Region{}, gotName: &name, gotRegion: &region, gotID: &id}
	res, _, err := createProjectHandler(api)(t.Context(), nil, CreateProjectInput{Name: "Acme", Region: "us"})
	if err != nil || !res.IsError || name != "" {
		t.Fatalf("res=%+v err=%v name=%q", res, err, name)
	}
	if txt := resultText(res); !strings.Contains(txt, "no regions are available") || strings.Contains(txt, "one of") {
		t.Errorf("text = %q", txt)
	}
}
