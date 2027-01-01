package tools

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

var sampleOrganization = platform.Organization{
	ID: "o1", ProjectID: "p1", Name: "Globex", SSO: "pending", SCIM: "not_set_up",
	Domains: []platform.OrganizationDomain{{Name: "globex.example"}},
}

var sampleLink = platform.SetupLink{URL: "https://signin.example.test/setup/abc", ExpiresAt: time.Date(2027, 1, 8, 0, 0, 0, 0, time.UTC)}

// stubOrganizations refuses a setup link with price until it is sent the number
// that price names. A nil price asks nothing.
type stubOrganizations struct {
	price *platform.PriceError
	// what an add and a list fail with
	err error
	// what each call was made with
	added        []string
	addedDomains []string
	sent         []*int32
	email        string
}

func (s *stubOrganizations) ListOrganizations(context.Context, string) ([]platform.Organization, error) {
	return []platform.Organization{sampleOrganization}, s.err
}

func (s *stubOrganizations) CreateOrganization(_ context.Context, _, name string, domains []string) (platform.Organization, error) {
	s.added, s.addedDomains = append(s.added, name), domains
	if s.err != nil {
		return platform.Organization{}, s.err
	}
	return sampleOrganization, nil
}

func (s *stubOrganizations) SendSetupLink(_ context.Context, _, email string, agreed *int32) (platform.SetupLink, error) {
	s.sent, s.email = append(s.sent, agreed), email
	if s.price != nil && (agreed == nil || *agreed != s.price.Price.EnterpriseCustomers) {
		return platform.SetupLink{}, s.price
	}
	link := sampleLink
	link.SentTo = email
	return link, nil
}

func samplePrice() *platform.PriceError {
	from := time.Date(2027, 2, 3, 0, 0, 0, 0, time.UTC)
	return &platform.PriceError{
		APIError: &platform.APIError{StatusCode: 409, Code: "price_not_agreed", Message: "The notice from the API."},
		Price:    platform.Price{EnterpriseCustomers: 7, Amount: 1234, Currency: "usd", From: &from},
	}
}

// callPlatformTool goes through a server, so the input and output schemas are
// checked as a client would meet them.
func callPlatformTool(t *testing.T, api PlatformAPI, name string, args map[string]any) *mcp.CallToolResult {
	t.Helper()
	s := mcp.NewServer(&mcp.Implementation{Name: "t", Version: "0"}, nil)
	RegisterPlatform(s, api, true)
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
	res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestOrganizationToolsGateWrites(t *testing.T) {
	read := platformToolNames(t, stubPlatform{}, false)
	write := platformToolNames(t, stubPlatform{}, true)
	if !slices.Contains(read, "skycloak_list_organizations") {
		t.Fatalf("list missing without writes: %v", read)
	}
	for _, name := range []string{"skycloak_add_organization", "skycloak_send_setup_link"} {
		if slices.Contains(read, name) || !slices.Contains(write, name) {
			t.Errorf("%s must be registered only with writes", name)
		}
	}
}

func TestListOrganizationsTool(t *testing.T) {
	res := callPlatformTool(t, stubPlatform{stubOrganizations: &stubOrganizations{}}, "skycloak_list_organizations", map[string]any{"project_id": "p1"})
	if res.IsError {
		t.Fatalf("res = %s", resultText(res))
	}
	for _, want := range []string{"1 organization(s).", "Globex, id o1", "domain globex.example (not verified)", "company sign-in pending", "user sync not_set_up"} {
		if !strings.Contains(resultText(res), want) {
			t.Errorf("text %q lacks %q", resultText(res), want)
		}
	}
}

func TestAddOrganizationTool(t *testing.T) {
	orgs := &stubOrganizations{}
	res := callPlatformTool(t, stubPlatform{stubOrganizations: orgs}, "skycloak_add_organization",
		map[string]any{"project_id": "p1", "name": " Globex ", "domains": []string{" globex.example ", ""}})
	if res.IsError || !strings.Contains(resultText(res), "Added organization Globex") {
		t.Fatalf("res = %s", resultText(res))
	}
	if !slices.Equal(orgs.added, []string{"Globex"}) || !slices.Equal(orgs.addedDomains, []string{"globex.example"}) {
		t.Fatalf("added %q with %q", orgs.added, orgs.addedDomains)
	}

	orgs = &stubOrganizations{}
	res = callPlatformTool(t, stubPlatform{stubOrganizations: orgs}, "skycloak_add_organization", map[string]any{"project_id": "p1", "name": " "})
	if !res.IsError || len(orgs.added) != 0 {
		t.Fatalf("a blank name must not be sent: %s", resultText(res))
	}
}

func TestAddOrganizationToolShowsTheAPINotice(t *testing.T) {
	res := callPlatformTool(t, stubPlatform{stubOrganizations: &stubOrganizations{err: samplePrice()}}, "skycloak_add_organization",
		map[string]any{"project_id": "p1", "name": "Globex"})
	for _, want := range []string{"Nothing was added.", "The notice from the API.", ": 1234", "currency: usd", "enterprise_customers: 7", "do not call it again"} {
		if !res.IsError || !strings.Contains(resultText(res), want) {
			t.Errorf("text %q lacks %q", resultText(res), want)
		}
	}
}

func TestSendSetupLinkToolNeedsTheYes(t *testing.T) {
	// Neither half of the yes is enough by itself.
	for name, extra := range map[string]map[string]any{
		"first call":     {},
		"number alone":   {"enterprise_customers": 7},
		"confirm alone":  {"confirm": true},
		"an old number":  {"confirm": true, "enterprise_customers": 6},
		"confirm denied": {"confirm": false, "enterprise_customers": 7},
	} {
		t.Run(name, func(t *testing.T) {
			args := map[string]any{"organization_id": "o1", "email": "it@globex.example"}
			for k, v := range extra {
				args[k] = v
			}
			res := callPlatformTool(t, stubPlatform{stubOrganizations: &stubOrganizations{price: samplePrice()}}, "skycloak_send_setup_link", args)
			if !res.IsError {
				t.Fatalf("sent without a yes: %s", resultText(res))
			}
			for _, want := range []string{
				"Nothing was sent.", "The notice from the API.", ": 1234", "currency: usd",
				"charged from, at the earliest: 2027-02-03T00:00:00Z",
				"call again with confirm=true and enterprise_customers=7",
			} {
				if !strings.Contains(resultText(res), want) {
					t.Errorf("text %q lacks %q", resultText(res), want)
				}
			}
			if strings.Contains(resultText(res), sampleLink.URL) {
				t.Errorf("the refusal shows a link: %q", resultText(res))
			}
		})
	}

	orgs := &stubOrganizations{price: samplePrice()}
	res := callPlatformTool(t, stubPlatform{stubOrganizations: orgs}, "skycloak_send_setup_link",
		map[string]any{"organization_id": "o1", "email": " it@globex.example ", "confirm": true, "enterprise_customers": 7})
	if res.IsError {
		t.Fatalf("res = %s", resultText(res))
	}
	if len(orgs.sent) != 1 || orgs.sent[0] == nil || *orgs.sent[0] != 7 || orgs.email != "it@globex.example" {
		t.Fatalf("sent = %+v", orgs)
	}
	for _, want := range []string{"Emailed the setup link to it@globex.example.", sampleLink.URL, "2027-01-08T00:00:00Z"} {
		if !strings.Contains(resultText(res), want) {
			t.Errorf("text %q lacks %q", resultText(res), want)
		}
	}
}

// When the API asks nothing, the link is made on the first call.
func TestSendSetupLinkToolWithNothingToAgreeTo(t *testing.T) {
	orgs := &stubOrganizations{}
	res := callPlatformTool(t, stubPlatform{stubOrganizations: orgs}, "skycloak_send_setup_link", map[string]any{"organization_id": "o1"})
	if res.IsError || !strings.Contains(resultText(res), "Setup link, not emailed.") || !strings.Contains(resultText(res), sampleLink.URL) {
		t.Fatalf("res = %s", resultText(res))
	}
	if len(orgs.sent) != 1 || orgs.sent[0] != nil {
		t.Fatalf("sent = %+v", orgs.sent)
	}
}

func TestAddOrganizationToolKeepsTheAPIWordsAtTheLimit(t *testing.T) {
	refusal := &platform.APIError{StatusCode: 409, Code: "enterprise_customer_limit", Message: "Talk to us."}
	res := callPlatformTool(t, stubPlatform{stubOrganizations: &stubOrganizations{err: refusal}}, "skycloak_add_organization",
		map[string]any{"project_id": "p1", "name": "Globex"})
	if !res.IsError || !strings.Contains(resultText(res), "Talk to us.") {
		t.Fatalf("res = %s", resultText(res))
	}
}
