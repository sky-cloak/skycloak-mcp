package platform

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"testing"
)

const orgID = "55555555-5555-5555-5555-555555555555"

const orgJSON = `{"id":"` + orgID + `","workspaceId":"` + wsID + `","projectId":"` + projID + `","name":"Globex","domains":[{"name":"globex.example","verified":true}],"sso":{"status":"pending"},"scim":{"status":"not_set_up"},"createdAt":"2026-12-01T00:00:00Z"}`

const priceRefusal = `{"type":"about:blank","title":"Conflict","status":409,"code":"price_not_agreed","message":"The notice from the API.","detail":"The notice from the API.","price":{"enterpriseCustomers":7,"amount":1234,"currency":"usd","from":"2027-02-03T00:00:00Z"}}`

// orgHandler serves the organization operations of one workspace and records
// what each write was sent. agreedWith is the number that gets a setup link;
// any other, or none, gets the price refusal.
func orgHandler(agreedWith string, sent *[]string) http.HandlerFunc {
	base := "/v1/workspaces/" + wsID + "/organizations"
	return func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "GET " + base:
			*sent = append(*sent, r.URL.RawQuery)
			if r.URL.Query().Get("cursor") == "" {
				writeJSON(w, 200, `{"items":[`+orgJSON+`],"nextCursor":"next"}`)
			} else {
				writeJSON(w, 200, `{"items":[`+orgJSON+`]}`)
			}
		case "POST " + base:
			*sent = append(*sent, string(body))
			writeJSON(w, 201, orgJSON)
		case "POST " + base + "/" + orgID + "/setup-link":
			*sent = append(*sent, r.URL.RawQuery+" "+string(body))
			if r.URL.Query().Get("enterpriseCustomers") != agreedWith {
				writeJSON(w, 409, priceRefusal)
				return
			}
			writeJSON(w, 200, `{"url":"https://signin.example.test/setup/abc","expiresAt":"2027-01-08T00:00:00Z","sentTo":"it@globex.example"}`)
		default:
			http.NotFound(w, r)
		}
	}
}

func TestListOrganizationsFollowsPagesWithinOneProject(t *testing.T) {
	var sent []string
	c := newTestClient(t, orgHandler("", &sent))
	orgs, err := c.ListOrganizations(context.Background(), projID)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"projectId=" + projID, "projectId=" + projID + "&cursor=next"}; !slices.Equal(sent, want) {
		t.Fatalf("queries = %v, want %v", sent, want)
	}
	o := orgs[0]
	if len(orgs) != 2 || o.ID != orgID || o.ProjectID != projID || o.Name != "Globex" || o.SSO != "pending" || o.SCIM != "not_set_up" ||
		len(o.Domains) != 1 || o.Domains[0] != (OrganizationDomain{Name: "globex.example", Verified: true}) {
		t.Fatalf("orgs = %+v", orgs)
	}
}

func TestCreateOrganizationSendsProjectNameAndDomains(t *testing.T) {
	var sent []string
	c := newTestClient(t, orgHandler("", &sent))
	for _, domains := range [][]string{{"globex.example"}, nil} {
		if _, err := c.CreateOrganization(context.Background(), projID, "Globex", domains); err != nil {
			t.Fatal(err)
		}
	}
	var with, without map[string]any
	if err := json.Unmarshal([]byte(sent[0]), &with); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(sent[1]), &without); err != nil {
		t.Fatal(err)
	}
	if with["projectId"] != projID || with["name"] != "Globex" || with["domains"] == nil {
		t.Fatalf("body = %v", with)
	}
	if _, ok := without["domains"]; ok {
		t.Fatalf("no domains must leave the field out: %v", without)
	}
}

func TestSendSetupLinkReturnsThePriceThenSendsTheYes(t *testing.T) {
	var sent []string
	c := newTestClient(t, orgHandler("7", &sent))

	_, err := c.SendSetupLink(context.Background(), orgID, "it@globex.example", nil)
	var price *PriceError
	if !errors.As(err, &price) {
		t.Fatalf("err = %v, want a *PriceError", err)
	}
	p := price.Price
	if price.Message != "The notice from the API." || p.Amount != 1234 || p.Currency != "usd" || p.EnterpriseCustomers != 7 || p.From == nil {
		t.Fatalf("price = %+v, message %q", p, price.Message)
	}
	if apiErr, ok := AsAPIError(err); !ok || apiErr.StatusCode != 409 {
		t.Fatalf("the refusal must still read as an API error: %v", err)
	}

	yes := int32(7)
	link, err := c.SendSetupLink(context.Background(), orgID, "", &yes)
	if err != nil {
		t.Fatal(err)
	}
	if link.URL != "https://signin.example.test/setup/abc" || link.SentTo != "it@globex.example" || link.ExpiresAt.IsZero() {
		t.Fatalf("link = %+v", link)
	}
	if want := []string{` {"email":"it@globex.example"}`, `enterpriseCustomers=7 {}`}; !slices.Equal(sent, want) {
		t.Fatalf("sent = %q, want %q", sent, want)
	}
}

func TestSendSetupLinkKeepsOtherRefusalsAsTheyAre(t *testing.T) {
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/workspaces" {
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
			return
		}
		writeJSON(w, 409, `{"status":409,"code":"enterprise_customer_limit","message":"Talk to us."}`)
	})
	_, err := c.SendSetupLink(context.Background(), orgID, "", nil)
	var price *PriceError
	apiErr, ok := AsAPIError(err)
	if errors.As(err, &price) || !ok || apiErr.Code != "enterprise_customer_limit" || apiErr.Message != "Talk to us." {
		t.Fatalf("err = %v", err)
	}
}
