package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	openapi_types "github.com/oapi-codegen/runtime/types"

	"github.com/sky-cloak/skycloak-mcp/internal/platformclient"
)

// codePriceNotAgreed is the API's code for a request it will not act on until
// the person agrees to a price.
const codePriceNotAgreed = "price_not_agreed"

// Organization is one business customer of a project, as the tools show it.
type Organization struct {
	ID        string               `json:"id,omitempty" jsonschema:"the organization ID"`
	ProjectID string               `json:"project_id,omitempty" jsonschema:"the project the organization's staff sign in to"`
	Name      string               `json:"name" jsonschema:"the organization's name, shown to its staff on the sign-in page"`
	Domains   []OrganizationDomain `json:"domains,omitempty" jsonschema:"the email domains of the organization's staff"`
	SSO       string               `json:"sso,omitempty" jsonschema:"how far company sign-in has come: connected, pending or not_set_up"`
	SCIM      string               `json:"scim,omitempty" jsonschema:"how far automatic user sync has come: connected, pending or not_set_up"`
}

// OrganizationDomain is one email domain of an organization.
type OrganizationDomain struct {
	Name     string `json:"name" jsonschema:"the domain"`
	Verified bool   `json:"verified" jsonschema:"whether the organization proved it holds the domain"`
}

// SetupLink is the page where an organization's IT admin sets up company
// sign-in. Whoever holds the address can use it until it expires.
type SetupLink struct {
	URL       string    `json:"url" jsonschema:"the setup page's address; whoever holds it can set up the organization until it expires"`
	ExpiresAt time.Time `json:"expires_at" jsonschema:"when the link stops working"`
	SentTo    string    `json:"sent_to,omitempty" jsonschema:"the address the link was just emailed to, absent when none was named"`
}

// Price is what the API asks a yes to, with its numbers as the API gave them.
type Price struct {
	EnterpriseCustomers int32
	// Amount is in the currency's smallest unit.
	Amount   int64
	Currency string
	// From is the earliest it is charged from, nil when the API names none.
	From *time.Time
}

// PriceError is a refusal that asks for a yes to a price. Nothing was changed.
type PriceError struct {
	*APIError
	Price Price
}

// Unwrap lets AsAPIError see the refusal underneath.
func (e *PriceError) Unwrap() error { return e.APIError }

// priceError is statusError for the operations that may ask for a yes to a
// price: a refusal that names one comes back as a *PriceError.
func (c *Client) priceError(resp *http.Response, body []byte) error {
	err := c.statusError(resp, body)
	apiErr, ok := AsAPIError(err)
	if !ok || apiErr.Code != codePriceNotAgreed {
		return err
	}
	var p platformclient.ConflictError
	if json.Unmarshal(body, &p) != nil || p.Price == nil {
		return err
	}
	return &PriceError{APIError: apiErr, Price: Price{
		EnterpriseCustomers: p.Price.EnterpriseCustomers,
		Amount:              p.Price.Amount,
		Currency:            p.Price.Currency,
		From:                p.Price.From,
	}}
}

// ListOrganizations returns every organization of one project, oldest first.
func (c *Client) ListOrganizations(ctx context.Context, projectID string) ([]Organization, error) {
	pid, err := ParseProjectID(projectID)
	if err != nil {
		return nil, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return nil, err
	}
	out := []Organization{}
	params := &platformclient.OrganizationsListParams{ProjectId: &pid}
	for range maxPages {
		resp, err := c.gen.OrganizationsListWithResponse(ctx, ws, params)
		if err != nil {
			return nil, err
		}
		if resp.JSON200 == nil {
			return nil, c.statusError(resp.HTTPResponse, resp.Body)
		}
		for i := range resp.JSON200.Items {
			out = append(out, organizationFromAPI(&resp.JSON200.Items[i]))
		}
		next := resp.JSON200.NextCursor
		if next == nil || *next == "" {
			return out, nil
		}
		params.Cursor = next
	}
	return nil, fmt.Errorf("organizations list did not end after %d pages", maxPages)
}

// CreateOrganization adds an organization to a project. No domains leaves the
// field out of the request.
func (c *Client) CreateOrganization(ctx context.Context, projectID, name string, domains []string) (Organization, error) {
	pid, err := ParseProjectID(projectID)
	if err != nil {
		return Organization{}, err
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return Organization{}, err
	}
	req := platformclient.NewOrganization{ProjectId: pid, Name: name}
	if len(domains) > 0 {
		req.Domains = &domains
	}
	resp, err := c.gen.OrganizationsCreateWithResponse(ctx, ws, req)
	if err != nil {
		return Organization{}, err
	}
	if resp.JSON201 == nil {
		return Organization{}, c.priceError(resp.HTTPResponse, resp.Body)
	}
	return organizationFromAPI(resp.JSON201), nil
}

// SendSetupLink answers an organization's setup link and, with an email
// address, emails it there. agreed is the number of enterprise customers of the
// price the person said yes to, or nil when they have not said yes; the API
// alone decides whether a yes is needed.
func (c *Client) SendSetupLink(ctx context.Context, organizationID, email string, agreed *int32) (SetupLink, error) {
	var oid platformclient.Id
	if err := oid.UnmarshalText([]byte(strings.TrimSpace(organizationID))); err != nil {
		return SetupLink{}, fmt.Errorf("organization_id %q is not a valid organization ID", organizationID)
	}
	ws, err := c.workspace(ctx)
	if err != nil {
		return SetupLink{}, err
	}
	var req platformclient.SetupLinkRequest
	if email != "" {
		to := openapi_types.Email(email)
		req.Email = &to
	}
	resp, err := c.gen.OrganizationsSendSetupLinkWithResponse(ctx, ws, oid, &platformclient.OrganizationsSendSetupLinkParams{EnterpriseCustomers: agreed}, req)
	if err != nil {
		return SetupLink{}, err
	}
	if resp.JSON200 == nil {
		return SetupLink{}, c.priceError(resp.HTTPResponse, resp.Body)
	}
	out := SetupLink{URL: resp.JSON200.Url, ExpiresAt: resp.JSON200.ExpiresAt}
	if resp.JSON200.SentTo != nil {
		out.SentTo = string(*resp.JSON200.SentTo)
	}
	return out, nil
}

func organizationFromAPI(o *platformclient.Organization) Organization {
	out := Organization{Name: o.Name}
	if o.Id != nil {
		out.ID = o.Id.String()
	}
	if o.ProjectId != nil {
		out.ProjectID = o.ProjectId.String()
	}
	if o.Domains != nil {
		for _, d := range *o.Domains {
			out.Domains = append(out.Domains, OrganizationDomain{Name: d.Name, Verified: d.Verified})
		}
	}
	if o.Sso != nil {
		out.SSO = string(o.Sso.Status)
	}
	if o.Scim != nil {
		out.SCIM = string(o.Scim.Status)
	}
	return out
}
