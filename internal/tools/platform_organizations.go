package tools

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// OrganizationAPI is the part of the Platform client the organization tools use.
type OrganizationAPI interface {
	ListOrganizations(ctx context.Context, projectID string) ([]platform.Organization, error)
	CreateOrganization(ctx context.Context, projectID, name string, domains []string) (platform.Organization, error)
	SendSetupLink(ctx context.Context, organizationID, email string, agreed *int32) (platform.SetupLink, error)
}

func registerPlatformOrganizations(s *mcp.Server, api OrganizationAPI, allowWrites bool) {
	addTool(s, &mcp.Tool{
		Name:        "skycloak_list_organizations",
		Description: "List the organizations of one project: the companies that are its customers, with each one's ID, domains and the state of its company sign-in and user sync.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "List organizations"},
	}, listOrganizationsHandler(api))
	if allowWrites {
		addTool(s, &mcp.Tool{
			Name:        "skycloak_add_organization",
			Description: "Add an organization (a company that is a customer of the project) with its name and optionally its email domains. Company sign-in starts as not set up; skycloak_send_setup_link is the next step.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: false, DestructiveHint: ptr(false), Title: "Add organization"},
		}, addOrganizationHandler(api))
		addTool(s, &mcp.Tool{
			Name:        "skycloak_send_setup_link",
			Description: "Get an organization's setup link, where its IT admin verifies its domains and connects company sign-in, and with an email address also email the link there. If there is a price to agree to, nothing is sent and the answer shows it: tell the person, and only after they clearly agree call again with confirm=true and the enterprise_customers number from that answer.",
			Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(true), ReadOnlyHint: false, DestructiveHint: ptr(false), Title: "Send setup link"},
		}, sendSetupLinkHandler(api))
	}
}

// ListOrganizationsInput is the input of skycloak_list_organizations.
type ListOrganizationsInput struct {
	ProjectID string `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
}

// ListOrganizationsOutput is the structured organization list.
type ListOrganizationsOutput struct {
	Organizations []platform.Organization `json:"organizations"`
}

// AddOrganizationInput is the input of skycloak_add_organization.
type AddOrganizationInput struct {
	ProjectID string   `json:"project_id" jsonschema:"the project ID, as shown by skycloak_list_projects"`
	Name      string   `json:"name" jsonschema:"the company's name, shown to its staff on the sign-in page"`
	Domains   []string `json:"domains,omitempty" jsonschema:"optional: the email domains of the company's staff"`
}

// SendSetupLinkInput is the input of skycloak_send_setup_link.
type SendSetupLinkInput struct {
	OrganizationID      string `json:"organization_id" jsonschema:"the organization ID, as shown by skycloak_list_organizations"`
	Email               string `json:"email,omitempty" jsonschema:"optional: the IT admin's email address. Left out, the link is returned and not emailed."`
	Confirm             bool   `json:"confirm,omitempty" jsonschema:"true only after the person clearly agreed to the price a previous answer showed"`
	EnterpriseCustomers int32  `json:"enterprise_customers,omitempty" jsonschema:"with confirm=true: the enterprise_customers number from the answer the person agreed to"`
}

func listOrganizationsHandler(api OrganizationAPI) mcp.ToolHandlerFor[ListOrganizationsInput, ListOrganizationsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in ListOrganizationsInput) (*mcp.CallToolResult, ListOrganizationsOutput, error) {
		orgs, err := api.ListOrganizations(ctx, in.ProjectID)
		if err != nil {
			return platformToolError(err), ListOrganizationsOutput{}, nil
		}
		var b strings.Builder
		fmt.Fprintf(&b, "%d organization(s).", len(orgs))
		for _, o := range orgs {
			fmt.Fprintf(&b, "\n- %s", organizationLine(o))
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, ListOrganizationsOutput{Organizations: orgs}, nil
	}
}

func organizationLine(o platform.Organization) string {
	var b strings.Builder
	b.WriteString(o.Name)
	if o.ID != "" {
		fmt.Fprintf(&b, ", id %s", o.ID)
	}
	for _, d := range o.Domains {
		state := "not verified"
		if d.Verified {
			state = "verified"
		}
		fmt.Fprintf(&b, ", domain %s (%s)", d.Name, state)
	}
	if o.SSO != "" {
		fmt.Fprintf(&b, ", company sign-in %s", o.SSO)
	}
	if o.SCIM != "" {
		fmt.Fprintf(&b, ", user sync %s", o.SCIM)
	}
	return b.String()
}

func addOrganizationHandler(api OrganizationAPI) mcp.ToolHandlerFor[AddOrganizationInput, platform.Organization] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in AddOrganizationInput) (*mcp.CallToolResult, platform.Organization, error) {
		name := strings.TrimSpace(in.Name)
		if name == "" {
			return errResult("name is required."), platform.Organization{}, nil
		}
		o, err := api.CreateOrganization(ctx, in.ProjectID, name, nonBlank(in.Domains, true))
		if err != nil {
			var price *platform.PriceError
			if errors.As(err, &price) {
				return errResult("Nothing was added.\n" + priceNotice(price) + "\nThis tool cannot send a yes to a price: show this to the person and do not call it again."), platform.Organization{}, nil
			}
			return platformToolError(err), platform.Organization{}, nil
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "Added organization " + organizationLine(o) + "."}}}, o, nil
	}
}

func sendSetupLinkHandler(api OrganizationAPI) mcp.ToolHandlerFor[SendSetupLinkInput, platform.SetupLink] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in SendSetupLinkInput) (*mcp.CallToolResult, platform.SetupLink, error) {
		// A number without the yes is not sent, so the API answers with its
		// notice instead of acting.
		var agreed *int32
		if in.Confirm && in.EnterpriseCustomers > 0 {
			agreed = &in.EnterpriseCustomers
		}
		link, err := api.SendSetupLink(ctx, in.OrganizationID, strings.TrimSpace(in.Email), agreed)
		if err != nil {
			var price *platform.PriceError
			if errors.As(err, &price) {
				return errResult(fmt.Sprintf("Nothing was sent.\n%s\nShow this to the person. Only after they clearly agree, call again with confirm=true and enterprise_customers=%d.",
					priceNotice(price), price.Price.EnterpriseCustomers)), platform.SetupLink{}, nil
			}
			return platformToolError(err), platform.SetupLink{}, nil
		}
		var b strings.Builder
		if link.SentTo != "" {
			fmt.Fprintf(&b, "Emailed the setup link to %s.", link.SentTo)
		} else {
			b.WriteString("Setup link, not emailed.")
		}
		fmt.Fprintf(&b, "\n- link: %s\n- expires: %s\nWhoever holds the link can set up the organization until it expires, so share it only with its IT admin.",
			link.URL, link.ExpiresAt.Format(time.RFC3339))
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, link, nil
	}
}

// priceNotice is the API's refusal with its sentence and numbers unchanged. The
// tool works out no amount of its own.
func priceNotice(e *platform.PriceError) string {
	var b strings.Builder
	b.WriteString(e.Message)
	fmt.Fprintf(&b, "\n- amount a month before tax, in the currency's smallest unit: %d", e.Price.Amount)
	fmt.Fprintf(&b, "\n- currency: %s", e.Price.Currency)
	fmt.Fprintf(&b, "\n- enterprise_customers: %d", e.Price.EnterpriseCustomers)
	if e.Price.From != nil {
		fmt.Fprintf(&b, "\n- charged from, at the earliest: %s", e.Price.From.Format(time.RFC3339))
	}
	return b.String()
}
