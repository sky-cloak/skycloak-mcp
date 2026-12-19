package tools

import (
	"context"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

const defaultLogLimit = 50

// maxEventLimit mirrors PageLimit's maximum in openapi.yaml.
const maxEventLimit = 100

// maxSecurityLogLimit mirrors LogPageLimit's maximum in openapi.yaml.
const maxSecurityLogLimit = 1000

func registerObservabilityReadTools(s *mcp.Server, api API) {
	addTool(s, &mcp.Tool{
		Name: "skycloak_get_logs",
		Description: "Read one cluster's recent Keycloak server process logs, each entry with timestamp, level, category and message, optionally narrowed by level and a free-text search (limit defaults to 50). " +
			"Not edge or WAF traffic; use skycloak_get_security_logs for that. Not Keycloak user or admin events either; use skycloak_query_events for logins and admin operations.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get logs"},
	}, getLogsHandler(api))

	addTool(s, &mcp.Tool{
		Name: "skycloak_get_security_logs",
		Description: "Read one cluster's recent WAF and edge-security log entries: the action taken, attack type, source IP, HTTP method and message for requests the edge inspected or blocked (limit defaults to 50, max 1000). Without start_time the API covers only the last hour. Use start_time and end_time (RFC 3339) to go back up to 90 days. Each entry lists matched_rules with each rule_id and matched_variable when recorded. " +
			"The result says has_more and next_offset: to read a full range, page with offset until has_more is false. " +
			"Entries also carry the request context when recorded: client_id, user_agent, referer (no query), origin, forwarded_for, a has_* flag for each of four session cookies (values are never stored), keycloak_status (absent when the edge blocked the request), and asn with asn_org. " +
			"Not Keycloak's own server logs; use skycloak_get_logs. Not login or admin events; use skycloak_query_events. For the rules producing these entries, see skycloak_get_cluster_security.",
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Get security logs"},
	}, getSecurityLogsHandler(api))

	addTool(s, &mcp.Tool{
		Name:        "skycloak_query_events",
		Description: queryEventsDescription,
		Annotations: &mcp.ToolAnnotations{OpenWorldHint: ptr(false), ReadOnlyHint: true, Title: "Query events"},
	}, queryEventsHandler(api))
}

// GetLogsInput is the input schema for skycloak_get_logs.
type GetLogsInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	Level     string `json:"level,omitempty" jsonschema:"filter by log level: info, warn, error, or debug (case-insensitive)"`
	Search    string `json:"search,omitempty" jsonschema:"free-text search"`
	Limit     int    `json:"limit,omitempty" jsonschema:"max entries to return (default 50)"`
}

// LogsOutput is the structured result for log queries.
type LogsOutput struct {
	Logs  []skycloak.LogEntry `json:"logs"`
	Count int                 `json:"count"`
}

func getLogsHandler(api API) mcp.ToolHandlerFor[GetLogsInput, LogsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in GetLogsInput) (*mcp.CallToolResult, LogsOutput, error) {
		if in.ClusterID == "" {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "cluster_id is required"}}}, LogsOutput{}, nil
		}
		limit := in.Limit
		if limit <= 0 {
			limit = defaultLogLimit
		}
		logs, err := api.GetLogs(ctx, in.ClusterID, skycloak.LogQuery{Limit: limit, Level: enumLogLevel.canonical(in.Level), Search: in.Search})
		if err != nil {
			return toolError(err), LogsOutput{}, nil
		}
		var b strings.Builder
		for _, l := range logs {
			fmt.Fprintf(&b, "%s [%s] %s: %s\n", l.Timestamp, l.Level, l.Category, l.Message)
		}
		if len(logs) == 0 {
			b.WriteString("No log entries matched.")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, LogsOutput{Logs: logs, Count: len(logs)}, nil
	}
}

// GetSecurityLogsInput is the input schema for skycloak_get_security_logs.
type GetSecurityLogsInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	Search    string `json:"search,omitempty" jsonschema:"free-text search"`
	Limit     int    `json:"limit,omitempty" jsonschema:"max entries to return (default 50, max 1000)"`
	Offset    int    `json:"offset,omitempty" jsonschema:"number of entries to skip, for paging; use next_offset from the previous result"`
	StartTime string `json:"start_time,omitempty" jsonschema:"inclusive start time, RFC3339. Without it the API only covers the last hour"`
	EndTime   string `json:"end_time,omitempty" jsonschema:"inclusive end time, RFC3339"`
}

// SecurityLogsOutput is the structured result.
type SecurityLogsOutput struct {
	Logs  []skycloak.SecurityLogEntry `json:"logs"`
	Count int                         `json:"count"`
	// HasMore is true when entries remain past this page; NextOffset is the
	// offset that reads them and is set only then.
	HasMore    bool `json:"has_more"`
	NextOffset int  `json:"next_offset,omitempty"`
}

func getSecurityLogsHandler(api API) mcp.ToolHandlerFor[GetSecurityLogsInput, SecurityLogsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in GetSecurityLogsInput) (*mcp.CallToolResult, SecurityLogsOutput, error) {
		if in.ClusterID == "" {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "cluster_id is required"}}}, SecurityLogsOutput{}, nil
		}
		limit := in.Limit
		if limit <= 0 {
			limit = defaultLogLimit
		}
		if limit > maxSecurityLogLimit {
			return errResult(fmt.Sprintf("limit is capped at %d; page with offset for more", maxSecurityLogLimit)), SecurityLogsOutput{}, nil
		}
		// One extra entry is requested so the result can say whether more remain.
		fetch := min(limit+1, maxSecurityLogLimit)
		logs, err := api.GetSecurityLogs(ctx, in.ClusterID, skycloak.SecurityLogQuery{
			Limit: fetch, Offset: in.Offset, Search: in.Search, StartTime: in.StartTime, EndTime: in.EndTime,
		})
		if err != nil {
			return toolError(err), SecurityLogsOutput{}, nil
		}
		// A full page at the API maximum cannot be told apart from a last page
		// that is exactly full, so it counts as more.
		hasMore := len(logs) > limit || (limit == maxSecurityLogLimit && len(logs) == limit)
		if len(logs) > limit {
			logs = logs[:limit]
		}
		var b strings.Builder
		for i, l := range logs {
			if l.MatchedRules == nil {
				logs[i].MatchedRules = []skycloak.MatchedSecurityRule{}
			}
			fmt.Fprintf(&b, "%s %s %s %s %s - %s", l.Timestamp, l.Action, l.Type, l.SourceIP, l.Method, l.Message)
			for j, rule := range l.MatchedRules {
				if j == 0 {
					b.WriteString(" rules: ")
				} else {
					b.WriteString(", ")
				}
				b.WriteString(rule.RuleID)
				if rule.MatchedVariable != "" {
					fmt.Fprintf(&b, " (%s)", rule.MatchedVariable)
				}
			}
			b.WriteByte('\n')
		}
		if len(logs) == 0 {
			b.WriteString("No security log entries matched.")
		}
		out := SecurityLogsOutput{Logs: logs, Count: len(logs), HasMore: hasMore}
		if hasMore {
			out.NextOffset = in.Offset + len(logs)
			fmt.Fprintf(&b, "More entries remain: call again with offset=%d.", out.NextOffset)
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, out, nil
	}
}

// queryEventsDescription spells out what search does and does not cover. It read
// as "free-text search" before, which invites the assumption that it matches the
// event type; it never has, so a caller filtering for LOGIN_ERROR that way gets
// zero results for a realm that has them, and reads that as "no failed logins".
const queryEventsDescription = "Query one cluster's Keycloak user and admin events (logins, token grants, admin operations) and return the matching rows. " +
	"Filter user events with types and error, admin events with operation_types, and either kind with realm, username, start_time/end_time and order; without start_time the API covers only the last 24 hours. " +
	"search only matches username, client_id, realm_name and ip_address: it does not match the event type, so use types or operation_types for that. " +
	"limit is capped at 100 per call, so page with offset. For the same events as a CSV document use skycloak_export_cluster_events, and for Keycloak's process logs use skycloak_get_logs."

// QueryEventsInput is the input schema for skycloak_query_events.
type QueryEventsInput struct {
	ClusterID string `json:"cluster_id" jsonschema:"the cluster ID"`
	Category  string `json:"category,omitempty" jsonschema:"event category: user or admin (case-insensitive)"`
	Realm     string `json:"realm,omitempty" jsonschema:"filter by realm name"`
	Username  string `json:"username,omitempty" jsonschema:"filter by username"`
	Search    string `json:"search,omitempty" jsonschema:"substring match over username, client_id, realm_name and ip_address only; does NOT match event type"`
	Limit     int    `json:"limit,omitempty" jsonschema:"max events to return (default 50, max 100)"`
	Offset    int    `json:"offset,omitempty" jsonschema:"number of events to skip, for paging past the 100-per-call cap"`

	StartTime string `json:"start_time,omitempty" jsonschema:"inclusive start time, RFC3339. Without it the API only covers the last 24 hours"`
	EndTime   string `json:"end_time,omitempty" jsonschema:"inclusive end time, RFC3339"`

	Types          []string `json:"types,omitempty" jsonschema:"user event types to match, e.g. LOGIN, LOGIN_ERROR, LOGOUT, REGISTER (case-insensitive). User events only"`
	OperationTypes []string `json:"operation_types,omitempty" jsonschema:"admin operation types to match: CREATE, UPDATE, DELETE or ACTION (case-insensitive). Admin events only"`
	Error          string   `json:"error,omitempty" jsonschema:"filter user events by Keycloak error code, e.g. invalid_user_credentials"`
	Order          string   `json:"order,omitempty" jsonschema:"timestamp sort order: asc or desc (case-insensitive, default desc)"`
}

// EventsOutput is the structured result.
type EventsOutput struct {
	Events []skycloak.EventEntry `json:"events"`
	Count  int                   `json:"count"`
}

func queryEventsHandler(api API) mcp.ToolHandlerFor[QueryEventsInput, EventsOutput] {
	return func(ctx context.Context, _ *mcp.CallToolRequest, in QueryEventsInput) (*mcp.CallToolResult, EventsOutput, error) {
		if in.ClusterID == "" {
			return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: "cluster_id is required"}}}, EventsOutput{}, nil
		}
		limit := in.Limit
		if limit <= 0 {
			limit = defaultLogLimit
		}
		// Refused here rather than forwarded: the API answers an over-limit
		// request with "Invalid parameter: limit" and no bound, which is what
		// made callers bisect to discover the maximum.
		if limit > maxEventLimit {
			return errResult(fmt.Sprintf("limit is capped at %d; page with offset for more", maxEventLimit)), EventsOutput{}, nil
		}
		// A list whose entries are all blank folds to no filter at all, so the
		// query would return the category unfiltered while the caller believes
		// it narrowed. Same silent-drop class as the rest of this handler's
		// refusals, caught here because the client never sees the raw values.
		types := canonicalEach(enumUserEventType, in.Types)
		operationTypes := canonicalEach(enumAdminOperationType, in.OperationTypes)
		if len(in.Types) > 0 && len(types) == 0 {
			return errResult("types contained no usable values"), EventsOutput{}, nil
		}
		if len(in.OperationTypes) > 0 && len(operationTypes) == 0 {
			return errResult("operation_types contained no usable values"), EventsOutput{}, nil
		}

		category := enumEventCategory.canonical(in.Category)
		events, err := api.QueryEvents(ctx, in.ClusterID, skycloak.EventQuery{
			Limit: limit, Offset: in.Offset, Category: category,
			Realm: in.Realm, Username: in.Username, Search: in.Search,
			StartTime: in.StartTime, EndTime: in.EndTime,
			Types:          types,
			OperationTypes: operationTypes,
			Error:          in.Error, Order: enumSortOrder.canonical(in.Order),
		})
		if err != nil {
			return toolError(err), EventsOutput{}, nil
		}
		if events == nil {
			events = []skycloak.EventEntry{}
		}
		var b strings.Builder
		for _, e := range events {
			// An admin event names its actor; a user event names its subject, and
			// repeating the same name in both places would read as two people.
			if e.Category == "admin" {
				fmt.Fprintf(&b, "%s [%s] %s realm=%s%s%s%s\n", e.Timestamp, e.Category, e.Type, e.RealmName, actorSuffix(e), resourceSuffix(e), errSuffix(e.Error))
			} else {
				fmt.Fprintf(&b, "%s [%s] %s realm=%s user=%s%s%s\n", e.Timestamp, e.Category, e.Type, e.RealmName, e.Username, resourceSuffix(e), errSuffix(e.Error))
			}
		}
		if len(events) == 0 {
			b.WriteString("No events matched.")
		}
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: b.String()}}}, EventsOutput{Events: events, Count: len(events)}, nil
	}
}

// resourceSuffix names what an admin event acted on. Without it every admin
// UPDATE renders identically, whether it changed realm login settings, a user,
// or a client, which is exactly the question operators ask of an audit trail.
// actorSuffix names who performed an admin change. An admin event's user= field
// is empty, because that column is the subject of a user event, so without this
// the rendered line says what changed and never who.
func actorSuffix(e skycloak.EventEntry) string {
	switch {
	case e.Username != "" && e.AuthUserID != "":
		return " by=" + e.Username + " (" + e.AuthUserID + ")"
	case e.Username != "":
		return " by=" + e.Username
	case e.AuthUserID != "":
		return " by=" + e.AuthUserID
	default:
		return ""
	}
}

func resourceSuffix(e skycloak.EventEntry) string {
	switch {
	case e.ResourceType != "" && e.ResourcePath != "":
		return " resource=" + e.ResourceType + " path=" + e.ResourcePath
	case e.ResourceType != "":
		return " resource=" + e.ResourceType
	case e.ResourcePath != "":
		return " path=" + e.ResourcePath
	default:
		return ""
	}
}

func errSuffix(e string) string {
	if e == "" {
		return ""
	}
	return " error=" + e
}
