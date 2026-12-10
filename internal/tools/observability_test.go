package tools

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

func TestGetLogsHandler(t *testing.T) {
	api := stubAPI{logs: []skycloak.LogEntry{{Timestamp: "t", Level: "error", Category: "org.kc", Message: "boom"}}}
	res, out, err := getLogsHandler(api)(context.Background(), nil, GetLogsInput{ClusterID: "c1", Level: "ERROR"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if res.IsError || out.Count != 1 || out.Logs[0].Message != "boom" {
		t.Fatalf("unexpected: err=%v out=%+v", res.IsError, out)
	}
}

func TestGetLogsHandler_MissingCluster(t *testing.T) {
	res, _, err := getLogsHandler(stubAPI{})(context.Background(), nil, GetLogsInput{})
	if err != nil || !res.IsError {
		t.Fatalf("expected IsError for missing cluster_id (err=%v)", err)
	}
}

func TestGetLogsHandler_LowercasesLevel(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"ERROR", "error"},
		{"Warn", "warn"},
		{" info ", "info"},
		{"error", "error"},
		{"", ""},
	} {
		t.Run(tc.in, func(t *testing.T) {
			var got skycloak.LogQuery
			api := stubAPI{gotLogQuery: &got}
			if _, _, err := getLogsHandler(api)(context.Background(), nil, GetLogsInput{ClusterID: "c1", Level: tc.in, Search: "Boom", Limit: 7}); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Level != tc.want {
				t.Errorf("sent level %q to the API, want %q", got.Level, tc.want)
			}
			// The other filters ride along untouched: search is free text, not an enum.
			if got.Search != "Boom" || got.Limit != 7 {
				t.Errorf("sibling filters altered: %+v", got)
			}
		})
	}
}

func TestQueryEventsHandler_LowercasesCategory(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"USER", "user"},
		{"Admin", "admin"},
		{"user", "user"},
		{"", ""},
	} {
		t.Run(tc.in, func(t *testing.T) {
			var got skycloak.EventQuery
			api := stubAPI{gotEventQuery: &got}
			in := QueryEventsInput{ClusterID: "c1", Category: tc.in, Realm: "MyRealm", Username: "Bob"}
			if _, _, err := queryEventsHandler(api)(context.Background(), nil, in); err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got.Category != tc.want {
				t.Errorf("sent category %q to the API, want %q", got.Category, tc.want)
			}
			// Realm and username are case-sensitive on the API side; they must not be folded.
			if got.Realm != "MyRealm" || got.Username != "Bob" {
				t.Errorf("case-sensitive filters altered: %+v", got)
			}
		})
	}
}

func TestGetSecurityLogsHandler(t *testing.T) {
	api := stubAPI{secLogs: []skycloak.SecurityLogEntry{{Timestamp: "t", Type: "waf", Action: "blocked", SourceIP: "1.2.3.4"}}}
	res, out, err := getSecurityLogsHandler(api)(context.Background(), nil, GetSecurityLogsInput{ClusterID: "c1"})
	if err != nil || res.IsError || out.Count != 1 {
		t.Fatalf("unexpected: err=%v isErr=%v out=%+v", err, res.IsError, out)
	}
}

func TestQueryEventsHandler(t *testing.T) {
	api := stubAPI{events: []skycloak.EventEntry{{Timestamp: "t", Category: "user", Type: "LOGIN", RealmName: "app", Username: "bob"}}}
	res, out, err := queryEventsHandler(api)(context.Background(), nil, QueryEventsInput{ClusterID: "c1", Category: "user"})
	if err != nil || res.IsError || out.Count != 1 || out.Events[0].Username != "bob" {
		t.Fatalf("unexpected: err=%v isErr=%v out=%+v", err, res.IsError, out)
	}
}

func TestQueryEventsHandler_MissingCluster(t *testing.T) {
	res, _, err := queryEventsHandler(stubAPI{})(context.Background(), nil, QueryEventsInput{})
	if err != nil || !res.IsError {
		t.Fatalf("expected IsError for missing cluster_id (err=%v)", err)
	}
}

func TestGetSecurityLogsHandlerReturnsRequestContext(t *testing.T) {
	yes, no, status, asn := true, false, 200, 64500
	api := stubAPI{secLogs: []skycloak.SecurityLogEntry{{
		Timestamp: "t", Type: "waf", Action: "blocked", SourceIP: "203.0.113.7",
		ClientID: "account-console", UserAgent: "Mozilla/5.0", Referer: "https://app.example.com/login",
		Origin: "https://app.example.com", ForwardedFor: "203.0.113.7, 198.51.100.4",
		HasAuthSessionID: &yes, HasKeycloakSession: &no, KeycloakStatus: &status, ASN: &asn, ASNOrg: "Example Networks",
	}}}
	_, out, err := getSecurityLogsHandler(api)(context.Background(), nil, GetSecurityLogsInput{ClusterID: "c1"})
	if err != nil || out.Count != 1 {
		t.Fatalf("unexpected: err=%v out=%+v", err, out)
	}
	b, _ := json.Marshal(out)
	for _, want := range []string{`"client_id":"account-console"`, `"has_auth_session_id":true`, `"has_keycloak_session":false`,
		`"keycloak_status":200`, `"asn":64500`, `"asn_org":"Example Networks"`, `"forwarded_for":"203.0.113.7, 198.51.100.4"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("output lacks %s: %s", want, b)
		}
	}
}
