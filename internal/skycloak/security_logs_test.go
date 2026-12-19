package skycloak

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
)

const securityLogRow = `{"id":"1","timestamp":"2026-12-01T10:00:00Z","type":"waf","action":"blocked",
"source_ip":"203.0.113.7","uri":"/realms/app/protocol/openid-connect/auth","method":"GET","message":"m",
"attack_type":null,"severity":null,"anomaly_score":null,"response_code":403,"country":"US","matched_rules":[],
"client_id":"account-console","user_agent":"Mozilla/5.0","referer":"https://app.example.com/login",
"origin":"https://app.example.com","forwarded_for":"203.0.113.7, 198.51.100.4",
"has_auth_session_id":true,"has_keycloak_session":false,"has_keycloak_identity":false,"has_kc_restart":true,
"keycloak_status":200,"asn":64500,"asn_org":"Example Networks"}`

func TestGetSecurityLogsMapsRequestContext(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `[`+securityLogRow+`]`)
	}))
	defer srv.Close()

	logs, err := newTestClient(srv.URL).GetSecurityLogs(t.Context(), cuid, SecurityLogQuery{})
	if err != nil || len(logs) != 1 {
		t.Fatalf("logs=%v err=%v", logs, err)
	}
	l := logs[0]
	if l.ClientID != "account-console" || l.UserAgent != "Mozilla/5.0" || l.Referer != "https://app.example.com/login" ||
		l.Origin != "https://app.example.com" || l.ForwardedFor != "203.0.113.7, 198.51.100.4" || l.ASNOrg != "Example Networks" {
		t.Fatalf("text fields not mapped: %+v", l)
	}
	if l.HasAuthSessionID == nil || !*l.HasAuthSessionID || l.HasKeycloakSession == nil || *l.HasKeycloakSession ||
		l.HasKeycloakIdentity == nil || *l.HasKeycloakIdentity || l.HasKCRestart == nil || !*l.HasKCRestart {
		t.Fatalf("cookie flags not mapped: %+v", l)
	}
	if l.KeycloakStatus == nil || *l.KeycloakStatus != 200 || l.ASN == nil || *l.ASN != 64500 {
		t.Fatalf("numbers not mapped: %+v", l)
	}
}

// A row the gateway blocked, or one written before the fields existed, has
// none of them. They must stay absent rather than read as false or zero.
func TestGetSecurityLogsLeavesMissingRequestContextAbsent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `[{"id":"1","timestamp":"2026-12-01T10:00:00Z","type":"waf","action":"blocked",
"source_ip":"203.0.113.7","uri":"/","method":"GET","message":"m","attack_type":null,"severity":null,
"anomaly_score":null,"response_code":null,"country":null,"matched_rules":[]}]`)
	}))
	defer srv.Close()

	logs, err := newTestClient(srv.URL).GetSecurityLogs(t.Context(), cuid, SecurityLogQuery{})
	if err != nil || len(logs) != 1 {
		t.Fatalf("logs=%v err=%v", logs, err)
	}
	l := logs[0]
	if l.HasAuthSessionID != nil || l.HasKeycloakSession != nil || l.HasKeycloakIdentity != nil || l.HasKCRestart != nil ||
		l.KeycloakStatus != nil || l.ASN != nil || l.ClientID != "" || l.UserAgent != "" || l.Referer != "" ||
		l.Origin != "" || l.ForwardedFor != "" || l.ASNOrg != "" {
		t.Fatalf("absent fields were filled in: %+v", l)
	}
}

func TestSecurityLogEntryJSONOmitsAbsentContext(t *testing.T) {
	f := false
	b, err := json.Marshal(SecurityLogEntry{Timestamp: "t", HasKCRestart: &f})
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, `"has_kc_restart":false`) || strings.Contains(s, "client_id") || strings.Contains(s, "asn") {
		t.Fatalf("unexpected json: %s", s)
	}
}

func TestGetSecurityLogsSendsPagingAndRange(t *testing.T) {
	var q url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q = r.URL.Query()
		writeJSON(w, http.StatusOK, `[]`)
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).GetSecurityLogs(t.Context(), cuid, SecurityLogQuery{
		Limit: 5, Offset: 20, StartTime: "2026-12-01T00:00:00Z", EndTime: "2026-12-02T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("offset") != "20" || q.Get("limit") != "5" || q.Get("start_time") != "2026-12-01T00:00:00Z" || q.Get("end_time") != "2026-12-02T00:00:00Z" {
		t.Fatalf("query = %v", q)
	}
}

func TestGetSecurityLogsRefusesBadRangeAndOffset(t *testing.T) {
	c := newTestClient("http://127.0.0.1:0")
	for _, qy := range []SecurityLogQuery{{StartTime: "2026-12-01"}, {EndTime: "yesterday"}, {Offset: -1}} {
		if _, err := c.GetSecurityLogs(t.Context(), cuid, qy); err == nil {
			t.Errorf("%+v: expected an error", qy)
		}
	}
}

func TestGetSecurityLogsMapsMatchedRules(t *testing.T) {
	row := strings.Replace(securityLogRow, `"matched_rules":[]`, `"matched_rules":[
		{"rule_id":"942100","matched_variable":"ARGS:q","message":"rule detail"},
		{"rule_id":"941100","matched_variable":"ARGS:name"},
		{"rule_id":"949110"}]`, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, `[`+row+`,`+securityLogRow+`]`)
	}))
	defer srv.Close()

	logs, err := newTestClient(srv.URL).GetSecurityLogs(t.Context(), cuid, SecurityLogQuery{})
	if err != nil || len(logs) != 2 {
		t.Fatalf("logs=%v err=%v", logs, err)
	}
	want := []MatchedSecurityRule{
		{RuleID: "942100", MatchedVariable: "ARGS:q"},
		{RuleID: "941100", MatchedVariable: "ARGS:name"},
		{RuleID: "949110"},
	}
	if !slices.Equal(logs[0].MatchedRules, want) {
		t.Errorf("matched rules = %+v, want %+v", logs[0].MatchedRules, want)
	}
	if got := logs[1].MatchedRules; got == nil || len(got) != 0 {
		t.Errorf("want empty matched rules, got %#v", got)
	}
}
