package skycloak

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// Free text in a query parameter must reach the API as one value, never as
// extra parameters.
func TestQueryTextStaysOneValue(t *testing.T) {
	const search = "a&limit=999 b+c#d,e;f=g%h"
	var got url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var err error
		if got, err = url.ParseQuery(r.URL.RawQuery); err != nil {
			t.Errorf("parse query %q: %v", r.URL.RawQuery, err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[]`))
	}))
	defer srv.Close()

	_, err := newTestClient(srv.URL).GetLogs(context.Background(), "00000000-0000-0000-0000-000000000001",
		LogQuery{Limit: 5, Search: search})
	if err != nil {
		t.Fatalf("GetLogs: %v", err)
	}
	want := url.Values{"limit": {"5"}, "search": {search}}
	if got.Encode() != want.Encode() {
		t.Errorf("query = %q, want %q", got.Encode(), want.Encode())
	}
}
