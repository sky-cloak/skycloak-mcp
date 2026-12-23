package platform

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
)

const settingsJSON = `{"dynamicRegistration":false,"passkeyOfferEnabled":true,"passwordEnabled":true,"passkeyEnabled":true,"emailCodeEnabled":false,"twoStep":"optional","emailSignUp":true,"hostedSignUp":true,"passwordResetLink":%s,"passkeyRecoveryLink":%s,"accessTokenLifetime":300,"refreshTokenLifetime":604800,"idTokenLifetime":300,"sessionIdleLifetime":1800,"sessionMaxLifetime":36000,"updatedAt":"2026-12-01T00:00:00Z"}`

func settingsHandler(reset, recovery string, onPut func(body map[string]any)) http.HandlerFunc {
	path := "/v1/workspaces/" + wsID + "/projects/" + projID + "/settings"
	return func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		case "GET " + path:
			writeJSON(w, 200, sprintfSettings(reset, recovery))
		case "PUT " + path:
			b, _ := io.ReadAll(r.Body)
			var got map[string]any
			_ = json.Unmarshal(b, &got)
			onPut(got)
			// Answer as the API does: what was sent wins, what was left out keeps.
			for k, v := range map[string]*string{"passwordResetLink": &reset, "passkeyRecoveryLink": &recovery} {
				if b, ok := got[k].(bool); ok {
					if b {
						*v = "true"
					} else {
						*v = "false"
					}
				}
			}
			writeJSON(w, 200, sprintfSettings(reset, recovery))
		default:
			http.NotFound(w, r)
		}
	}
}

func sprintfSettings(reset, recovery string) string {
	return fmt.Sprintf(settingsJSON, reset, recovery)
}

func TestGetLinkOptions(t *testing.T) {
	c := newTestClient(t, settingsHandler("false", "true", func(map[string]any) { t.Error("a read must not write") }))
	o, err := c.GetLinkOptions(context.Background(), projID)
	if err != nil {
		t.Fatal(err)
	}
	if o.PasswordResetLink || !o.PasskeyRecoveryLink {
		t.Fatalf("options = %+v", o)
	}
}

func TestSetLinkOptionsSendsOnlyTheNamedOption(t *testing.T) {
	off := false
	var sent map[string]any
	c := newTestClient(t, settingsHandler("true", "true", func(b map[string]any) { sent = b }))
	o, err := c.SetLinkOptions(context.Background(), projID, &off, nil)
	if err != nil {
		t.Fatal(err)
	}
	if o.PasswordResetLink || !o.PasskeyRecoveryLink {
		t.Fatalf("options = %+v", o)
	}
	if v, ok := sent["passwordResetLink"].(bool); !ok || v {
		t.Errorf("passwordResetLink sent = %v", sent["passwordResetLink"])
	}
	if _, ok := sent["passkeyRecoveryLink"]; ok {
		t.Error("passkeyRecoveryLink was sent though the caller left it out")
	}
	// Everything else goes back as read, and the nested settings are left out to be kept.
	if sent["hostedSignUp"] != true || sent["twoStep"] != "optional" || sent["sessionMaxLifetime"] != float64(36000) || sent["emailSignUp"] != true {
		t.Errorf("other settings changed: %v", sent)
	}
	for _, k := range []string{"sms", "acrNames", "updatedAt"} {
		if _, ok := sent[k]; ok {
			t.Errorf("%s was sent", k)
		}
	}
}

func TestSetLinkOptionsBoth(t *testing.T) {
	on, off := true, false
	var sent map[string]any
	c := newTestClient(t, settingsHandler("false", "true", func(b map[string]any) { sent = b }))
	o, err := c.SetLinkOptions(context.Background(), projID, &on, &off)
	if err != nil {
		t.Fatal(err)
	}
	if !o.PasswordResetLink || o.PasskeyRecoveryLink {
		t.Fatalf("options = %+v", o)
	}
	if sent["passwordResetLink"] != true || sent["passkeyRecoveryLink"] != false {
		t.Errorf("sent = %v", sent)
	}
}

func TestLinkOptionsRefuseBadProjectID(t *testing.T) {
	c := newTestClient(t, settingsHandler("true", "true", func(map[string]any) {}))
	if _, err := c.GetLinkOptions(context.Background(), "nope"); err == nil {
		t.Error("get accepted a bad project id")
	}
	if _, err := c.SetLinkOptions(context.Background(), "nope", nil, nil); err == nil {
		t.Error("set accepted a bad project id")
	}
}

func TestSetLinkOptionsKeepsRefusal(t *testing.T) {
	off := false
	c := newTestClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/workspaces":
			writeJSON(w, 200, `{"items":[{"id":"`+wsID+`"}]}`)
		default:
			writeJSON(w, 403, `{"code":"forbidden","message":"not allowed"}`)
		}
	})
	_, err := c.SetLinkOptions(context.Background(), projID, &off, nil)
	if apiErr, ok := AsAPIError(err); !ok || apiErr.StatusCode != 403 {
		t.Fatalf("err = %v", err)
	}
}
