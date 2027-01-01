package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestPlatformFromEnv(t *testing.T) {
	vars := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

	api, err := platformFromEnv(vars(nil), "ua")
	if err != nil || api != nil {
		t.Fatalf("unset: api=%v err=%v, want nil, nil", api, err)
	}
	api, err = platformFromEnv(vars(map[string]string{
		"SKYCLOAK_PLATFORM_ENDPOINT": "https://api.example.test",
		"SKYCLOAK_PLATFORM_API_KEY":  "sk_plt_ok",
	}), "ua")
	if err != nil || api == nil {
		t.Fatalf("configured: api=%v err=%v", api, err)
	}
	_, err = platformFromEnv(vars(map[string]string{
		"SKYCLOAK_PLATFORM_ENDPOINT": "https://api.example.test",
		"SKYCLOAK_PLATFORM_API_KEY":  "sk_sc_not_platform_secret",
	}), "ua")
	if err == nil || !strings.Contains(err.Error(), "sk_plt_") || strings.Contains(err.Error(), "not_platform_secret") {
		t.Fatalf("wrong key kind: err=%v", err)
	}
}

func buildBinary(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the binary")
	}
	if runtime.GOOS == "windows" {
		t.Skip("stdio process test")
	}
	bin := filepath.Join(t.TempDir(), "skycloak-mcp")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

func stdioToolNames(t *testing.T, bin string, allowWrites bool, extraEnv ...string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	args := []string{"run", "--transport", "stdio"}
	if allowWrites {
		args = append(args, "--allow-writes")
	}
	cmd := exec.Command(bin, args...)
	cmd.Env = append([]string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"), "SKYCLOAK_API_KEY=sk_sc_test_aaa_bbb"}, extraEnv...)
	session, err := mcp.NewClient(&mcp.Implementation{Name: "probe", Version: "1.0.0"}, nil).Connect(ctx, &mcp.CommandTransport{Command: cmd}, nil)
	if err != nil {
		t.Fatalf("initialize: %v", err)
	}
	defer func() { _ = session.Close() }()
	var names []string
	for tool, err := range session.Tools(ctx, nil) {
		if err != nil {
			t.Fatalf("tools/list: %v", err)
		}
		names = append(names, tool.Name)
	}
	return names
}

// newNames returns, sorted, the names in all that are not in base.
func newNames(all, base []string) []string {
	var out []string
	for _, n := range all {
		if !slices.Contains(base, n) {
			out = append(out, n)
		}
	}
	slices.Sort(out)
	return out
}

func TestStdioPlatformToolsFollowConfig(t *testing.T) {
	bin := buildBinary(t)
	platformEnv := []string{
		"SKYCLOAK_PLATFORM_ENDPOINT=https://api.example.test",
		"SKYCLOAK_PLATFORM_API_KEY=sk_plt_test_value",
	}
	readTools := []string{"skycloak_get_broker_setting", "skycloak_get_link_options", "skycloak_get_look", "skycloak_get_look_background_image", "skycloak_get_look_draft", "skycloak_get_project", "skycloak_list_look_changes", "skycloak_list_look_presets", "skycloak_list_organizations", "skycloak_list_project_apps", "skycloak_list_project_sessions", "skycloak_list_projects", "skycloak_list_providers", "skycloak_list_regions", "skycloak_list_user_sessions", "skycloak_match_look"}
	writeTools := []string{"skycloak_add_github_provider", "skycloak_add_google_provider", "skycloak_add_organization", "skycloak_apply_look_preset", "skycloak_create_app", "skycloak_create_project", "skycloak_delete_provider", "skycloak_delete_look_background_image", "skycloak_discard_look_draft", "skycloak_end_user_session", "skycloak_preview_look", "skycloak_publish_look", "skycloak_remove_look_image", "skycloak_remove_project_logo", "skycloak_restore_previous_look", "skycloak_revert_look_field", "skycloak_save_look_draft", "skycloak_send_setup_link", "skycloak_set_broker_setting", "skycloak_set_link_options", "skycloak_set_look_image", "skycloak_sign_out_user_everywhere", "skycloak_update_app", "skycloak_upload_look_background_image"}

	without := stdioToolNames(t, bin, false)
	if slices.Contains(without, "skycloak_list_projects") {
		t.Fatal("project tool listed with no second API config")
	}
	if !slices.Contains(without, "skycloak_list_clusters") {
		t.Fatal("Managed Keycloak tools missing")
	}

	// Read-only: the read tools show, the write tools do not.
	with := stdioToolNames(t, bin, false, platformEnv...)
	if got := newNames(with, without); !slices.Equal(got, readTools) {
		t.Fatalf("without --allow-writes: added tools = %v, want %v", got, readTools)
	}

	// With writes, the write tools join the Managed Keycloak write set.
	withoutW := stdioToolNames(t, bin, true)
	withW := stdioToolNames(t, bin, true, platformEnv...)
	wantW := slices.Sorted(slices.Values(append(slices.Clone(readTools), writeTools...)))
	if got := newNames(withW, withoutW); !slices.Equal(got, wantW) {
		t.Fatalf("with --allow-writes: added tools = %v, want %v", got, wantW)
	}
}

func TestStdioRefusesWrongPlatformKey(t *testing.T) {
	bin := buildBinary(t)
	cmd := exec.Command(bin, "run", "--transport", "stdio")
	cmd.Env = []string{"HOME=" + t.TempDir(), "PATH=" + os.Getenv("PATH"),
		"SKYCLOAK_PLATFORM_ENDPOINT=https://api.example.test",
		"SKYCLOAK_PLATFORM_API_KEY=sk_sc_live_do_not_print"}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.Stdin = strings.NewReader("")
	err := cmd.Run()
	if err == nil {
		t.Fatal("server started with a key that is not a Platform key")
	}
	if !strings.Contains(stderr.String(), "sk_plt_") {
		t.Fatalf("stderr does not say what is wrong: %q", stderr.String())
	}
	if strings.Contains(stderr.String(), "do_not_print") {
		t.Fatalf("stderr shows the key: %q", stderr.String())
	}
}
