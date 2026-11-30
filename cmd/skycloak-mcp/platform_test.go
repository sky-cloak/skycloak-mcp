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

func stdioToolNames(t *testing.T, bin string, extraEnv ...string) []string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	cmd := exec.Command(bin, "run", "--transport", "stdio")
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

func TestStdioPlatformToolsFollowConfig(t *testing.T) {
	bin := buildBinary(t)

	without := stdioToolNames(t, bin)
	if slices.Contains(without, "skycloak_list_projects") {
		t.Fatal("Platform tool listed with no Platform config")
	}
	if !slices.Contains(without, "skycloak_list_clusters") {
		t.Fatal("Managed Keycloak tools missing")
	}

	with := stdioToolNames(t, bin,
		"SKYCLOAK_PLATFORM_ENDPOINT=https://api.example.test",
		"SKYCLOAK_PLATFORM_API_KEY=sk_plt_test_value")
	if !slices.Contains(with, "skycloak_list_projects") {
		t.Fatal("Platform tool missing with Platform config")
	}
	if len(with) != len(without)+3 {
		t.Fatalf("with Platform config: %d tools, want %d (the Managed Keycloak set plus the project list and app tools)", len(with), len(without)+3)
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
