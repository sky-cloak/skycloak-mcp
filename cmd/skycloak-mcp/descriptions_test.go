package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestListingDescriptions(t *testing.T) {
	const full = "Manage Skycloak from any MCP client: Keycloak clusters, realms, apps, SSO, users, domains, audit events."
	const short = "Manage Skycloak from any MCP client: Keycloak clusters, realms, apps, SSO, users, domains and audit."

	read := func(path string) []byte {
		t.Helper()
		data, err := os.ReadFile(filepath.Join("..", "..", path))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}

	for _, path := range []string{"README.md", "plugins/skycloak/README.md"} {
		var lead string
		for paragraph := range strings.SplitSeq(string(read(path)), "\n\n") {
			if strings.HasPrefix(paragraph, "# ") || strings.HasPrefix(paragraph, "[![") {
				continue
			}
			lead = paragraph
			break
		}
		if lead != full {
			t.Errorf("%s: want opening paragraph %q", path, full)
		}
	}

	for _, path := range []string{
		"plugin.json",
		"gemini-extension.json",
		".grok-plugin/plugin.json",
		".claude-plugin/marketplace.json",
		"plugins/skycloak/.claude-plugin/plugin.json",
		"plugins/skycloak/.antigravity-plugin/plugin.json",
		"context7.json",
		"server.json",
	} {
		var manifest struct {
			Schema      string `json:"$schema"`
			Description string `json:"description"`
		}
		if err := json.Unmarshal(read(path), &manifest); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		want := full
		if path == "server.json" {
			// This registry schema limits descriptions to 100 characters.
			if !strings.HasSuffix(manifest.Schema, "/2025-12-11/server.schema.json") {
				t.Fatal("check the description limit in the new registry schema")
			}
			want = short
		}
		if manifest.Description != want {
			t.Errorf("%s: want description %q", path, want)
		}
	}
}
