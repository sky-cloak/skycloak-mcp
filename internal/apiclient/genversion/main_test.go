package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPick(t *testing.T) {
	if v, err := pick([]string{"2030-01-01"}); err != nil || v != "2030-01-01" {
		t.Fatalf("pick one = %q, %v", v, err)
	}
	if _, err := pick(nil); err == nil {
		t.Fatal("empty enum: want error")
	}
	if _, err := pick([]string{"a", "b"}); err == nil {
		t.Fatal("two versions: want error")
	}
}

func TestRunWritesConstant(t *testing.T) {
	dir := t.TempDir()
	in := filepath.Join(dir, "openapi.yaml")
	out := filepath.Join(dir, "version.gen.go")
	yml := "components:\n  schemas:\n    Versions:\n      type: string\n      enum:\n        - 2030-01-01.beta\n"
	if err := os.WriteFile(in, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := run(in, out); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	if !strings.Contains(string(got), `const DefaultAPIVersion = "2030-01-01.beta"`) {
		t.Fatalf("generated file:\n%s", got)
	}
}
