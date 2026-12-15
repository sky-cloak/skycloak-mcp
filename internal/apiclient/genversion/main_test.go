package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func specWith(enum string) string {
	return "components:\n  parameters:\n    CommonParameters:\n      name: API-Version\n      in: header\n      schema:\n        $ref: '#/components/schemas/Versions'\n" +
		"  schemas:\n    Versions:\n      type: string\n      enum:\n" + enum
}

func writeSpec(t *testing.T, yml string) (in, out string) {
	t.Helper()
	dir := t.TempDir()
	in = filepath.Join(dir, "openapi.yaml")
	out = filepath.Join(dir, "version.gen.go")
	if err := os.WriteFile(in, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	return in, out
}

func TestPick(t *testing.T) {
	if v, err := pick([]string{"2030-01-01"}); err != nil || v != "2030-01-01" {
		t.Fatalf("pick one = %q, %v", v, err)
	}
	if v, err := pick([]string{"2026-06-01.beta", "2027-01-15", "2026-12-01"}); err != nil || v != "2027-01-15" {
		t.Fatalf("pick newest = %q, %v", v, err)
	}
	if _, err := pick(nil); err == nil {
		t.Fatal("empty enum: want error")
	}
	if _, err := pick([]string{"2030-01-01", ""}); err == nil {
		t.Fatal("empty entry: want error")
	}
}

func TestRunWritesNewestConstant(t *testing.T) {
	in, out := writeSpec(t, specWith("        - 2029-05-05\n        - 2030-01-01.beta\n"))
	if err := run(in, out); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(out)
	if !strings.Contains(string(got), `const DefaultAPIVersion = "2030-01-01.beta"`) {
		t.Fatalf("generated file:\n%s", got)
	}
}

func TestRunRefusals(t *testing.T) {
	cases := map[string]string{
		"missing enum":   specWith(""),
		"renamed schema": strings.Replace(specWith("        - 2030-01-01\n"), "    Versions:\n", "    Renamed:\n", 1),
		"no header":      "components:\n  schemas:\n    Versions:\n      enum:\n        - 2030-01-01\n",
		"empty entry":    specWith("        - \"\"\n"),
	}
	for name, yml := range cases {
		t.Run(name, func(t *testing.T) {
			in, out := writeSpec(t, yml)
			if err := run(in, out); err == nil {
				t.Fatal("want error")
			}
		})
	}
}
