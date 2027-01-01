package main

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

const tiny = `openapi: 3.0.0
info:
  title: T
  version: '1'
  description: internal notes here
tags:
  - name: Keep
  - name: Drop
paths:
  /a:
    get:
      operationId: A_read
      tags: [Keep]
      x-preview: true
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/A'
    delete:
      operationId: A_delete
      tags: [Keep]
  /b:
    get:
      operationId: B_read
      tags: [Drop]
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/B'
components:
  schemas:
    A:
      description: Only workspaces on the Pro plan may do this. A thing.
      properties:
        child:
          $ref: '#/components/schemas/Child'
    Child:
      type: string
    B:
      type: string
  securitySchemes:
    BearerAuth:
      type: http
      scheme: Bearer
    StaffAuth:
      type: apiKey
`

func TestTrimKeepsOnlyListedOperationsAndWhatTheyUse(t *testing.T) {
	out, err := trim([]byte(tiny), map[string]bool{"A_read": true})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"A_read", "Child:", "BearerAuth", "name: Keep", "A thing."} {
		if !strings.Contains(s, want) {
			t.Errorf("kept spec lacks %q", want)
		}
	}
	for _, gone := range []string{"A_delete", "B_read", "  B:", "StaffAuth", "name: Drop", "internal notes", "x-preview", "Pro plan"} {
		if strings.Contains(s, gone) {
			t.Errorf("kept spec still has %q", gone)
		}
	}
}

func TestTrimNamesInlineResponseUnions(t *testing.T) {
	const spec = `openapi: 3.0.0
info:
  title: T
  version: '1'
paths:
  /a:
    post:
      operationId: Thing_make
      responses:
        '503':
          content:
            application/problem+json:
              schema:
                anyOf:
                  - $ref: '#/components/schemas/One'
                  - $ref: '#/components/schemas/Two'
components:
  schemas:
    One:
      type: string
    Two:
      type: integer
    Unused:
      type: string
`
	keep := map[string]bool{"Thing_make": true}
	out, err := trim([]byte(spec), keep)
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"$ref: '#/components/schemas/ThingMake503Error'", "ThingMake503Error:", "anyOf:", "One:", "Two:"} {
		if !strings.Contains(s, want) {
			t.Errorf("trimmed spec lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "Unused") {
		t.Error("trimmed spec kept an unused schema")
	}
	again, err := trim(out, keep)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(again, out) {
		t.Error("trimming a second time changed the spec")
	}
}

const unionHead = `openapi: 3.0.0
info:
  title: T
  version: '1'
paths:
  /a:
    post:
      operationId: Thing_make
      responses:
        '503':
          content:
            application/problem+json:
              schema:
                anyOf:
                  - $ref: '#/components/schemas/One'
                  - $ref: '#/components/schemas/Two'
`

const unionComponents = `components:
  schemas:
    One:
      type: string
    Two:
      type: integer
`

func TestTrimKeepsUnionsOfSeveralMediaTypesApart(t *testing.T) {
	const second = `            application/json:
              schema:
                oneOf:
                  - $ref: '#/components/schemas/One'
                  - $ref: '#/components/schemas/Two'
`
	out, err := trim([]byte(unionHead+second+unionComponents), map[string]bool{"Thing_make": true})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{
		"ThingMake503ApplicationProblemJsonError:",
		"ThingMake503ApplicationJsonError:",
		"$ref: '#/components/schemas/ThingMake503ApplicationProblemJsonError'",
		"$ref: '#/components/schemas/ThingMake503ApplicationJsonError'",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("trimmed spec lacks %q:\n%s", want, s)
		}
	}
}

func TestTrimRefusesAUnionNameThatIsTakenBySchema(t *testing.T) {
	spec := unionHead + unionComponents + "    ThingMake503Error:\n      type: string\n"
	if _, err := trim([]byte(spec), map[string]bool{"Thing_make": true}); err == nil {
		t.Error("a union name that is already a schema was accepted")
	}
}

func TestTrimRefusesAnUnknownOperation(t *testing.T) {
	if _, err := trim([]byte(tiny), map[string]bool{"Nope": true}); err == nil {
		t.Fatal("no error for an operation the spec lacks")
	}
}

func TestTrimCutsCommercialClausesAndKeepsTheRest(t *testing.T) {
	const spec = `openapi: 3.0.0
info:
  title: T
  version: '1'
paths:
  /a:
    get:
      operationId: A_read
      responses:
        '200':
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/A'
components:
  schemas:
    A:
      properties:
        amount:
          description: What it adds a month, and on a checkout what Plus costs a month, in the smallest unit.
        from:
          description: When it starts at the earliest, in a paid trial.
`
	out, err := trim([]byte(spec), map[string]bool{"A_read": true})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	for _, want := range []string{"What it adds a month, in the smallest unit.", "When it starts at the earliest."} {
		if !strings.Contains(s, want) {
			t.Errorf("trimmed spec lacks %q:\n%s", want, s)
		}
	}
	for _, gone := range []string{"checkout", "paid trial"} {
		if strings.Contains(s, gone) {
			t.Errorf("trimmed spec still has %q", gone)
		}
	}
}

// The committed spec is already trimmed, so trimming it again must change
// nothing. This keeps hand edits out of it without needing the full source.
func TestCommittedSpecIsTrimmed(t *testing.T) {
	committed, err := os.ReadFile("../openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	out, err := trim(committed, keepSet(operationsList))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(out, committed) {
		t.Fatal("internal/platformclient/openapi.yaml differs from its trimmed form; regenerate it with `make platform-spec PLATFORM_SPEC=<full spec>`")
	}
}
