package tools

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"
)

// Skills are served per the draft SEP-2640 Skills extension
// (https://github.com/modelcontextprotocol/modelcontextprotocol/pull/2640):
// each SKILL.md is an ordinary resource under skill://<name>/SKILL.md, and the
// skills/list and skills/get methods return entries carrying the frontmatter
// and per-file sha256 digests. OpenAI's plugin directory imports exactly this
// bounded, static shape at submission time.

//go:embed skills/*/SKILL.md
var skillFS embed.FS

// SkillsExtension is the capability identifier SEP-2640 assigns. Declaring it
// commits the server to answering skills/list and skills/get.
const SkillsExtension = "io.modelcontextprotocol/skills"

// Capabilities returns the capabilities to pass to mcp.NewServer. Setting
// ServerOptions.Capabilities replaces the SDK's default, so logging, tools,
// prompts and resources are restated here to keep the wire behavior the server
// had before skills existed. Each of the three lists advertises listChanged so
// a client knows it may be told when the list changes.
func Capabilities() *mcp.ServerCapabilities {
	caps := &mcp.ServerCapabilities{
		Logging:   &mcp.LoggingCapabilities{}, //nolint:staticcheck // logging is deprecated protocol-wide, but dropping the advertised capability is its own change, not a side effect of adding skills
		Tools:     &mcp.ToolCapabilities{ListChanged: true},
		Prompts:   &mcp.PromptCapabilities{ListChanged: true},
		Resources: &mcp.ResourceCapabilities{ListChanged: true},
	}
	caps.AddExtension(SkillsExtension, map[string]any{})
	return caps
}

// skillNames are the embedded skills. The tools a skill's text names decide who
// is offered it.
var skillNames = []string{
	"auth-incident-triage",
	"enterprise-sso-rollout",
	"keycloak-migration-doctor",
	"keycloak-upgrade-readiness",
}

// A skill is an embedded SKILL.md plus everything the wire entry derives from
// it.
type skill struct {
	name        string
	uri         string
	body        string
	digest      string
	description string
	frontmatter map[string]any
}

// skillEntry is the SEP-2640 wire shape shared by skills/list and skills/get.
type skillEntry struct {
	URI         string               `json:"uri"`
	Frontmatter map[string]any       `json:"frontmatter"`
	Resources   []skillResourceEntry `json:"resources"`
}

type skillResourceEntry struct {
	URI    string `json:"uri"`
	Digest string `json:"digest"`
}

type skillsListParams struct {
	mcp.ParamsBase
	Cursor string `json:"cursor,omitempty"`
}

type skillsListResult struct {
	mcp.ResultBase
	Skills []skillEntry `json:"skills"`
}

type skillsGetParams struct {
	mcp.ParamsBase
	URI string `json:"uri"`
}

type skillsGetResult struct {
	mcp.ResultBase
	Skill skillEntry `json:"skill"`
}

var skills = loadSkills()

// loadSkills reads every embedded skill and derives its wire entry. Panics are
// deliberate: a malformed embedded file is a build defect, caught by any test
// run, never a runtime condition.
func loadSkills() []skill {
	out := make([]skill, 0, len(skillNames))
	for _, name := range skillNames {
		raw, err := skillFS.ReadFile("skills/" + name + "/SKILL.md")
		if err != nil {
			panic(fmt.Sprintf("skill %s: %v", name, err))
		}
		fm, err := parseFrontmatter(raw)
		if err != nil {
			panic(fmt.Sprintf("skill %s: %v", name, err))
		}
		// SEP-2640 requires the final URI segment to equal frontmatter.name.
		if got, _ := fm["name"].(string); got != name {
			panic(fmt.Sprintf("skill %s: frontmatter name %q does not match its directory", name, got))
		}
		desc, _ := fm["description"].(string)
		if desc == "" {
			panic(fmt.Sprintf("skill %s: frontmatter has no description", name))
		}
		sum := sha256.Sum256(raw)
		out = append(out, skill{
			name:        name,
			uri:         "skill://" + name + "/SKILL.md",
			body:        string(raw),
			digest:      "sha256:" + hex.EncodeToString(sum[:]),
			description: desc,
			frontmatter: fm,
		})
	}
	return out
}

// parseFrontmatter returns the YAML between the leading --- fence pair,
// decoded as the JSON-ready object SEP-2640 puts in each entry verbatim.
func parseFrontmatter(raw []byte) (map[string]any, error) {
	const fence = "---\n"
	s := string(raw)
	if !strings.HasPrefix(s, fence) {
		return nil, fmt.Errorf("SKILL.md does not start with YAML frontmatter")
	}
	rest := s[len(fence):]
	end := strings.Index(rest, "\n"+fence)
	if end < 0 {
		return nil, fmt.Errorf("unterminated YAML frontmatter")
	}
	var fm map[string]any
	if err := yaml.Unmarshal([]byte(rest[:end]), &fm); err != nil {
		return nil, fmt.Errorf("parse frontmatter: %w", err)
	}
	return fm, nil
}

func (sk skill) entry() skillEntry {
	return skillEntry{
		URI:         sk.uri,
		Frontmatter: sk.frontmatter,
		Resources:   []skillResourceEntry{{URI: sk.uri, Digest: sk.digest}},
	}
}

// registerSkills adds the skills whose tools the session is all shown. The
// methods are registered even when nothing is granted: a server declaring the
// extension must answer skills/list, and an empty catalog is the answer, not
// method-not-found.
func registerSkills(s *mcp.Server, allowWrites bool, scopes Scopes) {
	var entries []skillEntry
	for _, sk := range skills {
		if !allShown(toolMentionRE.FindAllString(sk.body, -1), allowWrites, scopes) {
			continue
		}
		entries = append(entries, sk.entry())
		body := sk.body
		s.AddResource(&mcp.Resource{
			URI:         sk.uri,
			Name:        sk.name,
			Description: sk.description,
			MIMEType:    "text/markdown",
		}, func(_ context.Context, req *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{
				{URI: req.Params.URI, MIMEType: "text/markdown", Text: body},
			}}, nil
		})
	}

	// The only registration error is shadowing a standard MCP method, which
	// these names cannot; a failure here is a programming error.
	if err := mcp.AddReceivingCustomMethod(s, "skills/list",
		func(context.Context, *mcp.ServerSession, *skillsListParams) (*skillsListResult, error) {
			return &skillsListResult{Skills: entries}, nil
		}); err != nil {
		panic(err)
	}
	if err := mcp.AddReceivingCustomMethod(s, "skills/get", skillsGetHandler(entries)); err != nil {
		panic(err)
	}
}

func skillsGetHandler(entries []skillEntry) func(context.Context, *mcp.ServerSession, *skillsGetParams) (*skillsGetResult, error) {
	return func(_ context.Context, _ *mcp.ServerSession, params *skillsGetParams) (*skillsGetResult, error) {
		// Custom methods tolerate absent params, so params can be nil here.
		if params == nil {
			return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: "missing required \"uri\""}
		}
		for _, e := range entries {
			if e.URI == params.URI {
				return &skillsGetResult{Skill: e}, nil
			}
		}
		// The code resources/read uses for unknown resources, per SEP-2640.
		return nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: fmt.Sprintf("no skill at %q", params.URI)}
	}
}
