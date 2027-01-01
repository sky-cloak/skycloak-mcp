package tools

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"gopkg.in/yaml.v3"

	"github.com/sky-cloak/skycloak-mcp/internal/skycloak"
)

// extraCalls are the calls a tool can do without when the caller gives more
// input, so it is shown without their scopes. Every other call a tool makes
// counts towards the scopes it declares.
var extraCalls = map[string]map[string]string{
	"skycloak_list_realms": {
		"ListClusters": "only made when cluster_id is omitted; naming the cluster avoids it",
	},
	"skycloak_list_identity_providers": {
		"ListClusters": "only made when cluster_id is omitted; naming the cluster avoids it",
		"ListRealms":   "only made when realm is omitted; naming the realm avoids it",
	},
}

// parseFuncs returns the functions and methods of a package directory by name.
func parseFuncs(t *testing.T, dir string) map[string][]*ast.FuncDecl {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	if err != nil {
		t.Fatal(err)
	}
	fns := map[string][]*ast.FuncDecl{}
	fset := token.NewFileSet()
	for _, file := range files {
		if strings.HasSuffix(file, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(fset, file, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range parsed.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				fns[fd.Name.Name] = append(fns[fd.Name.Name], fd)
			}
		}
	}
	if len(fns) == 0 {
		t.Fatalf("no functions found in %s", dir)
	}
	return fns
}

// reachedCalls collects what match picks out of node and of every package
// function or client method it reaches.
func reachedCalls(fns map[string][]*ast.FuncDecl, node ast.Node, match func(*ast.SelectorExpr) string) map[string]bool {
	found, seen := map[string]bool{}, map[string]bool{}
	var walk func(ast.Node)
	follow := func(name string, method bool) {
		for _, fd := range fns[name] {
			if (fd.Recv != nil) == method && !seen[name] {
				seen[name] = true
				walk(fd.Body)
			}
		}
	}
	walk = func(n ast.Node) {
		ast.Inspect(n, func(x ast.Node) bool {
			switch v := x.(type) {
			case *ast.SelectorExpr:
				if call := match(v); call != "" {
					found[call] = true
				} else if id, ok := v.X.(*ast.Ident); ok && id.Name == "c" {
					follow(v.Sel.Name, true)
				}
			case *ast.Ident:
				follow(v.Name, false)
			}
			return true
		})
	}
	walk(node)
	return found
}

// toolCalls reads the source for the API methods each tool's handler can reach,
// on every branch.
func toolCalls(t *testing.T) map[string][]string {
	t.Helper()
	fns := parseFuncs(t, ".")
	api := reflect.TypeFor[API]()
	isAPICall := func(s *ast.SelectorExpr) string {
		if _, ok := s.X.(*ast.Ident); !ok {
			return ""
		}
		if _, ok := api.MethodByName(s.Sel.Name); !ok {
			return ""
		}
		return s.Sel.Name
	}

	out := map[string][]string{}
	for _, decls := range fns {
		for _, fd := range decls {
			ast.Inspect(fd, func(x ast.Node) bool {
				call, ok := x.(*ast.CallExpr)
				if !ok || len(call.Args) != 3 {
					return true
				}
				if id, ok := call.Fun.(*ast.Ident); !ok || id.Name != "addTool" {
					return true
				}
				name := ""
				ast.Inspect(call.Args[1], func(y ast.Node) bool {
					if kv, ok := y.(*ast.KeyValueExpr); ok {
						if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Name" {
							if lit, ok := kv.Value.(*ast.BasicLit); ok {
								name, _ = strconv.Unquote(lit.Value)
							}
						}
					}
					return true
				})
				for method := range reachedCalls(fns, call.Args[2], isAPICall) {
					out[name] = append(out[name], method)
				}
				return true
			})
		}
	}
	return out
}

// methodScopes maps each client method to the scopes the spec lists for the
// operations it calls.
func methodScopes(t *testing.T) map[string][]string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "apiclient", "openapi.yaml"))
	if err != nil {
		t.Fatalf("read spec: %v", err)
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("parse spec: %v", err)
	}
	operations := map[string][]string{}
	for _, path := range doc.Paths {
		for _, node := range path {
			var op struct {
				ID     string   `yaml:"operationId"`
				Scopes []string `yaml:"x-scopes"`
			}
			if node.Decode(&op) == nil && op.ID != "" {
				operations[strings.ToLower(op.ID)] = op.Scopes
			}
		}
	}

	client := parseFuncs(t, filepath.Join("..", "skycloak"))
	generated := func(s *ast.SelectorExpr) string {
		name, ok := strings.CutSuffix(s.Sel.Name, "WithResponse")
		if !ok {
			return ""
		}
		return strings.TrimSuffix(name, "WithBody")
	}
	out := map[string][]string{}
	api := reflect.TypeFor[API]()
	for i := range api.NumMethod() {
		method := api.Method(i).Name
		for _, fd := range client[method] {
			if fd.Recv == nil {
				continue
			}
			for op := range reachedCalls(client, fd.Body, generated) {
				scopes, ok := operations[strings.ToLower(op)]
				if !ok {
					t.Fatalf("%s calls %s, which the spec does not describe", method, op)
				}
				out[method] = append(out[method], scopes...)
			}
			if _, ok := out[method]; !ok {
				out[method] = []string{}
			}
		}
	}
	return out
}

// mainScopes is the scopes of every call a tool makes, leaving out its extras.
func mainScopes(t *testing.T, tool string, calls []string, byMethod map[string][]string) []string {
	t.Helper()
	out := []string{}
	for _, method := range calls {
		if _, extra := extraCalls[tool][method]; extra {
			continue
		}
		scopes, ok := byMethod[method]
		if !ok {
			t.Fatalf("%s: no client method %s", tool, method)
		}
		out = append(out, scopes...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestToolScopesMatchTheAPISpec(t *testing.T) {
	calls, byMethod := toolCalls(t), methodScopes(t)
	registered := registeredTools(t, true, nil)
	readOnly := registeredTools(t, false, nil)

	for _, name := range registered {
		declared, isRead := readToolScopes[name]
		if !isRead {
			var isWrite bool
			if declared, isWrite = writeToolScopes[name]; !isWrite {
				t.Errorf("%s is registered without declared scopes", name)
				continue
			}
		}
		if isRead != slices.Contains(readOnly, name) {
			t.Errorf("%s is declared in the wrong scope map for how it is registered", name)
		}
		if len(calls[name]) == 0 {
			t.Errorf("%s: found no API call in its handler", name)
			continue
		}
		want := mainScopes(t, name, calls[name], byMethod)
		got := slices.Clone(declared)
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("%s declares %v, but its calls need %v", name, got, want)
		}
	}

	for _, declared := range []map[string][]string{readToolScopes, writeToolScopes} {
		for name := range declared {
			if !slices.Contains(registered, name) {
				t.Errorf("%s has declared scopes but is not registered", name)
			}
		}
	}
	for name, extras := range extraCalls {
		for method, reason := range extras {
			if !slices.Contains(calls[name], method) || reason == "" {
				t.Errorf("extra call %s of %s is not made, or has no reason", method, name)
			}
		}
	}
}

func TestSingleScopeShowsNoToolItCannotCall(t *testing.T) {
	calls, byMethod := toolCalls(t), methodScopes(t)
	for scope := range apiScopes(t) {
		for _, name := range registeredTools(t, true, NewScopes([]string{scope})) {
			for _, need := range mainScopes(t, name, calls[name], byMethod) {
				if need != scope {
					t.Errorf("with only %s, %s is shown but needs %s", scope, name, need)
				}
			}
		}
	}
}

func TestEventsScopeAloneShowsEventsAndNotLogs(t *testing.T) {
	got := registeredTools(t, true, NewScopes([]string{"clusters:events:read"}))
	if !slices.Contains(got, "skycloak_query_events") {
		t.Error("skycloak_query_events is hidden from a key with clusters:events:read")
	}
	if slices.Contains(got, "skycloak_get_logs") {
		t.Error("skycloak_get_logs is shown to a key without clusters:logs:read")
	}
}

func TestToolsNeedTheScopesOfEveryMainCall(t *testing.T) {
	for _, tc := range []struct {
		name, tool string
		scopes     []string
	}{
		{"edge security", "skycloak_update_cluster_security", []string{"clusters:security:read", "clusters:security:write"}},
		{"private link", "skycloak_update_cluster_private_link", []string{"clusters:private-link:read", "clusters:private-link:write"}},
		{"login branding upsert", "skycloak_upsert_login_branding", []string{"branding:read", "branding:write"}},
		{"email branding upsert", "skycloak_upsert_email_branding", []string{"branding:read", "branding:write"}},
		{"domain create", "skycloak_create_domain", []string{"domains:write"}},
		{"domain verify", "skycloak_verify_domain", []string{"domains:read"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if !slices.Contains(registeredTools(t, true, NewScopes(tc.scopes)), tc.tool) {
				t.Fatalf("%s is hidden from a key holding %v", tc.tool, tc.scopes)
			}
			for i, missing := range tc.scopes {
				rest := slices.Delete(slices.Clone(tc.scopes), i, i+1)
				if slices.Contains(registeredTools(t, true, NewScopes(rest)), tc.tool) {
					t.Errorf("%s is shown to a key without %s", tc.tool, missing)
				}
			}
		})
	}
}

// refusingAPI refuses the listing calls the way a key without their scope is.
type refusingAPI struct {
	stubAPI
	clusters, realms bool
}

var errRefused = &skycloak.APIError{StatusCode: http.StatusForbidden}

func (a refusingAPI) ListClusters(ctx context.Context, p skycloak.ListClustersParams) ([]skycloak.Cluster, error) {
	if a.clusters {
		return nil, errRefused
	}
	return []skycloak.Cluster{{ID: "c1", Name: "prod"}}, nil
}

func (a refusingAPI) ListRealms(ctx context.Context, id string) ([]skycloak.Realm, error) {
	if a.realms {
		return nil, errRefused
	}
	return a.stubAPI.ListRealms(ctx, id)
}

func TestRefusedExtraCallSaysWhatToDoInstead(t *testing.T) {
	for _, tc := range []struct {
		name, tool string
		api        refusingAPI
		args       map[string]any
		want       []string
	}{
		{"realms without a cluster", "skycloak_list_realms", refusingAPI{clusters: true}, nil,
			[]string{"clusters:read scope", "Pass cluster_id"}},
		{"providers without a cluster", "skycloak_list_identity_providers", refusingAPI{clusters: true}, nil,
			[]string{"clusters:read scope", "Pass cluster_id"}},
		{"providers without a realm", "skycloak_list_identity_providers", refusingAPI{realms: true}, map[string]any{"cluster_id": "c1"},
			[]string{"realms:read scope", "Pass realm"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := mcp.NewServer(&mcp.Implementation{Name: "test", Version: "0"}, nil)
			Register(s, tc.api, false, nil)
			ct, st := mcp.NewInMemoryTransports()
			ss, err := s.Connect(t.Context(), st, nil)
			if err != nil {
				t.Fatalf("server connect: %v", err)
			}
			defer func() { _ = ss.Close() }()
			cs, err := mcp.NewClient(&mcp.Implementation{Name: "test-client", Version: "0"}, nil).Connect(t.Context(), ct, nil)
			if err != nil {
				t.Fatalf("client connect: %v", err)
			}
			defer func() { _ = cs.Close() }()

			res, err := cs.CallTool(t.Context(), &mcp.CallToolParams{Name: tc.tool, Arguments: tc.args})
			if err != nil {
				t.Fatalf("call: %v", err)
			}
			if !res.IsError {
				t.Fatal("a refused listing was not reported as an error")
			}
			var text strings.Builder
			for _, c := range res.Content {
				if tx, ok := c.(*mcp.TextContent); ok {
					text.WriteString(tx.Text)
				}
			}
			for _, want := range tc.want {
				if !strings.Contains(text.String(), want) {
					t.Errorf("answer does not say %q: %s", want, text.String())
				}
			}
		})
	}
}

// listedTools reads one of the recorded tool lists.
func listedTools(t *testing.T, file string) []string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	return strings.Fields(string(raw))
}

// Deciding visibility tool by tool must not change what a fully scoped key, a
// write session or a key of unknown scopes sees. Add a new tool to these lists.
func TestFullToolListsAreUnchanged(t *testing.T) {
	var every []string
	for s := range apiScopes(t) {
		every = append(every, s)
	}
	for _, tc := range []struct {
		name, file string
		scopes     Scopes
	}{
		{"every scope", "tools_every_scope.txt", NewScopes(every)},
		{"write session", "tools_write_session.txt", NewScopes(dashboardSessionScopes(t, true))},
		{"unknown scopes", "tools_every_scope.txt", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, want := registeredTools(t, true, tc.scopes), listedTools(t, tc.file)
			if !slices.Equal(got, want) {
				t.Errorf("tool list is %v, want %v", got, want)
			}
		})
	}
}

// toolsScopes is the scopes that show every one of the named tools, and whether
// any of them is a write tool.
func toolsScopes(t *testing.T, names []string) (scopes []string, write bool) {
	t.Helper()
	for _, name := range names {
		need, ok := readToolScopes[name]
		if !ok {
			if need, ok = writeToolScopes[name]; !ok {
				t.Fatalf("%s is named but is not a tool", name)
			}
			write = true
		}
		scopes = append(scopes, need...)
	}
	slices.Sort(scopes)
	return slices.Compact(scopes), write
}

// A prompt or skill is offered with exactly the scopes of the tools it names:
// all of them are enough, and dropping any one of them hides it.
func TestPromptsAndSkillsFollowTheirTools(t *testing.T) {
	offered := map[string]func(*testing.T, bool, Scopes) bool{}
	named := map[string][]string{}
	for _, def := range promptDefs {
		name := def.prompt.Name
		named[name] = promptTools(def)
		offered[name] = func(t *testing.T, allowWrites bool, scopes Scopes) bool {
			return slices.ContainsFunc(listedPrompts(t, allowWrites, scopes), func(p *mcp.Prompt) bool { return p.Name == name })
		}
	}
	for _, sk := range skills {
		uri := sk.uri
		named[sk.name] = toolNameRE.FindAllString(sk.body, -1)
		offered[sk.name] = func(t *testing.T, allowWrites bool, scopes Scopes) bool {
			return slices.ContainsFunc(listSkills(t, skillSession(t, allowWrites, scopes)), func(e skillEntry) bool { return e.URI == uri })
		}
	}

	for name, shown := range offered {
		t.Run(name, func(t *testing.T) {
			if len(named[name]) == 0 {
				t.Fatal("names no tools, so it would be offered to everyone")
			}
			scopes, write := toolsScopes(t, named[name])
			if !shown(t, write, NewScopes(scopes)) {
				t.Fatalf("hidden from a session holding %v", scopes)
			}
			if write && shown(t, false, nil) {
				t.Error("names a write tool but is offered with writes disabled")
			}
			for i, missing := range scopes {
				if shown(t, true, NewScopes(slices.Delete(slices.Clone(scopes), i, i+1))) {
					t.Errorf("offered without %s, which one of its tools needs", missing)
				}
			}
		})
	}
}
