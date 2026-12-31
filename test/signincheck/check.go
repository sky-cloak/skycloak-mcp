package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
	"github.com/sky-cloak/skycloak-mcp/internal/tools"
	"github.com/sky-cloak/skycloak-mcp/test/signinapp"
)

// config is one run of the check.
type config struct {
	// api is the address of the API the project tools call.
	api string
	// email is the address the sign-in code is sent to.
	email string
	// terms is the terms version a first sign-in accepts, or empty.
	terms string
	// framework is the template the app is made from.
	framework string
	// region is where the project is created.
	region string
	// port is the port the app listens on, which its redirect URI names.
	port int
	// limit is the longest the run may take and still pass.
	limit time.Duration
	// keep leaves the project in place when the run ends.
	keep bool
	// dir is where the app's own directory is made, or empty for the system's
	// temporary directory.
	dir string
	// record is a file the result is appended to, or empty.
	record string
}

// errOverLimit is a run that finished every step, but not in time.
var errOverLimit = errors.New("the run finished over the time limit")

const (
	projectName = "Sign-in check"
	codeTries   = 3
)

var sixDigits = regexp.MustCompile(`^[0-9]{6}$`)

// run goes from the emailed-code sign-in to a signed-in user in a new app:
// it signs in to the account, creates a project, adds Google on dev keys,
// creates an app and asks for its sign-in code, all through the tools and the
// prompt as an AI tool calls them, then builds and starts the app and signs
// the project's test user in to it. It returns the time from the request for
// the sign-in code to the answer with the signed-in user. Nothing it writes
// holds a code, a token or a password.
func run(ctx context.Context, cfg config, in io.Reader, out io.Writer) (time.Duration, error) {
	sc, ok := signinapp.Find(cfg.framework)
	if !ok {
		return 0, fmt.Errorf("no template for framework %q", cfg.framework)
	}
	if bin := signinapp.MissingTool(); bin != "" {
		return 0, fmt.Errorf("%s is not installed: the app needs node and npm", bin)
	}
	jar, _ := cookiejar.New(nil)
	acct := &account{api: strings.TrimRight(cfg.api, "/"), http: &http.Client{Jar: jar, Timeout: 30 * time.Second}}

	start := time.Now()
	step := func(format string, args ...any) {
		_, _ = fmt.Fprintf(out, "[%4ds] %s\n", int(time.Since(start).Seconds()), fmt.Sprintf(format, args...))
	}

	// The emailed-code sign-in.
	if err := acct.requestCode(ctx, cfg.email); err != nil {
		return 0, err
	}
	step("A sign-in code was requested for %s.", cfg.email)
	if err := acct.signIn(ctx, cfg, bufio.NewReader(in), out); err != nil {
		return 0, err
	}
	step("Signed in with the emailed code.")
	defer acct.signOut(out)

	// The tools and the prompt, called over MCP with the signed-in account.
	client, err := platform.New(platform.Config{Endpoint: acct.api, APIKey: acct.token}, platform.WithSignIn(), platform.WithUserAgent("skycloak-mcp-signincheck"))
	if err != nil {
		return 0, err
	}
	server := mcp.NewServer(&mcp.Implementation{Name: "skycloak", Version: "signincheck"}, nil)
	tools.RegisterPlatform(server, client, true)
	clientSide, serverSide := mcp.NewInMemoryTransports()
	ss, err := server.Connect(ctx, serverSide, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = ss.Close() }()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "signincheck", Version: "0"}, nil).Connect(ctx, clientSide, nil)
	if err != nil {
		return 0, err
	}
	defer func() { _ = cs.Close() }()

	var project platform.Project
	if err := callTool(ctx, cs, "skycloak_create_project", map[string]any{"name": projectName, "region": cfg.region}, &project); err != nil {
		return 0, err
	}
	if project.ID == "" || project.Issuer == "" {
		return 0, errors.New("skycloak_create_project: the result lacks the project's ID or issuer")
	}
	workspace, err := acct.workspace(ctx)
	if err != nil {
		return 0, err
	}
	if !cfg.keep {
		defer acct.deleteProject(workspace, project.ID, out)
	}
	step("Created a project.")

	if err := callTool(ctx, cs, "skycloak_add_google_provider", map[string]any{"project_id": project.ID}, nil); err != nil {
		return 0, err
	}
	step("Added Google on dev keys.")

	redirect := fmt.Sprintf("http://localhost:%d/auth/callback", cfg.port)
	var app tools.CreateAppOutput
	if err := callTool(ctx, cs, "skycloak_create_app", map[string]any{
		"project_id": project.ID, "name": projectName + " app", "type": "public", "redirect_uris": []string{redirect},
	}, &app); err != nil {
		return 0, err
	}
	if app.ID == "" {
		return 0, errors.New("skycloak_create_app: the result lacks the app's ID")
	}
	step("Created an app.")

	prompt, err := cs.GetPrompt(ctx, &mcp.GetPromptParams{Name: "sign_in_code", Arguments: map[string]string{
		"framework": cfg.framework, "project_id": project.ID, "app_id": app.ID,
	}})
	if err != nil {
		return 0, fmt.Errorf("sign_in_code: %w", err)
	}
	files := signinapp.Files(promptText(prompt))
	step("Got the sign-in code for %s: %d file(s).", cfg.framework, len(files))

	// The app, as the prompt's code makes it.
	dir, err := os.MkdirTemp(cfg.dir, "signincheck-")
	if err != nil {
		return 0, err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := sc.Write(dir, files); err != nil {
		return 0, err
	}
	if err := signinapp.Install(ctx, dir); err != nil {
		return 0, err
	}
	started, err := sc.Start(dir, cfg.port)
	if err != nil {
		return 0, err
	}
	defer started.Stop()
	base := fmt.Sprintf("http://localhost:%d", cfg.port)
	browser := signinapp.NewBrowser()
	res, err := started.Await(browser.Client, base+sc.Me, 2*time.Minute)
	if err != nil {
		if started.PortTaken() {
			return 0, fmt.Errorf("port %d is in use: free it or pass another with -port", cfg.port)
		}
		return 0, fmt.Errorf("%w\n%s", err, started.Logs())
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		return 0, fmt.Errorf("%s before sign-in answered %d, want 401", sc.Me, res.StatusCode)
	}
	step("The app is running.")

	// The sign-in in the app, by the project's test user.
	user, err := acct.testUser(ctx, workspace, project.ID)
	if err != nil {
		return 0, err
	}
	signedIn, err := browser.SignIn(base+"/login", user.Username, user.Password)
	if err != nil {
		return 0, err
	}
	if !signinapp.HasProviderButton(signedIn.Page, "google") {
		return 0, errors.New("the project's sign-in page does not show the Google button")
	}
	step("The sign-in page shows the Google button.")
	if signedIn.Status != http.StatusOK {
		return 0, fmt.Errorf("the sign-in ended in the app at %s with status %d\n%s", signedIn.Path, signedIn.Status, started.Logs())
	}
	res, err = browser.Client.Get(base + sc.Me)
	if err != nil {
		return 0, err
	}
	var me struct {
		Sub string `json:"sub"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&me)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || decodeErr != nil || me.Sub == "" {
		return 0, fmt.Errorf("%s after sign-in answered %d with no signed-in user", sc.Me, res.StatusCode)
	}
	elapsed := time.Since(start)
	step("The app read the signed-in user.")

	verdict := "passed"
	if elapsed > cfg.limit {
		verdict = "over the limit"
		err = errOverLimit
	}
	_, _ = fmt.Fprintf(out, "Elapsed: %s from the sign-in code request to the signed-in user (limit %s): %s.\n",
		elapsed.Round(time.Second), cfg.limit, verdict)
	if recordErr := appendRecord(cfg, elapsed, verdict); recordErr != nil {
		return elapsed, recordErr
	}
	return elapsed, err
}

// appendRecord adds the run's result to the record file, when one is named.
func appendRecord(cfg config, elapsed time.Duration, verdict string) error {
	if cfg.record == "" {
		return nil
	}
	f, err := os.OpenFile(cfg.record, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(f, "%s framework=%s elapsed=%ds limit=%ds %s\n",
		time.Now().UTC().Format(time.RFC3339), cfg.framework, int(elapsed.Seconds()), int(cfg.limit.Seconds()), verdict)
	return errors.Join(err, f.Close())
}

// callTool calls a tool and decodes its structured result into out, when out
// is not nil. A tool's refusal is returned as an error with the tool's words.
func callTool(ctx context.Context, cs *mcp.ClientSession, name string, args map[string]any, out any) error {
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if res.IsError {
		var words []string
		for _, c := range res.Content {
			if t, ok := c.(*mcp.TextContent); ok {
				words = append(words, t.Text)
			}
		}
		return fmt.Errorf("%s: %s", name, strings.Join(words, " "))
	}
	if out == nil {
		return nil
	}
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func promptText(res *mcp.GetPromptResult) string {
	var b strings.Builder
	for _, m := range res.Messages {
		if t, ok := m.Content.(*mcp.TextContent); ok {
			b.WriteString(t.Text)
		}
	}
	return b.String()
}

// account is the signed-in person's side of the API: the sign-in itself, and
// the few calls no tool makes.
type account struct {
	api   string
	http  *http.Client
	token string
}

// apiError is a refusal by the API: its status, with the code and message of
// its problem body. The rest of a body is never kept.
type apiError struct {
	call    string
	status  int
	code    string
	message string
}

func (e *apiError) Error() string {
	detail := ""
	if e.code != "" || e.message != "" {
		detail = ": " + strings.TrimSpace(e.code+" "+e.message)
	}
	return fmt.Sprintf("%s: answered %d%s", e.call, e.status, detail)
}

// send makes one call. A body is sent as JSON, and the answer is decoded into
// out when out is not nil. Any status but want is an apiError.
func (a *account) send(ctx context.Context, method, path string, body, out any, want int) error {
	var payload io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.api+path, payload)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	res, err := a.http.Do(req)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != want {
		e := &apiError{call: method + " " + path, status: res.StatusCode}
		if res.StatusCode >= 400 {
			var problem struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if json.Unmarshal(raw, &problem) == nil {
				e.code, e.message = problem.Code, problem.Message
			}
		}
		return e
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(raw, out)
}

func (a *account) requestCode(ctx context.Context, email string) error {
	return a.send(ctx, http.MethodPost, "/v1/sign-in", map[string]string{"email": email, "turnstileToken": signinapp.BotCheckToken}, nil, http.StatusAccepted)
}

// signIn reads the emailed code from in and completes the sign-in with it. A
// code that is not six digits, or that the API refuses, is asked for again.
func (a *account) signIn(ctx context.Context, cfg config, in *bufio.Reader, out io.Writer) error {
	for try := 1; ; try++ {
		_, _ = fmt.Fprintf(out, "Enter the 6-digit code emailed to %s: ", cfg.email)
		line, readErr := in.ReadString('\n')
		code := strings.TrimSpace(line)
		var err error
		if !sixDigits.MatchString(code) {
			err = errors.New("the sign-in code is six digits")
		} else {
			body := map[string]string{"email": cfg.email, "code": code}
			if cfg.terms != "" {
				body["termsVersion"] = cfg.terms
			}
			var session struct {
				AccessToken string `json:"accessToken"`
			}
			err = a.send(ctx, http.MethodPost, "/v1/sign-in/complete", body, &session, http.StatusCreated)
			if err == nil {
				if session.AccessToken == "" {
					return errors.New("the sign-in answered no access token")
				}
				a.token = session.AccessToken
				return nil
			}
			var refused *apiError
			if !errors.As(err, &refused) || refused.status != http.StatusUnauthorized {
				if refused != nil && refused.code == "terms_required" {
					return fmt.Errorf("%w: this address has not signed up yet, so pass the terms version it accepts with -terms", err)
				}
				return err
			}
		}
		if try == codeTries || readErr != nil {
			return fmt.Errorf("no sign-in code was accepted: %w", err)
		}
		_, _ = fmt.Fprintln(out, "That code was not accepted.")
	}
}

// workspace is the ID of the account's one workspace.
func (a *account) workspace(ctx context.Context) (string, error) {
	var page struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	if err := a.send(ctx, http.MethodGet, "/v1/workspaces?limit=100", nil, &page, http.StatusOK); err != nil {
		return "", err
	}
	if len(page.Items) != 1 || page.Items[0].ID == "" {
		return "", fmt.Errorf("the account must be in exactly one workspace, it is in %d", len(page.Items))
	}
	return page.Items[0].ID, nil
}

type testUser struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// testUser reads the project's test user, adding it when the project has none.
func (a *account) testUser(ctx context.Context, workspace, project string) (testUser, error) {
	var u testUser
	if err := a.send(ctx, http.MethodPut, "/v1/workspaces/"+workspace+"/projects/"+project+"/test-user", nil, &u, http.StatusOK); err != nil {
		return testUser{}, err
	}
	if u.Username == "" || u.Password == "" {
		return testUser{}, errors.New("the test user's answer lacks a username or password")
	}
	return u, nil
}

// deleteProject removes the project the run made. It runs after a failed or
// stopped run too, so it does not use the run's context.
func (a *account) deleteProject(workspace, project string, out io.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	err := a.send(ctx, http.MethodDelete, "/v1/workspaces/"+workspace+"/projects/"+project, nil, nil, http.StatusNoContent)
	var refused *apiError
	if errors.As(err, &refused) && refused.status == http.StatusNotFound {
		return
	}
	if err != nil {
		_, _ = fmt.Fprintf(out, "The project %s was not deleted (%v): delete it by hand.\n", project, err)
	}
}

// signOut ends the session the sign-in made, which otherwise ends by itself.
func (a *account) signOut(out io.Writer) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	token := a.token
	a.token = ""
	if err := a.send(ctx, http.MethodDelete, "/v1/session", nil, nil, http.StatusNoContent); err != nil {
		_, _ = fmt.Fprintf(out, "The session was not ended (%v); it ends by itself when it expires.\n", err)
	}
	a.token = token
}
