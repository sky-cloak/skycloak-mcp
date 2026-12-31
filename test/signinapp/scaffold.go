// Package signinapp builds and runs the app a sign-in code template makes, and
// plays the person who signs in to it. The template tests and the sign-in
// check share it, so both start the same app and sign in the same way.
package signinapp

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Scaffold is what a framework needs around the template files to run.
type Scaffold struct {
	// Framework is the name the sign_in_code prompt takes.
	Framework string
	// PackageJSON is the app's package.json.
	PackageJSON string
	// Extra are the files an app has before sign-in is added.
	Extra map[string]string
	// Me is the address path that answers with the signed-in user.
	Me string
	// command is the command that runs the app on a port.
	command func(port int) *exec.Cmd
}

// Scaffolds holds one scaffold for each framework the prompt has a template for.
var Scaffolds = []Scaffold{
	{
		Framework:   "express",
		PackageJSON: `{"name":"signin-express","private":true,"type":"module","dependencies":{"express":"5.3.0"}}`,
		Me:          "/me",
		command: func(port int) *exec.Cmd {
			cmd := exec.Command("node", "server.mjs")
			cmd.Env = append(os.Environ(), fmt.Sprintf("PORT=%d", port))
			return cmd
		},
	},
	{
		Framework:   "nextjs",
		PackageJSON: `{"name":"signin-next","private":true,"dependencies":{"next":"15.5.29","react":"19.1.10","react-dom":"19.1.10","typescript":"5.9.3","@types/node":"22.20.7","@types/react":"19.3.3"}}`,
		Extra: map[string]string{
			"tsconfig.json": `{"compilerOptions":{"target":"ES2022","lib":["dom","esnext"],"module":"esnext","moduleResolution":"bundler","jsx":"preserve","strict":true,"skipLibCheck":true,"noEmit":true,"esModuleInterop":true,"isolatedModules":true,"incremental":true,"plugins":[{"name":"next"}],"paths":{"@/*":["./*"]}},"include":["next-env.d.ts","**/*.ts","**/*.tsx",".next/types/**/*.ts"],"exclude":["node_modules"]}`,
			"app/layout.tsx": `export default function Layout({ children }: { children: React.ReactNode }) {
  return (<html lang="en"><body>{children}</body></html>);
}
`,
			"app/page.tsx": `export default function Page() { return <p>home</p>; }
`,
		},
		Me: "/api/me",
		command: func(port int) *exec.Cmd {
			cmd := exec.Command("npx", "next", "dev", "-p", fmt.Sprint(port))
			cmd.Env = append(os.Environ(), "NEXT_TELEMETRY_DISABLED=1")
			return cmd
		},
	},
}

// Find returns the scaffold of a framework.
func Find(framework string) (Scaffold, bool) {
	for _, sc := range Scaffolds {
		if sc.Framework == framework {
			return sc, true
		}
	}
	return Scaffold{}, false
}

// MissingTool names the first of node, npm and npx that is not installed, or
// is empty when all three are there.
func MissingTool() string {
	for _, bin := range []string{"node", "npm", "npx"} {
		if _, err := exec.LookPath(bin); err != nil {
			return bin
		}
	}
	return ""
}

var codeBlock = regexp.MustCompile("(?s)\n([^\n]+)\n````(?:js|ts)\n(.*?)````")

// Files returns the path and code of every file in the text the sign_in_code
// prompt returns.
func Files(text string) map[string]string {
	out := map[string]string{}
	for _, m := range codeBlock.FindAllStringSubmatch(text, -1) {
		out[m[1]] = m[2]
	}
	return out
}

// WriteFiles writes files, by their slash-separated paths, under dir.
func WriteFiles(dir string, files map[string]string) error {
	for name, code := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(file, []byte(code), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// Write writes the app into dir: its package.json, the files it has before
// sign-in is added, and the template files.
func (sc Scaffold) Write(dir string, files map[string]string) error {
	if len(files) == 0 {
		return fmt.Errorf("the prompt text holds no file")
	}
	if err := WriteFiles(dir, map[string]string{"package.json": sc.PackageJSON}); err != nil {
		return err
	}
	if err := WriteFiles(dir, sc.Extra); err != nil {
		return err
	}
	return WriteFiles(dir, files)
}

// Install installs the dependencies of the app in dir from the npm registry.
// No package's install script runs: neither template needs one.
func Install(ctx context.Context, dir string) error {
	install := exec.CommandContext(ctx, "npm", "install", "--ignore-scripts", "--no-audit", "--no-fund", "--loglevel=error")
	install.Dir = dir
	if out, err := install.CombinedOutput(); err != nil {
		return fmt.Errorf("npm install: %w\n%s", err, out)
	}
	return nil
}

// App is a started app.
type App struct {
	cmd    *exec.Cmd
	logs   *lockedBuffer
	exited chan struct{}
}

// Start runs the app in dir on a port. Stop must be called when it is no
// longer needed.
func (sc Scaffold) Start(dir string, port int) (*App, error) {
	a := &App{cmd: sc.command(port), logs: &lockedBuffer{}, exited: make(chan struct{})}
	a.cmd.Dir = dir
	a.cmd.Stdout, a.cmd.Stderr = a.logs, a.logs
	a.cmd.SysProcAttr = processGroup()
	if err := a.cmd.Start(); err != nil {
		return nil, err
	}
	go func() { _ = a.cmd.Wait(); close(a.exited) }()
	return a, nil
}

// Logs is what the app has written so far.
func (a *App) Logs() string { return a.logs.String() }

// Stop ends the app and the processes it started, and waits for them.
func (a *App) Stop() {
	killGroup(a.cmd)
	<-a.exited
}

// PortTaken reports whether the app stopped because its port was in use.
func (a *App) PortTaken() bool { return strings.Contains(a.Logs(), "EADDRINUSE") }

// Await asks the app for an address until it answers, and returns that
// answer. It gives up when the app exits or the time is over. The first
// answer can take a while: a framework may compile a route when it is asked.
func (a *App) Await(client *http.Client, address string, limit time.Duration) (*http.Response, error) {
	deadline := time.Now().Add(limit)
	for {
		res, err := client.Get(address)
		if err == nil {
			return res, nil
		}
		select {
		case <-a.exited:
			return nil, fmt.Errorf("the app exited before it answered: %w", err)
		case <-time.After(250 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("the app did not answer within %s: %w", limit, err)
		}
	}
}

// lockedBuffer collects the output of an app while it is also being read.
type lockedBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
