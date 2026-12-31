// Command signincheck is the end-to-end check of adding sign-in to an app. It
// signs in to an account with an emailed code, which the person running it
// types in, then creates a project, adds Google on dev keys, creates an app
// and takes the sign-in code from the prompt, builds and starts the app, and
// signs the project's test user in to it. It checks that the project's
// sign-in page shows the Google button, prints the time the run took and
// fails when that is over the limit. The project is deleted when the run ends.
//
// It is run by hand against a development environment whose sign-in page
// takes a test answer to its bot check, never against production:
//
//	go run ./test/signincheck -api https://console.example.com/api -email you@example.com
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/sky-cloak/skycloak-mcp/internal/platform"
)

// Settings that give a flag its default.
const (
	envAPI   = "SIGN_IN_CHECK_API"
	envEmail = "SIGN_IN_CHECK_EMAIL"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := mainWith(ctx, os.Args[1:], os.Getenv, os.Stdin, os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

// mainWith is main with its inputs given. It returns the exit code: 0 when the
// run passed, 1 when it failed or was over the limit, 2 for a wrong flag.
func mainWith(ctx context.Context, args []string, getenv func(string) string, in io.Reader, out, errOut io.Writer) int {
	cfg, err := parse(args, getenv, errOut)
	if err != nil {
		if !errors.Is(err, flag.ErrHelp) {
			_, _ = fmt.Fprintln(errOut, "signincheck:", err)
		}
		return 2
	}
	if _, err := run(ctx, cfg, in, out); err != nil {
		_, _ = fmt.Fprintln(errOut, "sign-in check failed:", err)
		return 1
	}
	return 0
}

func parse(args []string, getenv func(string) string, errOut io.Writer) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("signincheck", flag.ContinueOnError)
	fs.SetOutput(errOut)
	fs.StringVar(&cfg.api, "api", getenv(envAPI), "address of the API of a development environment (default $"+envAPI+")")
	fs.StringVar(&cfg.email, "email", getenv(envEmail), "address the sign-in code is emailed to (default $"+envEmail+")")
	fs.StringVar(&cfg.terms, "terms", "", "terms version to accept, needed only the first time an address signs in")
	fs.StringVar(&cfg.framework, "framework", "nextjs", "template the app is made from: nextjs or express")
	fs.StringVar(&cfg.region, "region", "us", "region the project is created in")
	fs.IntVar(&cfg.port, "port", 3000, "port the app listens on")
	fs.DurationVar(&cfg.limit, "limit", 5*time.Minute, "longest the run may take and still pass")
	fs.BoolVar(&cfg.keep, "keep", false, "keep the project when the run ends")
	fs.StringVar(&cfg.dir, "dir", "", "directory the app is made in, which must allow running programs (default the temporary directory)")
	fs.StringVar(&cfg.record, "record", "", "file to append the result and its elapsed time to")
	if err := fs.Parse(args); err != nil {
		return config{}, err
	}
	switch {
	case fs.NArg() > 0:
		return config{}, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	case cfg.api == "":
		return config{}, fmt.Errorf("-api or %s is required", envAPI)
	case cfg.email == "":
		return config{}, fmt.Errorf("-email or %s is required", envEmail)
	case cfg.port < 1 || cfg.port > 65535:
		return config{}, fmt.Errorf("-port %d is not a port", cfg.port)
	case cfg.limit <= 0:
		return config{}, errors.New("-limit must be above zero")
	}
	// The sign-in's token travels to this address, so plain http is refused
	// as it is for the server's own endpoint setting.
	if err := platform.ValidateEndpoint(cfg.api); err != nil {
		return config{}, errors.New("-api must be an https URL (plain http only for localhost or 127.0.0.1)")
	}
	return cfg, nil
}
