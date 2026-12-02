package tools

import (
	"errors"
	"net/url"
	"strings"
)

// PlatformOption adjusts how the Platform tools are registered.
type PlatformOption func(*platformOptions)

type platformOptions struct {
	consoleURL string
}

// WithConsoleURL sets the address of the console. With it set, tools that
// preview a project's look also return a link to that project's Look tab. The
// address is expected to be checked already, as ParseConsoleURL does.
func WithConsoleURL(addr string) PlatformOption {
	return func(o *platformOptions) { o.consoleURL = addr }
}

// ParseConsoleURL checks a console address and returns it with any trailing
// slash removed, so links built from it never hold a double slash. An empty
// address is valid and means no link. Anything else must be an absolute http or
// https address with a host and no query or fragment.
func ParseConsoleURL(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || u.RawQuery != "" || u.Fragment != "" || u.User != nil {
		return "", errBadConsoleURL
	}
	return strings.TrimRight(raw, "/"), nil
}

// lookTabLink is the console address of a project's Look tab, or "" when no
// console address is set. The project ID is escaped as one path segment.
func lookTabLink(consoleURL, projectID string) string {
	if consoleURL == "" {
		return ""
	}
	return strings.TrimRight(consoleURL, "/") + "/projects/" + url.PathEscape(projectID) + "/sign-in/look"
}

// errBadConsoleURL is what ParseConsoleURL answers for an address it refuses.
var errBadConsoleURL = errors.New("the console address must be an absolute http or https address with a host, and no query or fragment")
