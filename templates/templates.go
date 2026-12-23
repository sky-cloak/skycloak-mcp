// Package templates holds the sign-in code the sign_in_code prompt returns.
// Each template is plain OpenID Connect with PKCE and needs no sign-in
// library. The values of one app are put in where a {{NAME}} marker stands.
package templates

import "embed"

// FS holds the template files, one directory per framework.
//
//go:embed nextjs express
var FS embed.FS
