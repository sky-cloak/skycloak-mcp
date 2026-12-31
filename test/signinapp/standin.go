package signinapp

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
)

// StandIn stands in for a project's sign-in engine where none can be reached.
// It serves what a template and a browser use: discovery, authorize, the
// sign-in page with its form, token and userinfo. Authorize sends the browser
// to the sign-in page, which signs one user in by username and password. The
// token endpoint holds to the PKCE rules: the challenge must be S256, the
// verifier must hash to it, and a code works once.
type StandIn struct {
	// URL is the issuer.
	URL string
	// ClientID is the one app the stand-in knows.
	ClientID string
	// Username and Password sign its one user in.
	Username, Password string

	server *httptest.Server

	mu        sync.Mutex
	redirect  string
	providers []string
	requests  map[string]standInRequest
	codes     map[string]string
	tokens    map[string]bool
	exchanged int
}

type standInRequest struct{ challenge, state string }

// NewStandIn starts a stand-in for one app. Close ends it.
func NewStandIn(clientID string) *StandIn {
	s := &StandIn{
		ClientID: clientID,
		Username: "ada@example.test",
		Password: rand.Text(),
		requests: map[string]standInRequest{},
		codes:    map[string]string{},
		tokens:   map[string]bool{},
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", s.discovery)
	mux.HandleFunc("GET /authorize", s.authorize)
	mux.HandleFunc("GET /login", s.page)
	mux.HandleFunc("POST /login", s.signIn)
	mux.HandleFunc("POST /token", s.token)
	mux.HandleFunc("GET /userinfo", s.userinfo)
	s.server = httptest.NewServer(mux)
	s.URL = s.server.URL
	return s
}

// Close ends the stand-in.
func (s *StandIn) Close() { s.server.Close() }

// SetRedirect sets the one address the app may be sent back to.
func (s *StandIn) SetRedirect(redirect string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redirect = redirect
}

// ShowProvider adds the button of a sign-in provider to the sign-in page.
func (s *StandIn) ShowProvider(kind string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.providers = append(s.providers, kind)
}

// Exchanged is the number of codes traded for a token so far.
func (s *StandIn) Exchanged() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.exchanged
}

func (s *StandIn) discovery(w http.ResponseWriter, _ *http.Request) {
	_ = json.NewEncoder(w).Encode(map[string]string{
		"issuer":                 s.URL,
		"authorization_endpoint": s.URL + "/authorize",
		"token_endpoint":         s.URL + "/token",
		"userinfo_endpoint":      s.URL + "/userinfo",
	})
}

func (s *StandIn) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case q.Get("response_type") != "code", q.Get("client_id") != s.ClientID, q.Get("redirect_uri") != s.redirect,
		q.Get("code_challenge_method") != "S256", q.Get("code_challenge") == "", q.Get("state") == "",
		!strings.Contains(" "+q.Get("scope")+" ", " openid "):
		http.Error(w, "invalid authorization request", http.StatusBadRequest)
		return
	}
	id := rand.Text()
	s.requests[id] = standInRequest{challenge: q.Get("code_challenge"), state: q.Get("state")}
	http.Redirect(w, r, "/login?id="+id, http.StatusFound)
}

func (s *StandIn) page(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	s.mu.Lock()
	_, ok := s.requests[id]
	providers := append([]string(nil), s.providers...)
	s.mu.Unlock()
	if !ok {
		http.Error(w, "no such sign-in request", http.StatusNotFound)
		return
	}
	var b strings.Builder
	hidden := `<input type="hidden" name="id" value="` + html.EscapeString(id) + `">`
	b.WriteString(`<!doctype html><html lang="en"><body><form method="post">` + hidden)
	b.WriteString(`<input id="username" name="username" type="text" required><input id="password" name="password" type="password" required>`)
	b.WriteString(`<button type="submit" class="primary">Sign in</button></form>`)
	if len(providers) > 0 {
		b.WriteString(`<form method="post" class="providers">` + hidden)
		for _, kind := range providers {
			fmt.Fprintf(&b, `<button type="submit" name="preset" value="%s" class="provider"><span>%s</span></button>`, html.EscapeString(kind), html.EscapeString(kind))
		}
		b.WriteString(`</form>`)
	}
	b.WriteString(`</body></html>`)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func (s *StandIn) signIn(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	req, ok := s.requests[r.PostForm.Get("id")]
	if !ok || r.PostForm.Get("username") != s.Username || r.PostForm.Get("password") != s.Password || r.PostForm.Get("cf-turnstile-response") == "" {
		http.Error(w, "sign-in refused", http.StatusUnauthorized)
		return
	}
	delete(s.requests, r.PostForm.Get("id"))
	code := rand.Text()
	s.codes[code] = req.challenge
	back, err := url.Parse(s.redirect)
	if err != nil {
		http.Error(w, "bad redirect", http.StatusInternalServerError)
		return
	}
	v := back.Query()
	v.Set("code", code)
	v.Set("state", req.state)
	back.RawQuery = v.Encode()
	http.Redirect(w, r, back.String(), http.StatusSeeOther)
}

func (s *StandIn) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	challenge, ok := s.codes[r.PostForm.Get("code")]
	delete(s.codes, r.PostForm.Get("code"))
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !ok || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("client_id") != s.ClientID ||
		r.PostForm.Get("redirect_uri") != s.redirect || base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
		return
	}
	s.exchanged++
	access := rand.Text()
	s.tokens[access] = true
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300})
}

func (s *StandIn) userinfo(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	ok := s.tokens[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
	s.mu.Unlock()
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"sub": "user-1", "email": s.Username})
}

// Redirect is the address the app may be sent back to.
func (s *StandIn) Redirect() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.redirect
}
