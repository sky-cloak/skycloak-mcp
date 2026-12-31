package signinapp

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// BotCheckToken is sent as the answer to a bot check. A page or an API
// set up for testing takes any value; a page with a live check refuses it.
const BotCheckToken = "XXXX.DUMMY.TOKEN.XXXX"

// Browser plays a person in a browser: it keeps cookies, follows redirects and
// fills in a project's sign-in page.
type Browser struct {
	// Client sends the browser's requests, with its cookies.
	Client *http.Client

	mu  sync.Mutex
	set map[string]*http.Cookie
}

// NewBrowser returns a browser with no cookies.
func NewBrowser() *Browser {
	b := &Browser{set: map[string]*http.Cookie{}}
	jar, _ := cookiejar.New(nil)
	b.Client = &http.Client{Jar: jar, Timeout: 2 * time.Minute, Transport: cookieRecorder{b}}
	return b
}

// cookieRecorder keeps each cookie a response sets, with its attributes, which
// a cookie jar does not hand back.
type cookieRecorder struct{ b *Browser }

func (c cookieRecorder) RoundTrip(req *http.Request) (*http.Response, error) {
	res, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	c.b.mu.Lock()
	for _, cookie := range res.Cookies() {
		c.b.set[cookie.Name] = cookie
	}
	c.b.mu.Unlock()
	return res, nil
}

// CookieSet returns the cookie of that name as a response last set it.
func (b *Browser) CookieSet(name string) (*http.Cookie, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	c, ok := b.set[name]
	return c, ok
}

// SignedIn is where a sign-in ended.
type SignedIn struct {
	// Page is the HTML of the sign-in page the person saw.
	Page string
	// Status is the status of the page the browser ended on, in the app.
	Status int
	// Path is the address path of that page.
	Path string
}

// SignIn opens the app's login address, follows it to the project's sign-in
// page, signs the user in there with a username and password, and follows the
// way back into the app. No error holds the password or a code.
func (b *Browser) SignIn(loginURL, username, password string) (SignedIn, error) {
	app, err := url.Parse(loginURL)
	if err != nil {
		return SignedIn{}, err
	}
	res, err := b.Client.Get(loginURL)
	if err != nil {
		return SignedIn{}, fmt.Errorf("open the app's login address: %w", cleanURLError(err))
	}
	page, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	_ = res.Body.Close()
	at := res.Request.URL
	if at.Host == app.Host {
		return SignedIn{}, fmt.Errorf("the app's login address did not lead to a sign-in page: it ended at %s with status %d", at.Path, res.StatusCode)
	}
	if res.StatusCode != http.StatusOK {
		return SignedIn{}, fmt.Errorf("the sign-in page at %s%s answered %d", at.Host, at.Path, res.StatusCode)
	}
	id := at.Query().Get("id")
	if id == "" {
		if m := hiddenID.FindSubmatch(page); m != nil {
			id = string(m[1])
		}
	}
	if id == "" {
		return SignedIn{}, fmt.Errorf("the sign-in page at %s%s names no sign-in request", at.Host, at.Path)
	}
	form := *at
	form.RawQuery = ""
	res, err = b.Client.PostForm(form.String(), url.Values{
		"id":                    {id},
		"username":              {username},
		"password":              {password},
		"cf-turnstile-response": {BotCheckToken},
	})
	if err != nil {
		return SignedIn{}, fmt.Errorf("send the sign-in page's form: %w", cleanURLError(err))
	}
	_ = res.Body.Close()
	end := res.Request.URL
	if end.Host != app.Host {
		return SignedIn{}, fmt.Errorf("the sign-in page did not send the browser back to the app: it answered %d at %s%s", res.StatusCode, end.Host, end.Path)
	}
	return SignedIn{Page: string(page), Status: res.StatusCode, Path: end.Path}, nil
}

var hiddenID = regexp.MustCompile(`<input[^>]*\bname="id"[^>]*\bvalue="([^"]+)"`)

// cleanURLError drops the address from a request error: on the way back to
// the app the address holds the authorization code.
func cleanURLError(err error) error {
	var e *url.Error
	if errors.As(err, &e) {
		return fmt.Errorf("%s: %w", strings.ToLower(e.Op), e.Err)
	}
	return err
}

var buttonTag = regexp.MustCompile(`<button\b[^>]*>`)

// HasProviderButton reports whether a sign-in page shows the button of a
// sign-in provider, named by its kind, such as google.
func HasProviderButton(page, kind string) bool {
	for _, tag := range buttonTag.FindAllString(page, -1) {
		if strings.Contains(tag, `name="preset"`) && strings.Contains(tag, `value="`+kind+`"`) {
			return true
		}
	}
	return false
}
