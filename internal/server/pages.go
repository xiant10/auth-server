package server

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
	qrcode "github.com/skip2/go-qrcode"
	"github.com/xiant10/t10-modkit/frame"

	"auth-server/internal/audit"
	"auth-server/internal/directory"
	"auth-server/internal/identity"
)

//go:embed pages.html
var pagesHTML string

//go:embed logo.png
var logoBytes []byte

var logoDataURL = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(logoBytes))

// pages is the English set, and pagesZH its copy for Chinese. A set's t function
// is fixed when it is built, so no template passes the language around.
var pages = template.Must(template.Must(template.New("pages").Funcs(template.FuncMap{
	"logo":     func() template.URL { return logoDataURL },
	"frameCSS": func() template.CSS { return template.CSS(frame.CSS) },
}).Funcs(translator(langEN)).Parse(pagesHTML)).Parse(frame.Templates))

var pagesZH = template.Must(pages.Clone()).Funcs(translator(langZH))

// defaultNext is the front door, which sends each person where they belong.
const (
	defaultNext = "/"
	accountPath = "/v1/account"
)

type pageData struct {
	Title, Error, Notice string
	Next, Invite, Token  string
	Nonce                string
	// Here is the address the language switch returns to. Empty hides the switch.
	Here       string
	Open       bool
	Codes      []string
	Account    identity.Account
	Enrollment identity.TOTPEnrollment
	// TOTPLink is marked safe because html/template blanks any otpauth: URL. The
	// OTP library builds it, and escapes the one user-supplied part.
	TOTPLink template.URL
	// TOTPImage is a data: URL, which html/template also blanks. It is this
	// service's own PNG.
	TOTPImage template.URL
	// ConsoleURL and OrgURL are where this person administers the platform and
	// their tenants, empty if they don't. Wide gives the account page room.
	ConsoleURL, OrgURL string
	Wide               bool
	// Choices are the tenant picker's rows.
	Choices []tenantChoice
	// SignInName keeps what was typed after a wrong password, and CodeTicket carries
	// a right password through to the authenticator step.
	SignInName, CodeTicket string
	// DisplayName keeps what was typed on the register page after an error.
	DisplayName string
	// SupportEmail is the address the sign-in page offers for help, empty for none.
	SupportEmail string
	// HasApps groups the front door by tenant, because someone has more than one
	// place in a tenant.
	HasApps bool
	// Places, Menu and Theme are the frame every t10 app draws, on the account page.
	// BackURL and BackLabel go back to the app it was opened from.
	Places []frame.Place
	Menu   frame.Menu
	Theme  string
	// Languages are the ones the account page offers; one means it's fixed.
	Languages          []string
	BackURL, BackLabel string
	SignIns            []identity.SignIn
	CurrentSignIn      string
	// StartApp is the person's own start choice, and StartApps the apps they can
	// pick from, across their tenants. No apps hides the choice.
	StartApp  string
	StartApps []startOption
}

// tenantChoice is one tenant on the picker. Href is this same sign-in, naming it.
type tenantChoice struct {
	Name, Role, Href string
	NeedsFactor      bool
	// InWorkbench is a workspace without the app being signed in to, so Href is its Workbench.
	InWorkbench bool
	Apps        []appChoice
}

// appChoice is a module on the front door, already in the viewer's language.
type appChoice struct {
	Name, Description, Href string
}

func setPageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	// form-action stays unset on purpose: browsers apply it to redirects after
	// a post, which would block the code flow's redirect to the client.
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'")
	// same-origin, not no-referrer: under no-referrer browsers send "Origin: null"
	// on form posts, which sameOrigin would refuse. Tokens in URLs still stay
	// out of cross-site requests.
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Content-Type-Options", "nosniff")
}

// render answers in the viewer's language. A signed-out page reached by GET offers
// the language switch, which returns to the same address. An answer to a post
// offers it only if it sets Here, because some of those show a secret just once.
// Signed in, a person's language is the account's, so no page offers the switch;
// and with one language there is nothing to switch.
func render(w http.ResponseWriter, r *http.Request, status int, name string, data pageData) {
	lang := requestLang(r)
	data.Title, data.Error, data.Notice = translate(lang, data.Title), translate(lang, data.Error), translate(lang, data.Notice)
	if data.Here == "" && r.Method == http.MethodGet {
		data.Here = r.URL.RequestURI()
	}
	if pl := languageOf(r); pl.signedIn || len(pl.offered) < 2 {
		data.Here = ""
	}
	execute(w, r, pagesFor(lang), status, name, data)
}

func execute(w http.ResponseWriter, r *http.Request, set *template.Template, status int, name string, data any) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	if err := set.ExecuteTemplate(w, name, data); err != nil {
		slog.ErrorContext(r.Context(), "render page", "page", name, "error", err)
	}
}

// sameOrigin requires an Origin header matching the public URL, so another site
// cannot post to these pages with the user's cookie.
func (s *Server) sameOrigin(r *http.Request) bool {
	return r.Header.Get("Origin") == s.PublicURL
}

// The __Host- prefix needs https, so a localhost dev server uses a plain name.
func (s *Server) cookieName() string {
	if s.secureCookies() {
		return "__Host-t10_session"
	}
	return "t10_session"
}

func (s *Server) secureCookies() bool {
	return strings.HasPrefix(s.PublicURL, "https://")
}

func (s *Server) setSessionCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName(), Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// browserPrincipal resolves the session cookie. A missing or dead cookie is
// not an error; it means the user is signed out.
func (s *Server) browserPrincipal(r *http.Request) (identity.Principal, bool, error) {
	cookie, err := r.Cookie(s.cookieName())
	if err != nil {
		return identity.Principal{}, false, nil
	}
	p, err := s.Identity.BrowserSession(r.Context(), cookie.Value)
	if errors.Is(err, identity.ErrInvalidToken) {
		return identity.Principal{}, false, nil
	}
	if err != nil {
		return identity.Principal{}, false, err
	}
	return p, true, nil
}

// safeNext keeps a post-sign-in redirect on this service's own pages, so a
// crafted link cannot send the user elsewhere.
func safeNext(next string) string {
	u, err := url.Parse(next)
	if err != nil || u.Scheme != "" || u.Host != "" || strings.ContainsAny(next, "\\\r\n") {
		return defaultNext
	}
	switch u.Path {
	case "/", "/v1/authorize", "/v1/join", accountPath, "/admin":
		return next
	}
	return defaultNext
}

// languageNext is safeNext plus the signed-out pages. Signing in can't lead to
// those, but choosing a language on one has to return to it.
func languageNext(next string) string {
	u, err := url.Parse(next)
	if err == nil && u.Scheme == "" && u.Host == "" && !strings.ContainsAny(next, "\\\r\n") {
		switch u.Path {
		case "/v1/signin", "/v1/register", "/v1/recover", "/v1/reset":
			return next
		}
	}
	return safeNext(next)
}

// handleLanguage is the switch on the signed-out pages. It changes only those pages
// in this browser: a person saves their language on the account page.
func (s *Server) handleLanguage(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if lang := r.PostFormValue("lang"); offeredLang(r, lang) {
		s.setLangCookie(w, lang)
	}
	http.Redirect(w, r, languageNext(r.PostFormValue("next")), http.StatusSeeOther)
}

// accountLanguage is the language the person chose on the account page, or "" if
// they haven't. This browser's pages show it from now on.
func (s *Server) accountLanguage(w http.ResponseWriter, r *http.Request, p identity.Principal) string {
	saved, err := s.Identity.GetPreferences(r.Context(), p.UserID)
	if err != nil {
		slog.Warn("language not read", "error", err)
		return ""
	}
	if saved.Language != "" {
		s.setLangCookie(w, saved.Language)
	}
	return saved.Language
}

func (s *Server) setLangCookie(w http.ResponseWriter, lang string) {
	http.SetCookie(w, &http.Cookie{
		Name: langCookie, Value: lang, Path: "/", MaxAge: langCookieAge,
		HttpOnly: true, Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// pickerChoices are the workspaces the picker offers. For a business app, those with
// the app come first, and the rest open in Workbench, where every member has a place,
// instead of in an app that would refuse them.
func (s *Server) pickerChoices(q url.Values, tenants []directory.UserTenant, mfa bool, app string, withApp []string) []tenantChoice {
	choices := tenantChoices(q, tenants, mfa)
	if app == "" || s.WorkbenchURL == "" {
		return choices
	}
	for i, t := range tenants {
		if !slices.Contains(withApp, t.ID) {
			choices[i].Href, choices[i].InWorkbench = s.tenantURL(t.ID), true
		}
	}
	slices.SortStableFunc(choices, func(a, b tenantChoice) int {
		switch {
		case a.InWorkbench == b.InWorkbench:
			return 0
		case b.InWorkbench:
			return -1
		}
		return 1
	})
	return choices
}

// appAt is the business app whose own address a redirect goes to, or "" for any other
// client. Apps are known from AUTH_APP_URLS, so no client is named here.
func (s *Server) appAt(redirectURI string) string {
	target, err := url.Parse(redirectURI)
	if err != nil {
		return ""
	}
	for _, id := range slices.Sorted(maps.Keys(s.AppURLs)) {
		if base, err := url.Parse(s.AppURLs[id]); err == nil && base.Scheme == target.Scheme && base.Host == target.Host {
			return id
		}
	}
	return ""
}

// tenantsWithApp are the tenants in which this person can use the app.
func (s *Server) tenantsWithApp(r *http.Request, user string, tenants []directory.UserTenant, app string) ([]string, error) {
	found := []string{}
	for _, t := range tenants {
		apps, err := s.appsIn(r, t.ID, user, t.Role == directory.RoleAdmin)
		if err != nil {
			return nil, err
		}
		if slices.ContainsFunc(apps, func(a homeApp) bool { return a.ID == app }) {
			found = append(found, t.ID)
		}
	}
	return found, nil
}

// onlyUsable is the one tenant with the app that this sign-in can open, if there's
// exactly one. One that asks for a second factor this sign-in lacks goes to the picker,
// which says so.
func onlyUsable(tenants []directory.UserTenant, withApp []string, mfa bool) string {
	if len(withApp) != 1 {
		return ""
	}
	for _, t := range tenants {
		if t.ID == withApp[0] && (mfa || !t.RequireMFA) {
			return t.ID
		}
	}
	return ""
}

func tenantChoices(q url.Values, tenants []directory.UserTenant, mfa bool) []tenantChoice {
	choices := make([]tenantChoice, 0, len(tenants))
	for _, t := range tenants {
		q.Set("tenant", t.ID)
		choices = append(choices, tenantChoice{Name: t.Name, Role: t.Role, Href: "/v1/authorize?" + q.Encode(), NeedsFactor: t.RequireMFA && !mfa})
	}
	return choices
}

// handleAuthorize starts the code flow. A bad client or redirect URI gets an
// error page, because redirecting would send it to an unvetted address.
func (s *Server) handleAuthorize(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	q := r.URL.Query()
	clientID, redirectURI := q.Get("client_id"), q.Get("redirect_uri")
	client, ok := s.Identity.Client(clientID)
	if !ok || !client.AllowsRedirect(redirectURI) {
		render(w, r, http.StatusBadRequest, "problem", pageData{Title: "Sign-in failed", Error: "Unknown client or redirect address."})
		return
	}
	redirect := func(params url.Values) {
		if state := q.Get("state"); state != "" {
			params.Set("state", state)
		}
		target, _ := url.Parse(redirectURI)
		target.RawQuery = params.Encode()
		http.Redirect(w, r, target.String(), http.StatusFound)
	}
	challenge := q.Get("code_challenge")
	if q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" || len(challenge) != 43 {
		redirect(url.Values{"error": {"invalid_request"}})
		return
	}

	p, ok, err := s.browserPrincipal(r)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	// The app's language shows on the sign-in page, if it's offered. It's dropped from
	// what comes back here, so a choice made on the sign-in page isn't overwritten.
	if asked := q.Get("ui_locales"); offeredLang(r, asked) {
		s.setLangCookie(w, asked)
	}
	q.Del("ui_locales")
	reason := q.Get("reason")
	q.Del("reason")
	lang := ""
	if ok {
		lang = s.accountLanguage(w, r, p)
		languageOf(r).chosen = lang
	}
	if !ok {
		target := url.Values{"next": {"/v1/authorize?" + q.Encode()}}
		if reason == "signedout" || reason == "ended" {
			target.Set("reason", reason)
		}
		http.Redirect(w, r, "/v1/signin?"+target.Encode(), http.StatusFound)
		return
	}
	tenant := ""
	if p.PartnerID != "" && client.Tenant != identity.TenantNone {
		// A partner signed this browser in to its own tenant: there's nothing to pick.
		tenant = p.PartnerTenant
	} else if client.Tenant == identity.TenantRequired {
		tenants, err := s.Directory.ListUserTenants(r.Context(), p.UserID)
		if err != nil {
			writeInternal(w, r, err)
			return
		}
		named := q.Get("tenant")
		// A sign-in for a business app prefers the workspaces where this person has it,
		// so opening the app never lands on a refusal when somewhere else would do.
		app := s.appAt(redirectURI)
		withApp := []string{}
		if app != "" && len(tenants) > 1 {
			if withApp, err = s.tenantsWithApp(r, p.UserID, tenants, app); err != nil {
				writeInternal(w, r, err)
				return
			}
		}
		hasApp := func(id string) bool { return app == "" || len(tenants) < 2 || slices.Contains(withApp, id) }
		// Someone with one tenant or none has nothing to pick, and redeeming the code
		// settles it. A tenant they don't belong to reads the same as naming none.
		if slices.ContainsFunc(tenants, func(t directory.UserTenant) bool { return t.ID == named }) {
			tenant = named
		} else if last := lastTenant(r, tenants, p.MFA); last != "" && hasApp(last) {
			tenant = last
		} else if only := onlyUsable(tenants, withApp, p.MFA); app != "" && only != "" {
			tenant = only
		} else if len(tenants) > 1 {
			render(w, r, http.StatusOK, "tenant_picker", pageData{Title: "Choose a workspace", Choices: s.pickerChoices(q, tenants, p.MFA, app, withApp)})
			return
		}
		if tenant != "" {
			s.rememberTenant(w, tenant)
		}
	}
	code, err := s.Identity.IssueCode(r.Context(), p.SessionID, clientID, redirectURI, challenge, tenant)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	params := url.Values{"code": {code}}
	// An app shows the language chosen on the account page. Without one it shows the
	// browser's, so a guess made here never reads as a choice.
	if lang != "" {
		params.Set("lang", lang)
	}
	redirect(params)
}

// lastTenantCookie is the workspace this browser last opened, so someone in several
// isn't asked again by each app. It holds only an ID, which counts only for a member.
const lastTenantCookie = "t10_tenant"

const lastTenantAge = 180 * 24 * 60 * 60

func (s *Server) rememberTenant(w http.ResponseWriter, tenant string) {
	http.SetCookie(w, &http.Cookie{
		Name: lastTenantCookie, Value: tenant, Path: "/", MaxAge: lastTenantAge,
		HttpOnly: true, Secure: s.secureCookies(), SameSite: http.SameSiteLaxMode,
	})
}

// lastTenant is the remembered workspace if it can still be used. One that needs a
// factor this person lacks goes to the picker, which explains that.
func lastTenant(r *http.Request, tenants []directory.UserTenant, mfa bool) string {
	c, err := r.Cookie(lastTenantCookie)
	if err != nil {
		return ""
	}
	for _, t := range tenants {
		if t.ID == c.Value && (mfa || !t.RequireMFA) {
			return t.ID
		}
	}
	return ""
}

// signInApp names the app a sign-in is for, read from the authorize request in next.
func (s *Server) signInApp(next string) string {
	u, err := url.Parse(next)
	if err != nil || u.Path != "/v1/authorize" {
		return ""
	}
	client, ok := s.Identity.Client(u.Query().Get("client_id"))
	if !ok {
		return ""
	}
	return client.Name
}

func (s *Server) handleSignInPage(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	notice := ""
	reason := r.URL.Query().Get("reason")
	switch reason {
	case "stepup":
		notice = "Sign in again to confirm it's you. Platform actions and partner sign-in setup need an authenticator code from the last 15 minutes."
	case "signedout":
		notice = "You've signed out of all t10 apps on this browser."
	case "ended":
		notice = "You've been signed out. Sign in to pick up where you left off."
	}
	next := safeNext(r.URL.Query().Get("next"))
	// Someone already signed in has nothing to do here, unless being asked again is the point.
	if reason != "stepup" {
		_, ok, err := s.browserPrincipal(r)
		if err != nil {
			writeInternal(w, r, err)
			return
		}
		if ok {
			http.Redirect(w, r, next, http.StatusSeeOther)
			return
		}
	}
	s.renderSignIn(w, r, http.StatusOK, next, "", notice, "")
}

// newNonce returns a value for a page's script-src.
func newNonce() string {
	nonce := make([]byte, 16)
	rand.Read(nonce) // Never fails; see crypto/rand.
	return base64.RawStdEncoding.EncodeToString(nonce)
}

// renderSignIn allows one script, by nonce, and images from data URIs: the
// sign-in page alone needs them, to show and poll a QR code.
func (s *Server) renderSignIn(w http.ResponseWriter, r *http.Request, status int, next, problem, notice, name string) {
	encoded := newNonce()
	w.Header().Set("Content-Security-Policy",
		"default-src 'none'; style-src 'unsafe-inline'; img-src data:; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'; script-src 'nonce-"+encoded+"'")
	render(w, r, status, "signin", pageData{
		Title: s.signInTitle(r, next), Next: next, Error: problem, Notice: notice, Nonce: encoded, SignInName: name, SupportEmail: s.SupportEmail,
		Here: "/v1/signin?next=" + url.QueryEscape(next),
	})
}

// signInTitle is translated here, because it holds a name the catalog can't list.
func (s *Server) signInTitle(r *http.Request, next string) string {
	lang := requestLang(r)
	if app := s.signInApp(next); app != "" {
		return translate(lang, "Sign in to %s", translate(lang, app))
	}
	return translate(lang, "Sign in")
}

func (s *Server) handleSignIn(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	next := safeNext(r.PostFormValue("next"))
	if ticket := r.PostFormValue("code_ticket"); ticket != "" {
		s.handleSignInCode(w, r, ticket, next)
		return
	}
	name := r.PostFormValue("name")
	userID, mfa, err := s.Identity.VerifyCredentials(r.Context(), name, r.PostFormValue("password"), r.PostFormValue("code"), s.clientIP(r))
	if errors.Is(err, identity.ErrMFARequired) {
		ticket, err := s.Identity.StartSignInCode(r.Context(), name)
		if err != nil {
			writeInternal(w, r, err)
			return
		}
		render(w, r, http.StatusOK, "signin_code", pageData{Title: "Enter your code", Next: next, CodeTicket: ticket})
		return
	}
	if msg, status := signInProblem(err); msg != "" {
		s.renderSignIn(w, r, status, next, msg, "", name)
		return
	}
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	if !s.startBrowserSession(w, r, userID, mfa) {
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// handleSignInCode is the second step, for an account with an authenticator.
func (s *Server) handleSignInCode(w http.ResponseWriter, r *http.Request, ticket, next string) {
	userID, err := s.Identity.FinishSignInCode(r.Context(), ticket, r.PostFormValue("code"), s.clientIP(r))
	if errors.Is(err, identity.ErrSignInCodeExpired) {
		s.renderSignIn(w, r, http.StatusUnauthorized, next, "That took too long. Enter your password again.", "", "")
		return
	}
	if errors.Is(err, identity.ErrInvalidCredentials) {
		render(w, r, http.StatusUnauthorized, "signin_code", pageData{Title: "Enter your code", Next: next, CodeTicket: ticket, Error: "That code didn't work. Try the newest one."})
		return
	}
	if msg, status := signInProblem(err); msg != "" {
		s.renderSignIn(w, r, status, next, msg, "", "")
		return
	}
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	if !s.startBrowserSession(w, r, userID, true) {
		return
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// signInProblem turns a credential error into page text and status.
func signInProblem(err error) (string, int) {
	switch {
	case errors.Is(err, identity.ErrInvalidCredentials):
		return "Wrong sign-in name or password.", http.StatusUnauthorized
	case errors.Is(err, identity.ErrRateLimited):
		return "Too many attempts. Try again later.", http.StatusTooManyRequests
	}
	return "", 0
}

func (s *Server) startBrowserSession(w http.ResponseWriter, r *http.Request, userID string, mfa bool) bool {
	cookie, err := s.Identity.CreateBrowserSession(r.Context(), userID, mfa)
	if err != nil {
		writeInternal(w, r, err)
		return false
	}
	s.setSessionCookie(w, cookie, int(browserCookieAge.Seconds()))
	return true
}

func (s *Server) handleSignOut(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	p, ok, err := s.browserPrincipal(r)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	if ok {
		if err := s.Identity.EndBrowser(r.Context(), p.UserID, p.SessionID); err != nil {
			writeInternal(w, r, err)
			return
		}
	}
	s.setSessionCookie(w, "", -1)
	http.Redirect(w, r, "/v1/signin?reason=signedout", http.StatusSeeOther)
}

// passwordsDiffer answers a form whose new password and its repeat differ.
const passwordsDiffer = "The two passwords don't match. Type them again."

// typedTwice reports whether a page's new password matches the copy typed
// under it, in field+"_again", so a typo doesn't become the password. The JSON
// routes take a password once.
func typedTwice(r *http.Request, field string) bool {
	return r.PostFormValue(field) == r.PostFormValue(field+"_again")
}

func (s *Server) handleRegisterPage(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	q := r.URL.Query()
	invite := q.Get("invite")
	render(w, r, http.StatusOK, "register", pageData{
		Title: "Create account", Next: safeNext(q.Get("next")), Invite: invite, Open: invite != "" || s.DevMode,
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	ctx := r.Context()
	invite, next := r.PostFormValue("invite"), safeNext(r.PostFormValue("next"))
	data := pageData{Title: "Create account", Next: next, Invite: invite, Open: true,
		SignInName: r.PostFormValue("name"), DisplayName: r.PostFormValue("display_name")}
	fail := func(status int, msg string) {
		data.Error = msg
		render(w, r, status, "register", data)
	}
	if invite == "" && !s.DevMode {
		data.Open = false
		render(w, r, http.StatusForbidden, "register", data)
		return
	}
	if !typedTwice(r, "password") {
		fail(http.StatusBadRequest, passwordsDiffer)
		return
	}
	if err := s.Identity.AllowRegistration(ctx, s.clientIP(r)); errors.Is(err, identity.ErrRateLimited) {
		fail(http.StatusTooManyRequests, "Too many attempts. Try again later.")
		return
	} else if err != nil {
		writeInternal(w, r, err)
		return
	}

	userID, codes, err := s.registerAccount(ctx, r.PostFormValue("name"), r.PostFormValue("display_name"), r.PostFormValue("password"), invite)
	switch {
	case err == nil:
	case errors.Is(err, identity.ErrInvalidName):
		fail(http.StatusBadRequest, "That is not a valid username, phone number or email.")
		return
	case errors.Is(err, identity.ErrInvalidDisplayName):
		fail(http.StatusBadRequest, "Use a name of 100 characters or fewer.")
		return
	case errors.Is(err, identity.ErrWeakPassword):
		fail(http.StatusBadRequest, "Use a longer, less common password of at least 10 characters.")
		return
	case errors.Is(err, identity.ErrNameTaken):
		fail(http.StatusConflict, "That sign-in name is taken.")
		return
	case errors.Is(err, directory.ErrInvitationInvalid):
		fail(http.StatusBadRequest, "This invitation is invalid, used or expired.")
		return
	default:
		writeInternal(w, r, err)
		return
	}
	if !s.startBrowserSession(w, r, userID, false) {
		return
	}
	render(w, r, http.StatusOK, "codes", pageData{Title: "Recovery codes", Codes: codes, Next: next})
}

// registerAccount creates a user with recovery codes and their first tenant, for
// both the web page and the mobile API. An invitation joins that tenant; any
// other new user gets a tenant of their own and runs it, so every active user
// has a membership.
func (s *Server) registerAccount(ctx context.Context, name, displayName, password, invite string) (string, []string, error) {
	var userID string
	var codes []string
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var err error
		userID, err = s.Identity.CreateUser(ctx, tx, "self", identity.NewUser{Name: name, Password: password, DisplayName: displayName})
		if err != nil {
			return err
		}
		if codes, err = s.Identity.IssueRecoveryCodes(ctx, tx, userID); err != nil {
			return err
		}
		actor := audit.ActorUser(userID)
		if invite != "" {
			_, err = s.Directory.AcceptInvitation(ctx, tx, actor, invite, userID)
			return err
		}
		tenant, err := s.Directory.CreateTenant(ctx, tx, actor, "", name)
		if err != nil {
			return err
		}
		_, err = s.Directory.AddMember(ctx, tx, actor, tenant.ID, userID, directory.RoleAdmin)
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return userID, codes, nil
}

func (s *Server) handleRecoverPage(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	render(w, r, http.StatusOK, "recover", pageData{Title: "Recover account"})
}

func (s *Server) handleRecover(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if !typedTwice(r, "new_password") {
		render(w, r, http.StatusBadRequest, "recover", pageData{Title: "Recover account", Error: passwordsDiffer})
		return
	}
	err := s.Identity.Recover(r.Context(), identity.Recovery{
		Name: r.PostFormValue("name"), Code: r.PostFormValue("recovery_code"), SecondCode: r.PostFormValue("second_code"),
		TOTP: r.PostFormValue("code"), NewPassword: r.PostFormValue("new_password"), IP: s.clientIP(r),
	})
	data := pageData{Title: "Recover account"}
	switch {
	case err == nil:
		render(w, r, http.StatusOK, "done", pageData{Title: "Password changed", Notice: "You are signed out everywhere."})
	case errors.Is(err, identity.ErrWeakPassword):
		data.Error = "Use a longer, less common password of at least 10 characters."
		render(w, r, http.StatusBadRequest, "recover", data)
	case errors.Is(err, identity.ErrInvalidCredentials):
		data.Error = "Those details did not match. An account with an authenticator needs its code or a second recovery code."
		render(w, r, http.StatusUnauthorized, "recover", data)
	case errors.Is(err, identity.ErrRateLimited):
		data.Error = "Too many attempts. Try again later."
		render(w, r, http.StatusTooManyRequests, "recover", data)
	default:
		writeInternal(w, r, err)
	}
}

func (s *Server) handleResetPage(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	render(w, r, http.StatusOK, "reset", pageData{Title: "Set a new password", Token: r.URL.Query().Get("token")})
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	token := r.PostFormValue("token")
	if !typedTwice(r, "new_password") {
		render(w, r, http.StatusBadRequest, "reset", pageData{Title: "Set a new password", Token: token, Error: passwordsDiffer})
		return
	}
	err := s.Identity.ResetPassword(r.Context(), token, r.PostFormValue("new_password"))
	data := pageData{Title: "Set a new password", Token: token}
	switch {
	case err == nil:
		render(w, r, http.StatusOK, "done", pageData{Title: "Password changed", Notice: "You are signed out everywhere."})
	case errors.Is(err, identity.ErrWeakPassword):
		data.Error = "Use a longer, less common password of at least 10 characters."
		render(w, r, http.StatusBadRequest, "reset", data)
	case errors.Is(err, identity.ErrInvalidCredentials):
		data.Error = "This link is invalid, used or expired."
		render(w, r, http.StatusBadRequest, "reset", data)
	default:
		writeInternal(w, r, err)
	}
}

func (s *Server) handleJoinPage(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	render(w, r, http.StatusOK, "join", pageData{Title: "Join tenant", Invite: r.URL.Query().Get("invite")})
}

func (s *Server) handleJoin(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	ctx := r.Context()
	invite := r.PostFormValue("invite")
	var joined directory.Member
	err := pgx.BeginFunc(ctx, s.Pool, func(tx pgx.Tx) error {
		var err error
		joined, err = s.Directory.AcceptInvitation(ctx, tx, audit.ActorUser(p.UserID), invite, p.UserID)
		return err
	})
	data := pageData{Title: "Join tenant", Invite: invite}
	switch {
	case err == nil:
		next := defaultNext
		if s.WorkbenchURL != "" {
			next = s.startURL(r, p, joined.TenantID)
		}
		http.Redirect(w, r, next, http.StatusSeeOther)
	case errors.Is(err, directory.ErrExists):
		data.Error = "You are already a member of this tenant."
		render(w, r, http.StatusConflict, "join", data)
	case errors.Is(err, directory.ErrInvitationInvalid):
		data.Error = "This invitation is invalid, used or expired."
		render(w, r, http.StatusBadRequest, "join", data)
	default:
		writeInternal(w, r, err)
	}
}

func (s *Server) renderAccount(w http.ResponseWriter, r *http.Request, p identity.Principal, status int, data pageData) {
	account, err := s.Identity.GetAccount(r.Context(), p.UserID)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	found, err := s.homesOf(r, p)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	signIns, err := s.Identity.BrowserSignIns(r.Context(), p.UserID)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	name := account.DisplayName
	if name == "" && len(account.Names) > 0 {
		name = account.Names[0].Value
	}
	s.framed(r, p, found, name, &data)
	data.SignIns, data.CurrentSignIn = signIns, p.SessionID
	data.Title, data.Account, data.Wide, data.Here = "Your account", account, true, accountPath
	data.Languages = languageOf(r).offered
	data.StartApps = startOptions(found, requestLang(r))
	if data.StartApp, err = s.Identity.StartApp(r.Context(), p.UserID); err != nil {
		writeInternal(w, r, err)
		return
	}
	render(w, r, status, "account", data)
}

// renderTOTP allows images from data URIs, which this page alone of the account
// pages needs, for the QR code.
func (s *Server) renderTOTP(w http.ResponseWriter, r *http.Request, enrollment identity.TOTPEnrollment) {
	png, err := qrcode.Encode(enrollment.URL, qrcode.Medium, 440)
	if err != nil {
		writeInternal(w, r, err)
		return
	}
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; frame-ancestors 'none'")
	render(w, r, http.StatusOK, "totp", pageData{
		Title: "Set up authenticator", Enrollment: enrollment, TOTPLink: template.URL(enrollment.URL),
		TOTPImage: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)),
	})
}

func (s *Server) handleAccountPage(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	s.rememberBack(w, r)
	s.renderAccount(w, r, p, http.StatusOK, pageData{})
}

// handleAccount applies one change. Every credential change needs the current
// password and any enrolled factor, which the identity methods check.
func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	ctx := r.Context()
	reauth := identity.Reauth{Password: r.PostFormValue("password"), Code: r.PostFormValue("code")}
	var err error
	notice := ""
	switch r.PostFormValue("action") {
	case "display_name":
		err = s.Identity.SetDisplayName(ctx, p.UserID, r.PostFormValue("display_name"))
		notice = "Name saved."
	case "language":
		lang := r.PostFormValue("lang")
		err = identity.ErrInvalidPreference
		if lang == "" {
			break
		}
		if _, err = s.Identity.SetPreferences(ctx, p.UserID, identity.Preferences{Language: lang}); err == nil {
			// The page that answers shows it at once, and so do this browser's signed-out pages.
			s.setLangCookie(w, lang)
			languageOf(r).chosen = lang
		}
		notice = "Language saved."
	case "theme":
		err = identity.ErrInvalidPreference
		if theme := r.PostFormValue("theme"); theme != "" {
			_, err = s.Identity.SetPreferences(ctx, p.UserID, identity.Preferences{Theme: theme})
		}
		notice = "Theme saved."
	case "start_app":
		err = identity.ErrInvalidPreference
		if app := r.PostFormValue("start_app"); s.validStartApp(app) {
			err = s.Identity.SetStartApp(ctx, p.UserID, app)
		}
		notice = "Saved. You start there next time you sign in."
	case "signin_end":
		// Another browser of this person's. This one signs out with Sign out.
		if id := r.PostFormValue("signin"); id != p.SessionID {
			err = s.Identity.EndBrowser(ctx, p.UserID, id)
		}
		notice = "That browser is signed out."
	case "password":
		if !typedTwice(r, "new_password") {
			s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: passwordsDiffer})
			return
		}
		err = s.Identity.ChangePassword(ctx, p.UserID, p.SessionID, r.PostFormValue("new_password"), reauth)
		notice = "Password changed. Your other sessions have ended."
	case "name_add":
		err = s.Identity.AddName(ctx, p.UserID, r.PostFormValue("name"), reauth)
		notice = "Name added."
	case "name_remove":
		var kind, value string
		if kind, value, err = s.Identity.Normalize(r.PostFormValue("name")); err == nil {
			err = s.Identity.RemoveName(ctx, p.UserID, kind, value, reauth)
		}
		notice = "Name removed."
	case "totp_start":
		var account identity.Account
		var enrollment identity.TOTPEnrollment
		if account, err = s.Identity.GetAccount(ctx, p.UserID); err == nil {
			enrollment, err = s.Identity.StartTOTP(ctx, p.UserID, account.Label(), reauth)
		}
		if err == nil {
			s.renderTOTP(w, r, enrollment)
			return
		}
	case "totp_confirm":
		err = s.Identity.ConfirmTOTP(ctx, p.UserID, p.SessionID, reauth.Code)
		notice = "Authenticator on. Your other sessions have ended."
	case "totp_disable":
		err = s.Identity.DisableTOTP(ctx, p.UserID, reauth)
		notice = "Authenticator off."
	case "codes":
		var codes []string
		if codes, err = s.Identity.RegenerateRecoveryCodes(ctx, p.UserID, reauth); err == nil {
			render(w, r, http.StatusOK, "codes", pageData{Title: "Recovery codes", Codes: codes, Next: accountPath})
			return
		}
	case "device_revoke":
		// Doing this with a password is the lost-phone path.
		err = s.Identity.RevokeDevice(ctx, p.UserID, r.PostFormValue("device_id"), reauth)
		notice = "Device removed."
	case "signout_all":
		if err = s.Identity.SignOutEverywhere(ctx, p.UserID); err == nil {
			s.setSessionCookie(w, "", -1)
			http.Redirect(w, r, "/v1/signin", http.StatusSeeOther)
			return
		}
	default:
		s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: "Unknown action."})
		return
	}

	switch {
	case err == nil:
		s.renderAccount(w, r, p, http.StatusOK, pageData{Notice: notice})
	case errors.Is(err, identity.ErrInvalidCredentials), errors.Is(err, identity.ErrMFARequired):
		s.renderAccount(w, r, p, http.StatusUnauthorized, pageData{Error: "Wrong password or code."})
	case errors.Is(err, identity.ErrWeakPassword):
		s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: "Use a longer, less common password of at least 10 characters."})
	case errors.Is(err, identity.ErrInvalidName):
		s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: "That is not a valid username, phone number or email."})
	case errors.Is(err, identity.ErrInvalidDisplayName):
		s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: "Use a name of 100 characters or fewer."})
	case errors.Is(err, identity.ErrNameTaken):
		s.renderAccount(w, r, p, http.StatusConflict, pageData{Error: "That sign-in name is taken."})
	case errors.Is(err, identity.ErrLastName):
		s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: "Keep at least one sign-in name."})
	case errors.Is(err, identity.ErrDeviceRevoked):
		s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: "That device is already removed."})
	case errors.Is(err, identity.ErrInvalidPreference), errors.Is(err, identity.ErrLanguageNotOffered):
		s.renderAccount(w, r, p, http.StatusBadRequest, pageData{Error: "That choice isn't available."})
	case errors.Is(err, identity.ErrMFAMandatory):
		s.renderAccount(w, r, p, http.StatusForbidden, pageData{Error: "Your role or tenant requires an authenticator."})
	default:
		writeInternal(w, r, err)
	}
}
