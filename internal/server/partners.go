package server

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"auth-server/internal/audit"
	"auth-server/internal/directory"
	"auth-server/internal/identity"
	"auth-server/internal/partners"
)

// browserCookieAge is how long a browser keeps its sign-in cookie.
const browserCookieAge = 7 * 24 * time.Hour

// grantTypePartner hands a partner's proof to /v1/token from its backend.
const grantTypePartner = "urn:t10:params:oauth:grant-type:partner"

// partnerDirectory is what partner sign-in needs from the directory.
type partnerDirectory struct{ d *directory.Service }

func (p partnerDirectory) Join(ctx context.Context, tx pgx.Tx, actor, tenantID, userID, role string) error {
	return p.d.Join(ctx, tx, actor, tenantID, userID, role)
}

func (p partnerDirectory) AcceptPartnerInvitation(ctx context.Context, tx pgx.Tx, actor, token, partnerID, userID string) error {
	return p.d.AcceptPartnerInvitation(ctx, tx, actor, token, partnerID, userID)
}

// partnersOff answers 404 when this deployment has partner sign-in off.
func (s *Server) partnersOff(w http.ResponseWriter) bool {
	if s.Partners == nil {
		writeError(w, http.StatusNotFound, "not_found", "partner sign-in is off")
		return true
	}
	return false
}

// handlePartnerAdapters lists the adapters and what each needs, so a form can
// be drawn from it.
func (s *Server) handlePartnerAdapters(w http.ResponseWriter, _ *http.Request, _ identity.Principal) {
	if s.partnersOff(w) {
		return
	}
	registry := s.Partners.Registry()
	out := []map[string]any{}
	for _, kind := range registry.Kinds() {
		a, _ := registry.Lookup(kind)
		out = append(out, map[string]any{
			"kind": kind, "labels": a.Labels(), "settings": a.Settings(), "default_claims": a.DefaultClaims(),
			"browser_proof": proofPlaceName(a.BrowserProof()),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"adapters": out})
}

func proofPlaceName(p partners.ProofPlace) string {
	switch p {
	case partners.ProofPostOnly:
		return "post"
	case partners.ProofGetOrPost:
		return "get_or_post"
	}
	return "start"
}

// partnerView is a partner as the admin API answers it: no secret, plus where
// the partner sends people.
func (s *Server) partnerView(p partners.Partner) map[string]any {
	base := strings.TrimRight(s.PublicURL, "/") + "/v1/partners/" + p.ID
	return map[string]any{
		"id": p.ID, "tenant_id": p.TenantID, "name": p.Name, "adapter": p.Adapter, "settings": p.Settings,
		"secrets": p.Secrets, "claim_map": p.ClaimMap, "new_users": p.NewUsers, "allow": p.Allow,
		"vouches_mfa": p.VouchesMFA, "status": p.Status, "created_at": p.CreatedAt, "updated_at": p.UpdatedAt,
		"launch_url": base + "/launch", "callback_url": base + "/callback",
	}
}

// partnerAdminVerified holds a partner write to t10's own second factor from the
// last 15 minutes: a partner can make members, so setting one up is as strong as
// turning MFA off. A factor a partner vouched for never counts.
func (s *Server) partnerAdminVerified(w http.ResponseWriter, p identity.Principal) bool {
	if p.MFARecent || s.WaivePlatformMFA {
		return true
	}
	writeError(w, http.StatusConflict, "mfa_needed", "confirm with your second factor, then try again")
	return false
}

func writePartnerAdminError(w http.ResponseWriter, r *http.Request, err error) {
	var setting *partners.SettingError
	switch {
	case errors.As(err, &setting):
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error": "invalid_request", "error_description": setting.Why, "setting": setting.Setting,
		})
	case errors.Is(err, partners.ErrNotFound), errors.Is(err, directory.ErrNotFound):
		writeError(w, http.StatusNotFound, "not_found", "no such partner or link")
	case errors.Is(err, partners.ErrConflict):
		writeError(w, http.StatusConflict, "conflict", "another partner has that audience, or that subject or member is already linked")
	case errors.Is(err, partners.ErrNotMember):
		writeError(w, http.StatusBadRequest, "invalid_request", "that person isn't a member of this tenant")
	default:
		writeInternal(w, r, err)
	}
}

func (s *Server) handleListPartners(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if s.partnersOff(w) {
		return
	}
	list, err := s.Partners.List(r.Context(), r.PathValue("id"))
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	out := make([]map[string]any, len(list))
	for i, p := range list {
		out[i] = s.partnerView(p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"partners": out})
}

func (s *Server) handleGetPartner(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if s.partnersOff(w) {
		return
	}
	p, err := s.Partners.Get(r.Context(), r.PathValue("id"), r.PathValue("pid"))
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.partnerView(p))
}

func (s *Server) handleCreatePartner(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	if s.partnersOff(w) || !s.partnerAdminVerified(w, p) {
		return
	}
	var in partners.Input
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed request")
		return
	}
	if err := s.checkPartnerURLs(r, in); err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	created, err := s.Partners.Create(r.Context(), audit.ActorUser(p.UserID), r.PathValue("id"), in)
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, s.partnerView(created))
}

func (s *Server) handleUpdatePartner(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	if s.partnersOff(w) || !s.partnerAdminVerified(w, p) {
		return
	}
	var in partners.Input
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_request", "malformed request")
		return
	}
	if err := s.checkPartnerURLs(r, in); err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	updated, err := s.Partners.Update(r.Context(), audit.ActorUser(p.UserID), r.PathValue("id"), r.PathValue("pid"), in)
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, s.partnerView(updated))
}

// checkPartnerURLs refuses any url setting the guarded client wouldn't call,
// such as one on the internal network.
func (s *Server) checkPartnerURLs(r *http.Request, in partners.Input) error {
	adapter, ok := s.Partners.Registry().Lookup(in.Adapter)
	if !ok && in.Adapter == "" {
		if existing, err := s.Partners.Get(r.Context(), r.PathValue("id"), r.PathValue("pid")); err == nil {
			adapter, ok = s.Partners.Registry().Lookup(existing.Adapter)
		}
	}
	if !ok {
		return nil
	}
	for _, st := range adapter.Settings() {
		if v := in.Settings[st.Name]; st.Type == "url" && v != "" {
			if err := s.PartnerClient.CheckURL(r.Context(), "settings."+st.Name, v); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Server) handleCheckPartner(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if s.partnersOff(w) {
		return
	}
	p, err := s.Partners.Open(r.Context(), r.PathValue("id"), r.PathValue("pid"))
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	adapter, ok := s.Partners.Registry().Lookup(p.Adapter)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid_request", "this partner's adapter isn't offered here")
		return
	}
	found, err := adapter.Check(r.Context(), p)
	var setting *partners.SettingError
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "found": found})
	case errors.As(err, &setting):
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "setting": setting.Setting, "problem": setting.Why})
	case errors.Is(err, partners.ErrUnavailable):
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "problem": "the partner can't be reached"})
	default:
		writeInternal(w, r, err)
	}
}

func (s *Server) handleListPartnerLinks(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if s.partnersOff(w) {
		return
	}
	links, err := s.Partners.Links(r.Context(), r.PathValue("id"), r.PathValue("pid"))
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"links": links})
}

func (s *Server) handleAddPartnerLink(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	if s.partnersOff(w) || !s.partnerAdminVerified(w, p) {
		return
	}
	var req struct {
		Subject string `json:"subject"`
		UserID  string `json:"user_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.UserID == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "subject and user_id are required")
		return
	}
	link, err := s.Partners.AddLink(r.Context(), audit.ActorUser(p.UserID), r.PathValue("id"), r.PathValue("pid"), req.Subject, req.UserID)
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, link)
}

func (s *Server) handleRemovePartnerLink(w http.ResponseWriter, r *http.Request, p identity.Principal) {
	if s.partnersOff(w) || !s.partnerAdminVerified(w, p) {
		return
	}
	err := s.Partners.RemoveLink(r.Context(), audit.ActorUser(p.UserID), r.PathValue("id"), r.PathValue("pid"), r.PathValue("subject"))
	if err != nil {
		writePartnerAdminError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// signInPartner loads a partner for a hand-over, refusing (and auditing) one
// that's disabled or unknown.
func (s *Server) signInPartner(r *http.Request, pid string) (partners.Partner, partners.Adapter, error) {
	p, err := s.Partners.ForSignIn(r.Context(), s.Pool, pid)
	if err != nil {
		s.Identity.DenyPartner(r.Context(), partners.Partner{ID: pid, TenantID: p.TenantID}, err)
		return partners.Partner{}, nil, err
	}
	adapter, ok := s.Partners.Registry().Lookup(p.Adapter)
	if !ok {
		err := partners.Unavailable("adapter not offered: " + p.Adapter)
		s.Identity.DenyPartner(r.Context(), p, err)
		return partners.Partner{}, nil, err
	}
	return p, adapter, nil
}

// handlePartnerToken is the backend's hand-over: a proof for tokens.
func (s *Server) handlePartnerToken(w http.ResponseWriter, r *http.Request, req tokenRequest) {
	if s.Partners == nil {
		writeError(w, http.StatusBadRequest, "unsupported_grant_type", "grant type not supported")
		return
	}
	if req.PartnerID == "" || req.Proof == "" {
		writeError(w, http.StatusBadRequest, "invalid_request", "partner_id and proof are required")
		return
	}
	p, adapter, err := s.signInPartner(r, req.PartnerID)
	if err != nil {
		writePartnerSignInError(w, r, err)
		return
	}
	verified, err := adapter.Verify(r.Context(), p, partners.Proof{Raw: req.Proof, Backend: true})
	if err != nil {
		s.Identity.DenyPartner(r.Context(), p, err)
		writePartnerSignInError(w, r, err)
		return
	}
	result, err := s.Identity.PartnerSignIn(r.Context(), partnerDirectory{s.Directory}, adapter, identity.PartnerArrival{
		Partner: p, Verified: verified, IP: s.clientIP(r),
	})
	if err != nil {
		writePartnerSignInError(w, r, err)
		return
	}
	writeTokens(w, r, result.Tokens, nil)
}

// writePartnerSignInError answers only the class of a refusal; the audit has the reason.
func writePartnerSignInError(w http.ResponseWriter, r *http.Request, err error) {
	status, code, text := partnerSignInProblem(err)
	if status == 0 {
		writeInternal(w, r, err)
		return
	}
	writeError(w, status, code, text)
}

func partnerSignInProblem(err error) (int, string, string) {
	switch {
	case errors.Is(err, partners.ErrRefused):
		return http.StatusBadRequest, "invalid_grant", "the partner's proof was refused"
	case errors.Is(err, partners.ErrUnavailable):
		return http.StatusServiceUnavailable, "partner_unavailable", "the partner can't be reached; try again"
	case errors.Is(err, identity.ErrNotLinked):
		return http.StatusForbidden, "not_linked", "this person has no account here yet"
	case errors.Is(err, identity.ErrMFARequired):
		return http.StatusForbidden, "mfa_required", "this workspace requires a second factor"
	case errors.Is(err, identity.ErrPartnerMember), errors.Is(err, directory.ErrInvitationInvalid):
		return http.StatusForbidden, "forbidden", "no active membership in that workspace"
	case errors.Is(err, identity.ErrRateLimited):
		return http.StatusTooManyRequests, "rate_limited", "too many sign-ins; try again shortly"
	}
	return 0, "", ""
}

// handlePartnerLaunch is a browser arriving from a partner. An adapter that
// starts at the partner is sent there; any other reads its proof from the
// request: bearer tokens only from a POST form, so they never sit in a URL.
func (s *Server) handlePartnerLaunch(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if s.partnersOff(w) {
		return
	}
	setPageHeaders(w)
	r = withPageLanguage(r, &pageLanguage{offered: s.Identity.Languages()})
	values := r.URL.Query()
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			s.partnerProblem(w, r, http.StatusBadRequest, "The sign-in from the partner was malformed.")
			return
		}
		values = r.PostForm
	}
	returnTo, ok := s.partnerReturn(values.Get("return_to"), values.Get("target_link_uri"))
	if !ok {
		s.partnerProblem(w, r, http.StatusBadRequest, "That return address isn't one of this service's apps.")
		return
	}
	p, adapter, err := s.signInPartner(r, r.PathValue("pid"))
	if err != nil {
		s.partnerFailed(w, r, err)
		return
	}
	switch place := adapter.BrowserProof(); {
	case place == partners.ProofStart:
		s.startAtPartner(w, r, p, adapter, values, returnTo)
		return
	case place == partners.ProofPostOnly && r.Method != http.MethodPost:
		w.Header().Set("Allow", http.MethodPost)
		s.partnerProblem(w, r, http.StatusMethodNotAllowed, "This partner must send you here with a form, not a link.")
		return
	}
	verified, err := adapter.Verify(r.Context(), p, partners.Proof{Values: values})
	if err != nil {
		s.Identity.DenyPartner(r.Context(), p, err)
		s.partnerFailed(w, r, err)
		return
	}
	s.finishPartnerBrowser(w, r, p, adapter, verified, returnTo, values.Get("invite"))
}

// startAtPartner sends the browser to the partner, holding what the callback needs.
func (s *Server) startAtPartner(w http.ResponseWriter, r *http.Request, p partners.Partner, adapter partners.Adapter, values url.Values, returnTo string) {
	starter, ok := adapter.(partners.Starter)
	if !ok {
		s.partnerFailed(w, r, partners.Unavailable("adapter has no start"))
		return
	}
	if iss := values.Get("iss"); iss != "" && iss != strings.TrimSpace(p.Settings["issuer"]) {
		s.partnerProblem(w, r, http.StatusBadRequest, "That sign-in names another issuer.")
		return
	}
	state := randomToken()
	pending := partners.Pending{ReturnTo: returnTo, Invite: values.Get("invite")}
	target, err := starter.Start(r.Context(), p, partners.StartRequest{
		Callback: s.partnerCallback(p.ID), State: state, Hint: values.Get("login_hint"),
	}, &pending)
	if err != nil {
		s.Identity.DenyPartner(r.Context(), p, err)
		s.partnerFailed(w, r, err)
		return
	}
	if err := s.Partners.SavePending(r.Context(), state, p.ID, pending); err != nil {
		writeInternal(w, r, err)
		return
	}
	// The state is also kept in this browser, so a callback carrying someone
	// else's code and state can't sign this browser in as them.
	http.SetCookie(w, &http.Cookie{
		Name: partnerStateCookie, Value: state, Path: partnerCallbackPath(p.ID), MaxAge: 600,
		HttpOnly: true, Secure: strings.HasPrefix(s.PublicURL, "https://"), SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, target, http.StatusFound)
}

// partnerStateCookie holds a Start's state in the browser until its callback.
const partnerStateCookie = "t10_partner_state"

func partnerCallbackPath(pid string) string { return "/v1/partners/" + pid + "/callback" }

func (s *Server) partnerCallback(pid string) string {
	return strings.TrimRight(s.PublicURL, "/") + partnerCallbackPath(pid)
}

// handlePartnerCallback is a browser coming back from a partner it was sent to.
func (s *Server) handlePartnerCallback(w http.ResponseWriter, r *http.Request, _ identity.Principal) {
	if s.partnersOff(w) {
		return
	}
	setPageHeaders(w)
	r = withPageLanguage(r, &pageLanguage{offered: s.Identity.Languages()})
	p, adapter, err := s.signInPartner(r, r.PathValue("pid"))
	if err != nil {
		s.partnerFailed(w, r, err)
		return
	}
	if _, ok := adapter.(partners.Starter); !ok {
		writeError(w, http.StatusNotFound, "not_found", "this partner doesn't call back")
		return
	}
	q := r.URL.Query()
	http.SetCookie(w, &http.Cookie{Name: partnerStateCookie, Path: partnerCallbackPath(p.ID), MaxAge: -1})
	if c, err := r.Cookie(partnerStateCookie); err != nil || q.Get("state") == "" ||
		subtle.ConstantTimeCompare([]byte(c.Value), []byte(q.Get("state"))) != 1 {
		s.Identity.DenyPartner(r.Context(), p, partners.Refuse(partners.ReasonMalformed))
		s.partnerProblem(w, r, http.StatusBadRequest, "This sign-in didn't start in this browser. Start again from the partner's app.")
		return
	}
	pending, err := s.Partners.TakePending(r.Context(), q.Get("state"), p.ID)
	if err != nil {
		s.Identity.DenyPartner(r.Context(), p, err)
		s.partnerFailed(w, r, err)
		return
	}
	if q.Get("error") != "" {
		s.Identity.DenyPartner(r.Context(), p, partners.Refuse(partners.ReasonRejected))
		s.partnerProblem(w, r, http.StatusForbidden, "The partner declined the sign-in.")
		return
	}
	verified, err := adapter.Verify(r.Context(), p, partners.Proof{Values: q, Pending: &pending, Callback: s.partnerCallback(p.ID)})
	if err != nil {
		s.Identity.DenyPartner(r.Context(), p, err)
		s.partnerFailed(w, r, err)
		return
	}
	s.finishPartnerBrowser(w, r, p, adapter, verified, pending.ReturnTo, pending.Invite)
}

// finishPartnerBrowser runs the core, signs the browser in and sends it on.
// Someone else signed in on this browser is signed out first.
func (s *Server) finishPartnerBrowser(w http.ResponseWriter, r *http.Request, p partners.Partner, adapter partners.Adapter, verified partners.Verified, returnTo, invite string) {
	result, err := s.Identity.PartnerSignIn(r.Context(), partnerDirectory{s.Directory}, adapter, identity.PartnerArrival{
		Partner: p, Verified: verified, Invite: invite, Browser: true, IP: s.clientIP(r),
	})
	if err != nil {
		s.partnerFailed(w, r, err)
		return
	}
	if previous, ok, err := s.browserPrincipal(r); err == nil && ok && previous.UserID != result.UserID {
		if err := s.Identity.EndBrowser(r.Context(), previous.UserID, previous.SessionID); err != nil {
			writeInternal(w, r, err)
			return
		}
	}
	s.setSessionCookie(w, result.Cookie, int(browserCookieAge.Seconds()))
	s.rememberTenant(w, result.TenantID)
	http.Redirect(w, r, returnTo, http.StatusSeeOther)
}

func (s *Server) partnerFailed(w http.ResponseWriter, r *http.Request, err error) {
	status, code, _ := partnerSignInProblem(err)
	text := map[string]string{
		"invalid_grant":       "The partner's sign-in couldn't be accepted. Go back to the partner and try again.",
		"partner_unavailable": "The partner can't be reached right now. Try again shortly.",
		"not_linked":          "You don't have an account in this workspace yet. Ask its admin to add you.",
		"mfa_required":        "This workspace requires a second factor that the partner didn't confirm.",
		"forbidden":           "You're not an active member of this workspace.",
		"rate_limited":        "Too many sign-ins. Try again shortly.",
	}[code]
	if status == 0 {
		writeInternal(w, r, err)
		return
	}
	s.partnerProblem(w, r, status, text)
}

func (s *Server) partnerProblem(w http.ResponseWriter, r *http.Request, status int, text string) {
	render(w, r, status, "problem", pageData{Title: "Sign-in failed", Error: text})
}

// partnerReturn is where a partner's browser may land: one of this
// deployment's own apps, by the origin of a client's redirect address or a
// configured app URL. With none asked for, Workbench.
func (s *Server) partnerReturn(candidates ...string) (string, bool) {
	asked := ""
	for _, c := range candidates {
		if c != "" {
			asked = c
			break
		}
	}
	if asked == "" {
		if s.WorkbenchURL != "" {
			return s.WorkbenchURL + "/", true
		}
		return "/", true
	}
	u, err := url.Parse(asked)
	if err != nil || u.User != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return "", false
	}
	origin := u.Scheme + "://" + u.Host
	for _, allowed := range s.appOrigins() {
		if origin == allowed {
			return u.String(), true
		}
	}
	return "", false
}

func (s *Server) appOrigins() []string {
	var out []string
	add := func(raw string) {
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			out = append(out, u.Scheme+"://"+u.Host)
		}
	}
	add(s.WorkbenchURL)
	add(s.ConsoleURL)
	add(s.PublicURL)
	for _, app := range s.AppURLs {
		add(app)
	}
	for _, c := range s.Identity.WebClients() {
		for _, uri := range c.RedirectURIs {
			add(uri)
		}
	}
	return out
}

func randomToken() string {
	b := make([]byte, 32)
	rand.Read(b) // Never fails; see crypto/rand.
	return base64.RawURLEncoding.EncodeToString(b)
}
