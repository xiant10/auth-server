package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"auth-server/internal/directory"
	"auth-server/internal/partners"
	"auth-server/internal/partners/builtin"
	"auth-server/internal/partners/jwtpartner"
	"auth-server/internal/partners/oidc"
	"auth-server/internal/partners/oidc/fakeop"
	"auth-server/internal/partners/signedlink"
)

const partnerSecret = "kaidan-shared-signing-key-0001"

// withPartners turns partner sign-in on, as AUTH_PARTNERS=on does.
func (h *harness) withPartners() {
	client := partners.NewClient(true)
	h.srv.PartnerClient = client
	h.srv.Partners = partners.NewStore(h.pool, make([]byte, 32), builtin.Registry(partners.Env{Client: client, DevMode: true}))
}

// partnerAdmin is a tenant admin with a second factor a minute old, as
// registering a partner needs.
func (h *harness) partnerAdmin(tenant string) string {
	h.t.Helper()
	token := h.adminToken(tenant)
	h.factorAge(h.userID("chief"), time.Minute)
	return token
}

// signedLinkPartner registers a signed_link partner and answers its ID.
func (h *harness) signedLinkPartner(admin, tenant string, extra map[string]any) string {
	h.t.Helper()
	body := map[string]any{
		"name": "Kaidan", "adapter": signedlink.Kind,
		"settings": map[string]string{"algorithm": signedlink.HMACSHA256},
		"secrets":  map[string]string{"secret": partnerSecret},
	}
	for k, v := range extra {
		body[k] = v
	}
	status, out := h.do("POST", "/v1/tenants/"+tenant+"/partners", admin, body)
	h.wantStatus(status, out, http.StatusCreated)
	return out["id"].(string)
}

var linkNonces atomic.Int64

// link is what the partner would sign for subject, with extra parameters.
func link(t *testing.T, subject string, extra url.Values) url.Values {
	t.Helper()
	v := url.Values{"uid": {subject}, "ts": {strconv.FormatInt(time.Now().Unix(), 10)}, "nonce": {fmt.Sprint("n", linkNonces.Add(1))}}
	for k, vs := range extra {
		v[k] = vs
	}
	sig, err := signedlink.Sign(v, map[string]string{"algorithm": signedlink.HMACSHA256}, partnerSecret, nil)
	if err != nil {
		t.Fatal(err)
	}
	v.Set("sign", sig)
	return v
}

func (h *harness) partnerGrant(pid string, proof url.Values) (int, map[string]any) {
	h.t.Helper()
	return h.token(url.Values{"grant_type": {grantTypePartner}, "partner_id": {pid}, "proof": {proof.Encode()}})
}

func claimsOf(t *testing.T, token string) jwt.MapClaims {
	t.Helper()
	claims := jwt.MapClaims{}
	if _, _, err := jwt.NewParser().ParseUnverified(token, claims); err != nil {
		t.Fatal(err)
	}
	return claims
}

func (h *harness) lastDenial(tenant string) string {
	h.t.Helper()
	var reason string
	err := h.pool.QueryRow(context.Background(),
		`SELECT detail ->> 'reason' FROM auth.audit_log WHERE scope = $1 AND action = 'partner.signin' AND outcome = 'denied'
		 ORDER BY id DESC LIMIT 1`, "tenant:"+tenant).Scan(&reason)
	if err != nil {
		h.t.Fatal(err)
	}
	return reason
}

func TestPartnerSignInIsOffByDefault(t *testing.T) {
	h := newHarness(t, true)
	h.tenant("ten_acme")
	status, body := h.partnerGrant("prt_x", link(t, "k-1001", nil))
	if status != http.StatusBadRequest || body["error"] != "unsupported_grant_type" {
		t.Fatalf("grant: %d %v", status, body)
	}
	if status, _ := h.do("GET", "/v1/tenants/ten_acme/partners", h.adminToken("ten_acme"), nil); status != http.StatusNotFound {
		t.Fatalf("partners route: %d", status)
	}
}

func TestRegisteringAPartner(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	h.tenant("ten_other")
	admin := h.adminToken("ten_acme")
	body := map[string]any{"name": "Kaidan", "adapter": signedlink.Kind, "settings": map[string]string{"algorithm": "hmac-sha256"}, "secrets": map[string]string{"secret": partnerSecret}}

	// Without a recent second factor.
	status, out := h.do("POST", "/v1/tenants/ten_acme/partners", admin, body)
	if status != http.StatusConflict || out["error"] != "mfa_needed" {
		t.Fatalf("no factor: %d %v", status, out)
	}
	h.factorAge(h.userID("chief"), time.Minute)

	status, out = h.do("POST", "/v1/tenants/ten_acme/partners", admin, body)
	h.wantStatus(status, out, http.StatusCreated)
	secrets := out["secrets"].(map[string]any)["secret"].(map[string]any)
	if secrets["set"] != true || strings.Contains(fmt.Sprint(out), partnerSecret) {
		t.Fatalf("the secret: %v", out)
	}
	if !strings.HasSuffix(out["launch_url"].(string), "/v1/partners/"+out["id"].(string)+"/launch") {
		t.Fatalf("launch url: %v", out["launch_url"])
	}
	var audited int
	h.pool.QueryRow(context.Background(), "SELECT count(*) FROM auth.audit_log WHERE action = 'partner.create' AND scope = 'tenant:ten_acme'").Scan(&audited)
	if audited != 1 {
		t.Fatalf("partner.create audited %d times", audited)
	}

	// Another tenant's admin route.
	if status, _ := h.do("POST", "/v1/tenants/ten_other/partners", admin, body); status != http.StatusForbidden {
		t.Fatalf("another tenant: %d", status)
	}
	// An unknown adapter, a weak algorithm, a private key.
	bad := []map[string]any{
		{"name": "x", "adapter": "saml"},
		{"name": "x", "adapter": signedlink.Kind, "settings": map[string]string{"algorithm": "md5"}},
		{"name": "x", "adapter": signedlink.Kind, "settings": map[string]string{"algorithm": "ecdsa-sha256", "public_key": "-----BEGIN EC PRIVATE KEY-----\nAA==\n-----END EC PRIVATE KEY-----"}},
	}
	for _, b := range bad {
		if status, out := h.do("POST", "/v1/tenants/ten_acme/partners", admin, b); status != http.StatusBadRequest || out["setting"] == nil {
			t.Errorf("%v: %d %v", b, status, out)
		}
	}
	// The adapters are listed with what each needs.
	status, out = h.do("GET", "/v1/partner-adapters", admin, nil)
	h.wantStatus(status, out, http.StatusOK)
	if !strings.Contains(fmt.Sprint(out), "signed_link") || !strings.Contains(fmt.Sprint(out), "签名链接") {
		t.Fatalf("adapters: %v", out)
	}
}

func TestABackendHandsOverALinkedUser(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	h.tenant("ten_other")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", nil)
	ada := h.user("ada", map[string]string{"ten_acme": directory.RoleMember, "ten_other": directory.RoleMember})

	status, out := h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-1001", "user_id": ada})
	h.wantStatus(status, out, http.StatusCreated)

	status, out = h.partnerGrant(pid, link(t, "k-1001", nil))
	h.wantStatus(status, out, http.StatusOK)
	claims := claimsOf(t, out["access_token"].(string))
	if claims["sub"] != ada || claims["tid"] != "ten_acme" || claims["pid"] != pid || fmt.Sprint(claims["amr"]) != "[partner]" {
		t.Fatalf("claims: %v", claims)
	}
	access, refreshToken := out["access_token"].(string), out["refresh_token"].(string)

	// The token works as any user token here.
	if status, me := h.do("GET", "/v1/me/access", access, nil); status != http.StatusOK || me["active_tenant"] != "ten_acme" {
		t.Fatalf("me/access: %d %v", status, me)
	}

	// Refresh rotates; another tenant is refused.
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"partner:" + pid}, "refresh_token": {refreshToken}}
	status, out = h.token(form)
	h.wantStatus(status, out, http.StatusOK)
	if claimsOf(t, out["access_token"].(string))["pid"] != pid {
		t.Fatal("a refreshed token lost its partner")
	}
	form.Set("refresh_token", out["refresh_token"].(string))
	form.Set("tenant", "ten_other")
	if status, out := h.token(form); status != http.StatusForbidden {
		t.Fatalf("switching tenant: %d %v", status, out)
	}

	// Revoking ends it.
	form.Del("tenant")
	form.Set("grant_type", "")
	resp, err := http.PostForm(h.url+"/v1/revoke", form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	form.Set("grant_type", "refresh_token")
	if status, _ := h.token(form); status != http.StatusBadRequest {
		t.Fatalf("refresh after revoke: %d", status)
	}
}

func TestAReplayedLinkIsRefusedAndAudited(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", map[string]any{"new_users": "create"})
	proof := link(t, "k-1001", nil)
	status, out := h.partnerGrant(pid, proof)
	h.wantStatus(status, out, http.StatusOK)
	status, out = h.partnerGrant(pid, proof)
	if status != http.StatusBadRequest || out["error"] != "invalid_grant" || strings.Contains(fmt.Sprint(out), "replay") {
		t.Fatalf("replay: %d %v", status, out)
	}
	if got := h.lastDenial("ten_acme"); got != partners.ReasonReplayed {
		t.Fatalf("audited reason %q", got)
	}
	// A tampered link says only invalid_grant too.
	tampered := link(t, "k-1002", nil)
	tampered.Set("uid", "k-1003")
	if status, _ := h.partnerGrant(pid, tampered); status != http.StatusBadRequest || h.lastDenial("ten_acme") != partners.ReasonBadSignature {
		t.Fatalf("tampered: %d %s", status, h.lastDenial("ten_acme"))
	}
}

func TestNewUsersUnderTheCreateRule(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", map[string]any{
		"new_users": "create", "allow": map[string]any{"email_domains": []string{"kaidan.cn"}},
	})

	status, out := h.partnerGrant(pid, link(t, "k-2001", url.Values{"email": {"li@kaidan.cn"}, "name": {"Li Lei"}}))
	h.wantStatus(status, out, http.StatusOK)
	user := claimsOf(t, out["access_token"].(string))["sub"].(string)
	var role, name string
	err := h.pool.QueryRow(context.Background(),
		`SELECT m.role, u.display_name FROM auth.memberships m JOIN auth.users u ON u.id = m.user_id WHERE m.user_id = $1 AND m.tenant_id = 'ten_acme'`,
		user).Scan(&role, &name)
	if err != nil || role != "member" || name != "Li Lei" {
		t.Fatalf("membership %q %q %v", role, name, err)
	}
	var created int
	h.pool.QueryRow(context.Background(), "SELECT count(*) FROM auth.audit_log WHERE action = 'partner.create_user' AND target = $1", user).Scan(&created)
	if created != 1 {
		t.Fatal("partner.create_user not audited")
	}
	// Coming back finds the same account.
	status, out = h.partnerGrant(pid, link(t, "k-2001", url.Values{"email": {"li@kaidan.cn"}}))
	h.wantStatus(status, out, http.StatusOK)
	if claimsOf(t, out["access_token"].(string))["sub"] != user {
		t.Fatal("a second arrival made another account")
	}

	// Outside the allowed domains.
	status, out = h.partnerGrant(pid, link(t, "k-2002", url.Values{"email": {"li@gmail.com"}}))
	if status != http.StatusForbidden || out["error"] != "not_linked" {
		t.Fatalf("other domain: %d %v", status, out)
	}

	// Two first arrivals at once make one account.
	var wg sync.WaitGroup
	subs := make([]string, 2)
	for i := range subs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			status, out := h.partnerGrant(pid, link(t, "k-3001", url.Values{"email": {"wu@kaidan.cn"}}))
			if status == http.StatusOK {
				subs[i] = claimsOf(t, out["access_token"].(string))["sub"].(string)
			} else {
				t.Errorf("racing arrival: %d %v", status, out)
			}
		}()
	}
	wg.Wait()
	if subs[0] == "" || subs[0] != subs[1] {
		t.Fatalf("racing arrivals signed in as %v", subs)
	}
}

func TestALinkedOnlyPartnerAndInvitations(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", nil)

	status, out := h.partnerGrant(pid, link(t, "k-4001", nil))
	if status != http.StatusForbidden || out["error"] != "not_linked" || h.lastDenial("ten_acme") != partners.ReasonNotLinked {
		t.Fatalf("linked_only: %d %v", status, out)
	}

	// An invitation naming the partner lets that person in, with its role.
	status, out = h.do("POST", "/v1/tenants/ten_acme/invitations", admin, map[string]string{"role": "admin", "partner_id": pid})
	h.wantStatus(status, out, http.StatusCreated)
	invite := out["invite"].(string)
	b := h.browser()
	status, location, body := b.get("/v1/partners/" + pid + "/launch?" + link(t, "k-4001", url.Values{"invite": {invite}}).Encode())
	if status != http.StatusSeeOther {
		t.Fatalf("launch with invitation: %d %s %s", status, location, body)
	}
	var role string
	h.pool.QueryRow(context.Background(),
		`SELECT m.role FROM auth.partner_links l JOIN auth.memberships m ON m.user_id = l.user_id
		 WHERE l.partner_id = $1 AND l.subject = 'k-4001' AND m.tenant_id = 'ten_acme'`, pid).Scan(&role)
	if role != "admin" {
		t.Fatalf("joined as %q", role)
	}
	// An invitation can only name this tenant's own partners.
	if _, err := h.dir.CreatePartnerInvitation(context.Background(), "test", "ten_acme", "member", "prt_nope"); err == nil {
		t.Fatal("an invitation for an unknown partner")
	}

	// Linking someone outside the tenant.
	stranger := h.user("stranger", nil)
	status, out = h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-9", "user_id": stranger})
	if status != http.StatusBadRequest {
		t.Fatalf("link to a stranger: %d %v", status, out)
	}
}

func TestABrowserLaunchLandsInWorkbench(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	h.tenant("ten_other")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", nil)
	ada := h.user("ada", map[string]string{"ten_acme": directory.RoleMember, "ten_other": directory.RoleMember})
	h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-1001", "user_id": ada})

	b := h.browser()
	status, location, body := b.get("/v1/partners/" + pid + "/launch?" + link(t, "k-1001", nil).Encode())
	if status != http.StatusSeeOther || location != testWorkbenchURL+"/" {
		t.Fatalf("launch: %d %q %s", status, location, body)
	}
	// The app's sign-in then needs no page: the browser is signed in, in the partner's tenant.
	token := h.webApp(b)
	if c := claimsOf(t, token); c["sub"] != ada || c["tid"] != "ten_acme" || c["pid"] != pid {
		t.Fatalf("web app token: %v", c)
	}

	// A return address outside this deployment's apps.
	evil := link(t, "k-1001", url.Values{"return_to": {"https://evil.example/"}})
	if status, _, _ := h.browser().get("/v1/partners/" + pid + "/launch?" + evil.Encode()); status != http.StatusBadRequest {
		t.Fatalf("outside return_to: %d", status)
	}

	// Someone else was signed in on this browser: they're signed out first.
	b2 := h.browser()
	h.user("bob", map[string]string{"ten_acme": directory.RoleMember})
	b2.signIn("bob", testPassword, "")
	bobToken := h.webApp(b2)
	if status, _, _ := b2.get("/v1/partners/" + pid + "/launch?" + link(t, "k-1001", nil).Encode()); status != http.StatusSeeOther {
		t.Fatalf("launch over bob: %d", status)
	}
	if status, _ := h.do("GET", "/v1/me", bobToken, nil); status != http.StatusUnauthorized {
		t.Fatalf("bob's app session survived: %d", status)
	}
}

func TestTrustEndsWithThePartnerOrTheLink(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", nil)
	ada := h.user("ada", map[string]string{"ten_acme": directory.RoleMember})
	h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-1001", "user_id": ada})

	_, out := h.partnerGrant(pid, link(t, "k-1001", nil))
	access := out["access_token"].(string)
	refreshToken := out["refresh_token"].(string)

	// Removing the link ends the sessions it started.
	status, _ := h.do("DELETE", "/v1/tenants/ten_acme/partners/"+pid+"/links/k-1001", admin, nil)
	h.wantStatus(status, nil, http.StatusNoContent)
	if status, _ := h.do("GET", "/v1/me", access, nil); status != http.StatusUnauthorized {
		t.Fatalf("after unlinking: %d", status)
	}
	if status, out := h.partnerGrant(pid, link(t, "k-1001", nil)); status != http.StatusForbidden || out["error"] != "not_linked" {
		t.Fatalf("an unlinked subject: %d %v", status, out)
	}

	// Disabling the partner ends its sessions and refuses its proofs.
	h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-1001", "user_id": ada})
	_, out = h.partnerGrant(pid, link(t, "k-1001", nil))
	refreshToken = out["refresh_token"].(string)
	status, out = h.do("PATCH", "/v1/tenants/ten_acme/partners/"+pid, admin, map[string]any{"status": "disabled"})
	h.wantStatus(status, out, http.StatusOK)
	form := url.Values{"grant_type": {"refresh_token"}, "client_id": {"partner:" + pid}, "refresh_token": {refreshToken}}
	if status, out := h.token(form); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("refresh after disabling: %d %v", status, out)
	}
	if status, _ := h.partnerGrant(pid, link(t, "k-1001", nil)); status != http.StatusBadRequest {
		t.Fatalf("a disabled partner's proof: %d", status)
	}
}

func TestAPartnerNeverCarriesPlatformRights(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", nil)
	root := h.user("root", map[string]string{"ten_acme": directory.RoleMember})
	h.platformAdmin(root)
	h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-root", "user_id": root})
	_, out := h.partnerGrant(pid, link(t, "k-root", nil))
	access := out["access_token"].(string)
	if _, me := h.do("GET", "/v1/me/access", access, nil); me["platform_admin"] != false {
		t.Fatalf("me/access: %v", me)
	}
	if status, _ := h.do("GET", "/v1/tenants", access, nil); status != http.StatusForbidden {
		t.Fatalf("platform route: %d", status)
	}
	// Nor can it register partners: a vouched factor isn't t10's own.
	if status, out := h.do("POST", "/v1/tenants/ten_acme/partners", access, map[string]any{"name": "x", "adapter": signedlink.Kind}); status != http.StatusForbidden && out["error"] != "mfa_needed" {
		t.Fatalf("registering through a partner session: %d %v", status, out)
	}
}

func TestATenantsSecondFactorRuleNeedsAVouchedFactor(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", map[string]any{"new_users": "create"})
	if _, err := h.pool.Exec(context.Background(), "UPDATE auth.tenants SET require_mfa = true WHERE id = 'ten_acme'"); err != nil {
		t.Fatal(err)
	}
	status, out := h.partnerGrant(pid, link(t, "k-5001", url.Values{"amr": {"pwd otp"}}))
	if status != http.StatusForbidden || out["error"] != "mfa_required" {
		t.Fatalf("not vouched: %d %v", status, out)
	}
	h.do("PATCH", "/v1/tenants/ten_acme/partners/"+pid, admin, map[string]any{"vouches_mfa": true})
	status, out = h.partnerGrant(pid, link(t, "k-5001", url.Values{"amr": {"pwd otp"}}))
	h.wantStatus(status, out, http.StatusOK)
	if amr := fmt.Sprint(claimsOf(t, out["access_token"].(string))["amr"]); amr != "[partner mfa]" {
		t.Fatalf("amr %s", amr)
	}
	if status, _ := h.partnerGrant(pid, link(t, "k-5002", url.Values{"amr": {"pwd"}})); status != http.StatusForbidden {
		t.Fatalf("a password alone: %d", status)
	}
}

// oidcPartner registers the fake OIDC provider as a partner of tenant.
func (h *harness) oidcPartner(admin, tenant string) (string, *fakeop.Provider) {
	h.t.Helper()
	op := fakeop.New("t10-client", "fake-oidc-secret")
	srv := httptest.NewServer(op)
	h.t.Cleanup(srv.Close)
	op.SetIssuer(srv.URL)
	status, out := h.do("POST", "/v1/tenants/"+tenant+"/partners", admin, map[string]any{
		"name": "Fake OP", "adapter": oidc.Kind,
		"settings": map[string]string{"issuer": srv.URL, "client_id": "t10-client"},
		"secrets":  map[string]string{"client_secret": "fake-oidc-secret"},
	})
	h.wantStatus(status, out, http.StatusCreated)
	return out["id"].(string), op
}

// launchAtOIDC follows a launch to the provider and back, as a browser
// would, answering the callback's status and where it sends the browser.
func (b *browser) launchAtOIDC(pid, query string) (int, string, string) {
	b.h.t.Helper()
	status, location, body := b.get("/v1/partners/" + pid + "/launch?" + query)
	if status != http.StatusFound {
		b.h.t.Fatalf("launch: %d %s %s", status, location, body)
	}
	res, err := b.client.Get(location)
	if err != nil {
		b.h.t.Fatal(err)
	}
	res.Body.Close()
	back := res.Header.Get("Location")
	if !strings.HasPrefix(back, b.h.url+"/v1/partners/"+pid+"/callback?") {
		b.h.t.Fatalf("provider answered %d %q", res.StatusCode, back)
	}
	return b.get(strings.TrimPrefix(back, b.h.url))
}

func TestAnOIDCLaunchLandsInWorkbench(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid, op := h.oidcPartner(admin, "ten_acme")
	ada := h.user("ada", map[string]string{"ten_acme": directory.RoleMember})
	h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-1001", "user_id": ada})

	if status, out := h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/check", admin, nil); status != http.StatusOK || out["ok"] != true {
		t.Fatalf("check: %d %v", status, out)
	}

	b := h.browser()
	status, location, body := b.launchAtOIDC(pid, "login_hint=k-1001")
	if status != http.StatusSeeOther || location != testWorkbenchURL+"/" {
		t.Fatalf("callback: %d %q %s", status, location, body)
	}
	if c := claimsOf(t, h.webApp(b)); c["sub"] != ada || c["tid"] != "ten_acme" || c["pid"] != pid {
		t.Fatalf("web app token: %v", c)
	}

	// A callback carried to another browser, as a login CSRF would, is refused.
	other := h.browser()
	status, location, _ = other.get("/v1/partners/" + pid + "/launch?login_hint=k-1001")
	res, err := other.client.Get(location)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if status, _, _ := h.browser().get(strings.TrimPrefix(res.Header.Get("Location"), h.url)); status != http.StatusBadRequest {
		t.Fatalf("callback in another browser: %d", status)
	}

	// The provider declines.
	op.Deny(true)
	if status, _, _ := h.browser().launchAtOIDC(pid, "login_hint=k-1001"); status != http.StatusForbidden || h.lastDenial("ten_acme") != partners.ReasonRejected {
		t.Fatalf("declined: %d", status)
	}
	op.Deny(false)

	// A launch naming another issuer goes nowhere.
	if status, _, _ := h.browser().get("/v1/partners/" + pid + "/launch?iss=https://elsewhere.example"); status != http.StatusBadRequest {
		t.Fatalf("other issuer: %d", status)
	}

	// An invitation naming this partner comes with a launch URL.
	status, out := h.do("POST", "/v1/tenants/ten_acme/invitations", admin, map[string]string{"role": "member", "partner_id": pid})
	h.wantStatus(status, out, http.StatusCreated)
	if !strings.Contains(fmt.Sprint(out["launch_url"]), "/v1/partners/"+pid+"/launch?invite=") {
		t.Fatalf("invitation: %v", out)
	}
}

func TestABackendHandsOverAnIDToken(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid, op := h.oidcPartner(admin, "ten_acme")
	ada := h.user("ada", map[string]string{"ten_acme": directory.RoleMember})
	h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-1001", "user_id": ada})

	grant := func(proof string) (int, map[string]any) {
		return h.token(url.Values{"grant_type": {grantTypePartner}, "partner_id": {pid}, "proof": {proof}})
	}
	token := op.IDToken(map[string]any{"sub": "k-1001"})
	status, out := grant(token)
	if status != http.StatusOK {
		t.Fatalf("grant: %d %v", status, out)
	}
	if c := claimsOf(t, out["access_token"].(string)); c["sub"] != ada || c["pid"] != pid {
		t.Fatalf("claims: %v", c)
	}
	// The same ID token again.
	if status, out := grant(token); status != http.StatusBadRequest || out["error"] != "invalid_grant" || h.lastDenial("ten_acme") != partners.ReasonReplayed {
		t.Fatalf("replayed: %d %v", status, out)
	}
	// An ID token for another client.
	if status, _ := grant(op.IDToken(map[string]any{"sub": "k-1001", "aud": "someone-else"})); status != http.StatusBadRequest || h.lastDenial("ten_acme") != partners.ReasonWrongPartner {
		t.Fatalf("other audience: %d", status)
	}
}

// A jwt partner with an inline key: its backend's JWT is a grant, a browser
// posts it, and a GET carrying it is refused, since the JWT stays usable.
func TestAJWTPartner(t *testing.T) {
	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	status, out := h.do("POST", "/v1/tenants/ten_acme/partners", admin, map[string]any{
		"name": "Portal", "adapter": jwtpartner.Kind,
		"settings": map[string]string{
			"issuer": "https://portal.example", "audience": "t10", "algorithms": "ES256",
			"public_keys": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		},
	})
	h.wantStatus(status, out, http.StatusCreated)
	pid := out["id"].(string)
	ada := h.user("ada", map[string]string{"ten_acme": directory.RoleMember})
	h.do("POST", "/v1/tenants/ten_acme/partners/"+pid+"/links", admin, map[string]string{"subject": "k-1001", "user_id": ada})
	sign := func(claims jwt.MapClaims) string {
		all := jwt.MapClaims{"iss": "https://portal.example", "aud": "t10", "iat": time.Now().Unix(), "sub": "k-1001", "jti": fmt.Sprint("j", linkNonces.Add(1))}
		for k, v := range claims {
			all[k] = v
		}
		raw, err := jwt.NewWithClaims(jwt.SigningMethodES256, all).SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	grant := func(proof string) (int, map[string]any) {
		return h.token(url.Values{"grant_type": {grantTypePartner}, "partner_id": {pid}, "proof": {proof}})
	}

	token := sign(nil)
	status, out = grant(token)
	if status != http.StatusOK {
		t.Fatalf("grant: %d %v", status, out)
	}
	if c := claimsOf(t, out["access_token"].(string)); c["sub"] != ada || c["pid"] != pid {
		t.Fatalf("claims: %v", c)
	}
	if status, _ := grant(token); status != http.StatusBadRequest || h.lastDenial("ten_acme") != partners.ReasonReplayed {
		t.Fatalf("replayed: %d", status)
	}
	if status, _ := grant(sign(jwt.MapClaims{"aud": "partner-b"})); status != http.StatusBadRequest || h.lastDenial("ten_acme") != partners.ReasonWrongPartner {
		t.Fatalf("another audience: %d", status)
	}
	hs, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{"iss": "https://portal.example", "aud": "t10", "iat": time.Now().Unix(), "sub": "k-1001"}).SignedString([]byte("guess"))
	if status, out := grant(hs); status != http.StatusBadRequest || out["error"] != "invalid_grant" {
		t.Fatalf("HS256: %d %v", status, out)
	}

	launch := "/v1/partners/" + pid + "/launch"
	if status, _, _ := h.browser().get(launch + "?" + url.Values{jwtpartner.Param: {sign(nil)}}.Encode()); status != http.StatusMethodNotAllowed {
		t.Fatalf("a JWT in a URL: %d", status)
	}
	b := h.browser()
	if status, location, body := b.post(launch, url.Values{jwtpartner.Param: {sign(nil)}}); status != http.StatusSeeOther || location != testWorkbenchURL+"/" {
		t.Fatalf("posted launch: %d %q %s", status, location, body)
	}
	if c := claimsOf(t, h.webApp(b)); c["sub"] != ada || c["pid"] != pid {
		t.Fatalf("web app token: %v", c)
	}
}

func TestTheFakeProviderIsServedOnlyWhenSet(t *testing.T) {
	has := func(s *Server) bool {
		for _, rt := range s.routes() {
			if strings.HasPrefix(rt.pattern, "/dev/fake-oidc/") {
				return true
			}
		}
		return false
	}
	if has(New(Deps{})) {
		t.Fatal("the fake provider is served without being set")
	}
	if !has(New(Deps{FakeOIDC: fakeop.New("c", "s")})) {
		t.Fatal("the fake provider isn't served when set")
	}
}

// Operators don't read tenants' audit logs, so refusals reach the log too:
// the partner, the tenant and the reason, never the subject; a partner that
// can't be reached is a warning saying what failed.
func TestPartnerRefusalsReachTheLog(t *testing.T) {
	var logs syncBuffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	defer slog.SetDefault(previous)

	h := newHarness(t, true)
	h.withPartners()
	h.tenant("ten_acme")
	admin := h.partnerAdmin("ten_acme")
	pid := h.signedLinkPartner(admin, "ten_acme", map[string]any{"new_users": "create"})
	proof := link(t, "k-secret-subject", nil)
	h.partnerGrant(pid, proof)
	if status, _ := h.partnerGrant(pid, proof); status != http.StatusBadRequest {
		t.Fatalf("replay: %d", status)
	}
	line := lineWith(logs.String(), "partner sign-in refused")
	for _, want := range []string{"partner_id=" + pid, "tenant_id=ten_acme", "reason=replayed"} {
		if !strings.Contains(line, want) {
			t.Errorf("refusal line %q lacks %q", line, want)
		}
	}
	if strings.Contains(logs.String(), "k-secret-subject") {
		t.Errorf("the log names the subject: %s", logs.String())
	}

	op := fakeop.New("t10-client", "fake-oidc-secret")
	srv := httptest.NewServer(op)
	op.SetIssuer(srv.URL)
	status, out := h.do("POST", "/v1/tenants/ten_acme/partners", admin, map[string]any{
		"name": "Gone OP", "adapter": oidc.Kind,
		"settings": map[string]string{"issuer": srv.URL, "client_id": "t10-client"},
		"secrets":  map[string]string{"client_secret": "fake-oidc-secret"},
	})
	h.wantStatus(status, out, http.StatusCreated)
	srv.Close()
	gone := out["id"].(string)
	if status, _, _ := h.browser().get("/v1/partners/" + gone + "/launch"); status != http.StatusServiceUnavailable {
		t.Fatalf("launch at a provider that's down: %d", status)
	}
	line = lineWith(logs.String(), "partner unreachable")
	for _, want := range []string{"level=WARN", "partner_id=" + gone, "tenant_id=ten_acme", "cause="} {
		if !strings.Contains(line, want) {
			t.Errorf("unreachable line %q lacks %q", line, want)
		}
	}
}

func lineWith(logs, msg string) string {
	for _, line := range strings.Split(logs, "\n") {
		if strings.Contains(line, msg) {
			return line
		}
	}
	return ""
}

// syncBuffer is a log sink the server's goroutines can write to while a test reads it.
type syncBuffer struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
