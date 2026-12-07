package server

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"auth-server/internal/directory"
	"auth-server/internal/roles"
)

// startFixture is adminFixture with a deals app that grace, a member, can use
// through a role, and that boss, ten_acme's admin, sees as its admin.
func startFixture(t *testing.T) (*harness, string) {
	h, member := adminFixture(t, false)
	deals := dealsModule(1, roles.LifecycleActive)
	deals.App = &roles.App{Path: "deals", Label: "Deals", LabelZH: "交易"}
	h.deploy(catalogOf(t, deals, crmModule()))
	ctx := context.Background()
	role, err := h.srv.Roles.CreateRole(ctx, "test", "ten_acme", roles.NewRole{Name: "Rep", Permissions: []string{"deals:read"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.srv.Roles.Assign(ctx, "test", "ten_acme", member, role.ID); err != nil {
		t.Fatal(err)
	}
	return h, member
}

const dealsURL = testWorkbenchURL + "/t/ten_acme/deals"

func (h *harness) frontDoor(name string) string {
	h.t.Helper()
	status, location, body := h.signedIn(name).get("/")
	if status != http.StatusSeeOther {
		h.t.Fatalf("%s: front door answered %d: %s", name, status, body)
	}
	return location
}

func TestStartPlaceFollowsPersonThenTenantThenDeployment(t *testing.T) {
	h, _ := startFixture(t)
	boss, _ := h.redeem(h.signedIn("boss"))
	grace, _ := h.redeem(h.signedIn("grace"))

	if got := h.frontDoor("grace"); got != testWorkbenchURL+"/t/ten_acme/" {
		t.Errorf("nothing set: %s", got)
	}
	h.srv.DefaultApp = "deals"
	if got := h.frontDoor("grace"); got != dealsURL {
		t.Errorf("deployment default: %s", got)
	}
	status, body := h.do("PATCH", "/v1/tenants/ten_acme", boss, map[string]string{"start_app": "workbench"})
	h.wantStatus(status, body, http.StatusOK)
	if body["start_app"] != "workbench" || body["default_app"] != "deals" {
		t.Errorf("tenant: %v", body)
	}
	if got := h.frontDoor("grace"); got != testWorkbenchURL+"/t/ten_acme/" {
		t.Errorf("tenant over deployment: %s", got)
	}
	status, body = h.do("PUT", "/v1/me/preferences", grace, map[string]string{"start_app": "deals"})
	h.wantStatus(status, body, http.StatusOK)
	if body["start_app"] != "deals" {
		t.Errorf("preferences: %v", body)
	}
	if got := h.frontDoor("grace"); got != dealsURL {
		t.Errorf("person over tenant: %s", got)
	}
	status, homes := h.do("GET", "/v1/me/homes", grace, nil)
	h.wantStatus(status, homes, http.StatusOK)
	start := homes["workbench"].(map[string]any)["tenants"].([]any)[0].(map[string]any)["start"].(map[string]any)
	if start["app"] != "deals" || start["url"] != dealsURL {
		t.Errorf("homes start: %v", start)
	}
	// Clearing the choice gives the tenant's back.
	status, body = h.do("PUT", "/v1/me/preferences", grace, map[string]string{"start_app": ""})
	h.wantStatus(status, body, http.StatusOK)
	if got := h.frontDoor("grace"); got != testWorkbenchURL+"/t/ten_acme/" {
		t.Errorf("cleared: %s", got)
	}

	// An app someone can't use is skipped: newcomer has no role in deals.
	h.user("newcomer", map[string]string{"ten_acme": directory.RoleMember})
	status, body = h.do("PATCH", "/v1/tenants/ten_acme", boss, map[string]string{"start_app": "deals"})
	h.wantStatus(status, body, http.StatusOK)
	if got := h.frontDoor("newcomer"); got != testWorkbenchURL+"/t/ten_acme/" {
		t.Errorf("an app they can't use: %s", got)
	}
	if got := h.frontDoor("grace"); got != dealsURL {
		t.Errorf("tenant's app: %s", got)
	}
}

func TestStartAppSettingsAreChecked(t *testing.T) {
	h, _ := startFixture(t)
	boss, _ := h.redeem(h.signedIn("boss"))
	grace, _ := h.redeem(h.signedIn("grace"))
	for _, app := range []string{"nope", "crm"} {
		status, body := h.do("PATCH", "/v1/tenants/ten_acme", boss, map[string]string{"start_app": app})
		h.wantStatus(status, body, http.StatusBadRequest)
		status, body = h.do("PUT", "/v1/me/preferences", grace, map[string]string{"start_app": app})
		h.wantStatus(status, body, http.StatusBadRequest)
	}
	status, body := h.do("PATCH", "/v1/tenants/ten_acme", grace, map[string]string{"start_app": "deals"})
	h.wantStatus(status, body, http.StatusForbidden)
	status, body = h.do("PATCH", "/v1/tenants/ten_acme", boss, map[string]string{})
	h.wantStatus(status, body, http.StatusBadRequest)

	status, body = h.do("PATCH", "/v1/tenants/ten_acme", boss, map[string]string{"start_app": "deals"})
	h.wantStatus(status, body, http.StatusOK)
	var from, to string
	if err := h.pool.QueryRow(t.Context(), `SELECT detail->>'from', detail->>'to' FROM auth.audit_log WHERE action = 'tenant.start_app_changed'`).Scan(&from, &to); err != nil || from != "" || to != "deals" {
		t.Errorf("audit: %q %q %v", from, to, err)
	}
	status, body = h.do("GET", "/v1/tenants/ten_acme", boss, nil)
	h.wantStatus(status, body, http.StatusOK)
	if body["start_app"] != "deals" || body["default_app"] != "workbench" {
		t.Errorf("tenant: %v", body)
	}
	if apps := body["start_apps"].([]any); len(apps) != 1 || apps[0].(map[string]any)["id"] != "deals" || apps[0].(map[string]any)["label_zh"] != "交易" {
		t.Errorf("start apps: %v", apps)
	}
}

func TestFrontDoorSettlesOnTheRememberedTenant(t *testing.T) {
	h, _ := startFixture(t)
	h.user("several", map[string]string{"ten_acme": directory.RoleAdmin, "ten_other": directory.RoleMember})
	h.srv.DefaultApp = "deals"
	b := h.signedIn("several")
	if status, _, body := b.get("/"); status != http.StatusOK {
		t.Fatalf("none remembered should choose: %d %s", status, body)
	}
	base, _ := url.Parse(h.url)
	b.client.Jar.SetCookies(base, []*http.Cookie{{Name: lastTenantCookie, Value: "ten_acme", Path: "/"}})
	if status, location, _ := b.get("/"); status != http.StatusSeeOther || location != dealsURL {
		t.Errorf("remembered: %d %s", status, location)
	}
	if status, _, body := b.get("/?choose=1"); status != http.StatusOK {
		t.Errorf("asked for the chooser: %d %s", status, body)
	}
}

func TestAnInvitationLandsOnTheStartPlace(t *testing.T) {
	h, _ := startFixture(t)
	boss, _ := h.redeem(h.signedIn("boss"))
	status, body := h.do("PATCH", "/v1/tenants/ten_acme", boss, map[string]string{"start_app": "deals"})
	h.wantStatus(status, body, http.StatusOK)
	// An admin invitation: the tenant's admins see every app.
	status, invited := h.do("POST", "/v1/tenants/ten_acme/invitations", boss, map[string]string{"role": "admin"})
	h.wantStatus(status, invited, http.StatusCreated)
	joinURL, _ := url.Parse(invited["join_url"].(string))
	h.user("newcomer", nil)
	status, location, page := h.signedIn("newcomer").post("/v1/join", url.Values{"invite": {joinURL.Query().Get("invite")}})
	if status != http.StatusSeeOther || location != dealsURL {
		t.Errorf("join: %d %s %s", status, location, page)
	}
}

func TestAccountPageChoosesWhereYouStart(t *testing.T) {
	h, _ := startFixture(t)
	b := h.signedIn("grace")
	status, _, body := b.get("/v1/account")
	wantPage(t, status, body, http.StatusOK, "Where you start", `value="deals"`, `href="/?choose=1"`)
	status, _, body = b.post("/v1/account", url.Values{"action": {"start_app"}, "start_app": {"deals"}})
	if status != http.StatusOK && status != http.StatusSeeOther {
		t.Fatalf("save: %d %s", status, body)
	}
	if got := h.frontDoor("grace"); got != dealsURL {
		t.Errorf("after choosing: %s", got)
	}
	b.post("/v1/account", url.Values{"action": {"start_app"}, "start_app": {"nope"}})
	if app, err := h.id.StartApp(t.Context(), h.userID("grace")); err != nil || app != "deals" {
		t.Errorf("an unknown app was saved: %q %v", app, err)
	}
	// Someone with no apps isn't offered a choice.
	h.user("plain", map[string]string{"ten_other": directory.RoleMember})
	if _, _, body := h.signedIn("plain").get("/v1/account"); strings.Contains(body, "Where you start") {
		t.Error("offered a start choice with no apps")
	}
}
