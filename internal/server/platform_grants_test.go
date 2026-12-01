package server

import (
	"context"
	"net/http"
	"slices"
	"testing"
	"time"

	"auth-server/internal/agents"
	"auth-server/internal/directory"
)

// platformToken is a platform admin's own tenantless token, as the console's
// is, with a second factor of the given age, or none.
func (h *harness) platformToken(name string, factor time.Duration) (userID, token string) {
	h.t.Helper()
	userID = h.user(name, nil)
	h.platformAdmin(userID)
	token, _ = h.redeem(h.signedIn(name))
	h.factorAge(userID, factor)
	return userID, token
}

func (h *harness) factorAge(userID string, age time.Duration) {
	h.t.Helper()
	var err error
	if age == 0 {
		_, err = h.pool.Exec(context.Background(), "UPDATE auth.sessions SET mfa_at = NULL WHERE user_id = $1", userID)
	} else {
		_, err = h.pool.Exec(context.Background(), "UPDATE auth.sessions SET mfa_at = now() - make_interval(secs => $2) WHERE user_id = $1",
			userID, age.Seconds())
	}
	if err != nil {
		h.t.Fatal(err)
	}
}

func opsGrant(subject string) map[string]any {
	return map[string]any{"subject_token": subject, "actions": []string{"ops:read", "ops:content"}, "audiences": []string{opsService, modelGateway}}
}

func TestAPlatformGrantNeedsAVerifiedPlatformAdmin(t *testing.T) {
	h := newHarness(t, false)
	userID, token := h.platformToken("root", time.Minute)

	status, body := h.createGrant(sreRuntime, opsGrant(token))
	h.wantStatus(status, body, http.StatusCreated)
	if body["tenant_id"] != agents.PlatformTenant || body["platform"] != true || body["user_id"] != userID {
		t.Fatalf("grant: %v", body)
	}
	created, _ := time.Parse(time.RFC3339Nano, body["created_at"].(string))
	expires, _ := time.Parse(time.RFC3339Nano, body["expires_at"].(string))
	if expires.Sub(created) > agents.PlatformGrantLife {
		t.Errorf("a platform grant lasts %v", expires.Sub(created))
	}

	claims := unverifiedClaims(t, h.mint(sreRuntime, body["id"].(string)))
	aud, _ := claims["aud"].([]any)
	if claims["sub"] != userID || claims["tid"] != agents.PlatformTenant || claims["plat"] != true ||
		claims["act"].(map[string]any)["sub"] != "svc_"+sreRuntime || len(aud) != 2 {
		t.Errorf("token: %v", claims)
	}

	h.factorAge(userID, 20*time.Minute)
	status, body = h.createGrant(sreRuntime, opsGrant(token))
	if status != http.StatusForbidden || body["error"] != "mfa_needed" {
		t.Errorf("stale factor: %d %v", status, body)
	}

	// Someone who signed in to the console as a platform admin, and lost the
	// role since, holds a tenantless token but is refused.
	h.factorAge(userID, time.Minute)
	if _, err := h.pool.Exec(context.Background(), "DELETE FROM auth.platform_admins WHERE user_id = $1", userID); err != nil {
		t.Fatal(err)
	}
	status, body = h.createGrant(sreRuntime, opsGrant(token))
	if status != http.StatusForbidden || body["error"] != "forbidden" {
		t.Errorf("not an admin: %d %v", status, body)
	}
}

func TestPlatformAndTenantGrantsDontCross(t *testing.T) {
	h := newHarness(t, true)
	_, tenantToken, _ := h.admitted("ten_acme")
	_, platformToken := h.platformToken("root", time.Minute)

	// A platform runtime with a tenant's token, and a tenant runtime with a
	// tenantless one, are both malformed requests.
	if status, body := h.createGrant(sreRuntime, opsGrant(tenantToken)); status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Errorf("platform runtime, tenant token: %d %v", status, body)
	}
	status, body := h.createGrant(piRuntime, map[string]any{"subject_token": platformToken, "actions": []string{"crm:read"}, "audiences": []string{piRuntime}})
	if status != http.StatusBadRequest || body["error"] != "invalid_request" {
		t.Errorf("tenant runtime, tenantless token: %d %v", status, body)
	}

	// A platform grant names nothing past ops.
	req := opsGrant(platformToken)
	req["audiences"] = []string{opsService, listedService}
	if status, body := h.createGrant(sreRuntime, req); status != http.StatusBadRequest {
		t.Errorf("platform grant naming a module: %d %v", status, body)
	}
	// And a tenant run can't ask for ops.
	status, body = h.createGrant(piRuntime, map[string]any{"subject_token": tenantToken, "actions": []string{"ops:read"}, "audiences": []string{piRuntime}})
	if status != http.StatusBadRequest {
		t.Errorf("tenant grant with ops: %d %v", status, body)
	}
}

func TestEveryPlatformMintRechecksTheRole(t *testing.T) {
	h := newHarness(t, true)
	userID, token := h.platformToken("root", time.Minute)
	status, body := h.createGrant(sreRuntime, opsGrant(token))
	h.wantStatus(status, body, http.StatusCreated)
	id := body["id"].(string)
	h.mint(sreRuntime, id)

	// t10-ops reads the chain and sees a platform grant.
	status, body = h.do("GET", "/v1/grants/"+id+"/chain", h.serviceToken(sreRuntime), nil)
	h.wantStatus(status, body, http.StatusOK)
	if chain := body["chain"].([]any); chain[0].(map[string]any)["platform"] != true {
		t.Errorf("chain: %v", body)
	}

	if _, err := h.pool.Exec(context.Background(), "DELETE FROM auth.platform_admins WHERE user_id = $1", userID); err != nil {
		t.Fatal(err)
	}
	h.wantStopped(sreRuntime, id)
}

func TestExtendingAPlatformGrant(t *testing.T) {
	h := newHarness(t, false)
	userID, token := h.platformToken("root", time.Minute)
	status, body := h.createGrant(sreRuntime, opsGrant(token))
	h.wantStatus(status, body, http.StatusCreated)
	id := body["id"].(string)
	if _, err := h.pool.Exec(context.Background(),
		"UPDATE auth.agent_grants SET created_at = now() - interval '50 minutes', expires_at = now() + interval '10 minutes' WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	extend := func() (int, map[string]any) {
		return h.do("POST", "/v1/grants/"+id+"/extend", h.serviceToken(sreRuntime), map[string]string{"subject_token": token})
	}

	h.factorAge(userID, 20*time.Minute)
	if status, body := extend(); status != http.StatusForbidden || body["error"] != "mfa_needed" {
		t.Errorf("stale factor: %d %v", status, body)
	}
	h.factorAge(userID, 2*time.Minute)
	status, body = extend()
	h.wantStatus(status, body, http.StatusOK)
	expires, _ := time.Parse(time.RFC3339Nano, body["expires_at"].(string))
	if left := time.Until(expires); left < 55*time.Minute || left > agents.PlatformGrantLife {
		t.Errorf("extended to %v from now", left)
	}
}

func TestPlatformIsNoTenantsID(t *testing.T) {
	h := newHarness(t, true)
	if _, err := h.dir.Create(context.Background(), "test", agents.PlatformTenant, "Platform"); err == nil {
		t.Fatal("created a tenant called platform")
	}
	if !slices.Contains(agents.PlatformAudiences, opsService) || directory.ReservedTenantID != agents.PlatformTenant {
		t.Fatal("the reserved ID and the platform tenant differ")
	}
}
