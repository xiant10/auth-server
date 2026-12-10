package server

import (
	"net/http"
	"testing"

	"auth-server/internal/directory"
)

// Simulated grants are test runs of a draft: the tool gateway withholds their
// effects when their tokens carry sim. Asking for one only takes effects away,
// so any user grant or firing may, and nothing below a simulated grant can
// shed it.
func TestSimulatedUserGrantAndItsChildren(t *testing.T) {
	h := newHarness(t, true)
	h.tenant("ten_acme")
	h.user("ada", map[string]string{"ten_acme": directory.RoleMember})
	user := h.login("ada", "ten_acme")

	status, body := h.createGrant(piRuntime, map[string]any{
		"subject_token": user, "simulate": true, "actions": []string{"crm:read"}, "audiences": []string{piRuntime, listedService},
	})
	h.wantStatus(status, body, http.StatusCreated)
	if body["simulate"] != true || body["trigger"] != "user" {
		t.Fatalf("simulated root: %v", body)
	}
	root := body["id"].(string)
	token := h.mint(piRuntime, root)
	if claims := unverifiedClaims(t, token); claims["sim"] != true {
		t.Fatalf("a simulated grant's token has no sim: %v", claims)
	}

	// A child that doesn't ask is simulated anyway, and so is its token.
	child := h.grant(piRuntime, token, []string{"crm:read"}, []string{piRuntime})
	if claims := unverifiedClaims(t, h.mint(piRuntime, child)); claims["sim"] != true {
		t.Fatalf("a child of a simulated grant shed sim: %v", claims)
	}
	status, body = h.createGrant(piRuntime, map[string]any{
		"subject_token": token, "simulate": false, "actions": []string{"crm:read"}, "audiences": []string{piRuntime},
	})
	h.wantStatus(status, body, http.StatusCreated)
	if body["simulate"] != true {
		t.Errorf("a child asking for simulate false: %v", body)
	}

	// An ordinary grant's token carries no sim, and its child may ask for it.
	plain := h.grant(piRuntime, user, []string{"crm:read"}, []string{piRuntime})
	plainToken := h.mint(piRuntime, plain)
	if claims := unverifiedClaims(t, plainToken); claims["sim"] != nil {
		t.Fatalf("an ordinary grant's token has sim: %v", claims)
	}
	status, body = h.createGrant(piRuntime, map[string]any{
		"subject_token": plainToken, "simulate": true, "actions": []string{"crm:read"}, "audiences": []string{piRuntime},
	})
	h.wantStatus(status, body, http.StatusCreated)
	if claims := unverifiedClaims(t, h.mint(piRuntime, body["id"].(string))); claims["sim"] != true {
		t.Errorf("a child asking for simulate: %v", claims)
	}
}

func TestStandingGrantsAreNeverSimulatedButFiringsMayBe(t *testing.T) {
	h := newHarness(t, true)
	h.tenant("ten_acme")
	h.user("ada", map[string]string{"ten_acme": directory.RoleMember})
	user := h.login("ada", "ten_acme")

	if status, body := h.createGrant(firingRuntime, map[string]any{
		"subject_token": user, "standing": true, "simulate": true, "actions": []string{"crm:read"}, "audiences": []string{piRuntime},
	}); status != http.StatusBadRequest {
		t.Fatalf("a simulated standing grant: %d %v", status, body)
	}

	// A test firing of an automation is a simulated child of the consent.
	standing := h.standing(user)
	status, body := h.firing(standing, map[string]any{
		"trigger": "event", "automation": "au_intake", "simulate": true, "actions": []string{"crm:read"}, "audiences": []string{piRuntime},
	})
	h.wantStatus(status, body, http.StatusCreated)
	claims := unverifiedClaims(t, h.mint(firingRuntime, body["id"].(string)))
	if claims["sim"] != true || claims["trg"] != "event" || claims["automation"] != "au_intake" {
		t.Fatalf("test firing token: %v", claims)
	}

	// Ordinary firings stay real.
	status, body = h.firing(standing, map[string]any{
		"trigger": "event", "automation": "au_intake", "actions": []string{"crm:read"}, "audiences": []string{piRuntime},
	})
	h.wantStatus(status, body, http.StatusCreated)
	if claims := unverifiedClaims(t, h.mint(firingRuntime, body["id"].(string))); claims["sim"] != nil {
		t.Errorf("an ordinary firing's token has sim: %v", claims)
	}
}

// The tool gateway exchanges a run's token for the module's audience. The
// exchanged token keeps sim, so a server the gateway runs fully under
// simulation, such as t10-sandbox's workspaces, can keep the test apart, and
// an ordinary run's exchanged token never gains it.
func TestExchangeKeepsSim(t *testing.T) {
	h := newHarness(t, true)
	h.tenant("ten_acme")
	h.user("ada", map[string]string{"ten_acme": directory.RoleMember})
	user := h.login("ada", "ten_acme")

	status, body := h.createGrant(gatedRuntime, map[string]any{
		"subject_token": user, "simulate": true, "actions": []string{"crm:read"}, "audiences": []string{listedService, toolGateway},
	})
	h.wantStatus(status, body, http.StatusCreated)
	status, body = h.tokenExchange(toolGateway, h.mint(gatedRuntime, body["id"].(string)), listedService)
	h.wantStatus(status, body, http.StatusOK)
	if claims := unverifiedClaims(t, body["access_token"].(string)); claims["sim"] != true {
		t.Fatalf("a simulated run's exchanged token has no sim: %v", claims)
	}

	plain := h.mint(gatedRuntime, h.grant(gatedRuntime, user, []string{"crm:read"}, []string{listedService, toolGateway}))
	status, body = h.tokenExchange(toolGateway, plain, listedService)
	h.wantStatus(status, body, http.StatusOK)
	if claims := unverifiedClaims(t, body["access_token"].(string)); claims["sim"] != nil {
		t.Fatalf("an ordinary run's exchanged token has sim: %v", claims)
	}
}
