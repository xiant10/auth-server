package main

import (
	"testing"

	"auth-server/internal/roles"
)

func TestDefaultAppIgnoresUnknownModules(t *testing.T) {
	c, err := roles.NewCatalog([]roles.Module{{ID: "deals", Prefix: "deals", Version: 1,
		Permissions: []roles.Permission{{Key: "deals:read", Description: "See", Lifecycle: roles.LifecycleActive}},
		App:         &roles.App{Path: "deals", Label: "Deals", LabelZH: "交易"}}})
	if err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{"": "", "workbench": "", "deals": "deals", "nope": ""} {
		if got := defaultApp(in, c); got != want {
			t.Errorf("defaultApp(%q) = %q, want %q", in, got, want)
		}
	}
}
