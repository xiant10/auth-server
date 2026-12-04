// Package builtin lists the adapters auth-server offers. Adding one is a line
// here, and its fake partner in builtin_test.go.
package builtin

import (
	"auth-server/internal/partners"
	"auth-server/internal/partners/oidc"
	"auth-server/internal/partners/signedlink"
)

// Registry builds every built-in adapter.
func Registry(env partners.Env) *partners.Registry {
	return partners.NewRegistry(
		signedlink.New(env),
		oidc.New(env),
	)
}
