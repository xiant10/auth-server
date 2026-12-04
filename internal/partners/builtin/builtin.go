// Package builtin lists the adapters auth-server offers. Adding one is a line
// here, and its fake partner in builtin_test.go.
package builtin

import (
	"time"

	"auth-server/internal/partners"
	"auth-server/internal/partners/jwtpartner"
	"auth-server/internal/partners/oidc"
	"auth-server/internal/partners/signedlink"
)

// Registry builds every built-in adapter. oidc and jwt share one key cache.
func Registry(env partners.Env) *partners.Registry {
	now := env.Now
	if now == nil {
		now = time.Now
	}
	keys := oidc.NewKeys(env.Client, now)
	return partners.NewRegistry(
		signedlink.New(env),
		oidc.NewShared(env, keys),
		jwtpartner.New(env, keys),
	)
}
