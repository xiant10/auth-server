---
title: "Setting up partner sign-in"
audience: consumer
kind: guide
status: current
summary: "How a tenant admin trusts a third-party app that already signs people in: turning it on, registering the partner with signed_link or oidc, who may get in, what to hand the partner, and finding out why a hand-over was refused."
---

# Setting up partner sign-in

A partner is a third-party app that has already signed someone in, such as another product your company uses or your own customer portal. Once you trust it, it hands people to t10 without a second password, from the browser or from its backend. This guide is for the tenant admin who sets that up. [`partner-api.md`](partner-api.md) is the guide for the partner's developers.

Each step below is an API call. Workbench will get a page for it under Administration; until then, use the API as shown, as a tenant admin.

## Before you start

- **The deployment must have it on.** The operator sets `AUTH_PARTNERS=on` on auth-server. Without it, every partner route answers `404`. Partner secrets are sealed with `AUTH_TOTP_KEY`, so the operator must keep that key.
- **You need a tenant admin's access token**, below `$TOKEN`, and your tenant ID, below `ten_acme`.
- **You need a fresh second factor.** Registering or changing a partner or a link needs your own second factor from the last 15 minutes. Otherwise t10 answers `409 mfa_needed`. A factor a partner vouched for doesn't count.

```bash
AUTH=https://auth.example.com
curl -s $AUTH/v1/partner-adapters -H "Authorization: Bearer $TOKEN"
```

That call lists the adapters this deployment offers, each with its settings and their labels. `signed_link`, `oidc` and `jwt` are offered now.

## Choose how the partner proves who someone is

| The partner can | Adapter | What you exchange |
| --- | --- | --- |
| Sign a link with a shared key or its private key | `signed_link` | You give it a shared signing key, or it gives you its public key |
| Act as an OpenID Connect provider | `oidc` | It registers t10 as a client and gives you its issuer, client ID and client secret |
| Sign a JWT with its private key, from its backend | `jwt` | It gives you its issuer and its public keys (a JWKS URL, or the keys); you agree on an audience |

If the partner can do none of these, a small service of its own can check its own sign-in and sign links for it.

## Register a signed_link partner

```bash
curl -s -X POST $AUTH/v1/tenants/ten_acme/partners -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
  "name": "Kaidan",
  "adapter": "signed_link",
  "settings": {"algorithm": "hmac-sha256"},
  "secrets": {"secret": "<a long random key>"},
  "new_users": "create",
  "allow": {"email_domains": ["kaidan.example"]}
}'
```

The answer holds the partner's ID, `prt_…`. Secrets are write-only: t10 answers only whether each is set, and when.

Settings, all optional except `algorithm`:

| Setting | Default | Means |
| --- | --- | --- |
| `algorithm` | `hmac-sha256` | `hmac-sha256` with the secret `secret`, or `rsa-sha256` or `ecdsa-sha256` with `public_key` (PEM). MD5 and SHA-1 are refused |
| `subject_param`, `timestamp_param`, `nonce_param`, `signature_param` | `uid`, `ts`, `nonce`, `sign` | Rename them to match links the partner already makes |
| `signed_params` | every parameter but the signature | Comma separated. When set, t10 reads only these, so list `email`, `name` and `amr` here too if t10 should use them |
| `encoding` | `hex` | Or `base64`, for the signature |
| `max_age` | `300` | How old a link may be, in seconds, at most 900 |

## Register an OIDC partner

First, ask the partner to register t10 as a client of its provider. Give it this redirect URI, with the partner ID you get back from the registration:

```
https://auth.example.com/v1/partners/<partner_id>/callback
```

The partner ID only exists once you've registered, so register first, then send the partner the redirect URI. The partner's sign-ins fail until it has added that URI.

```bash
curl -s -X POST $AUTH/v1/tenants/ten_acme/partners -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
  "name": "Partner portal",
  "adapter": "oidc",
  "settings": {"issuer": "https://id.partner.example", "client_id": "t10"},
  "secrets": {"client_secret": "<from the partner>"},
  "new_users": "linked_only"
}'
```

| Setting | Default | Means |
| --- | --- | --- |
| `issuer` | (required) | The provider's issuer. Its discovery document must name the same issuer, over https |
| `client_id`, `client_secret` | (required) | t10's client at the provider |
| `scopes` | `openid email profile` | Asked for at the provider |
| `token_auth` | `client_secret_basic` | Or `client_secret_post`, as the provider expects |
| `max_age` | `300` | How old an ID token a backend sends may be, in seconds, at most 900 |

Then try the configuration without signing anyone in:

```bash
curl -s -X POST $AUTH/v1/tenants/ten_acme/partners/<partner_id>/check -H "Authorization: Bearer $TOKEN"
```

`{"ok": true, "found": {…}}` lists the endpoints t10 found. `{"ok": false, "setting": …, "problem": …}` names what to fix.

## Register a jwt partner

```bash
curl -s -X POST $AUTH/v1/tenants/ten_acme/partners -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" -d '{
  "name": "Partner backend",
  "adapter": "jwt",
  "settings": {"issuer": "https://partner.example", "audience": "t10",
               "jwks_url": "https://partner.example/.well-known/jwks.json"},
  "new_users": "linked_only"
}'
```

| Setting | Default | Means |
| --- | --- | --- |
| `issuer` | (required) | The JWT's `iss` |
| `audience` | (required) | Must be in the JWT's `aud`. Use one no other partner uses |
| `algorithms` | `ES256 RS256 PS256 EdDSA` | The ones the partner may sign with. `HS256` and `none` are refused |
| `jwks_url` | | The partner's JWKS, over `https`. Keys are cached and fetched again when the partner rotates |
| `public_keys` | | Instead of `jwks_url`: a JWKS, or one or more PEM public keys. Never a private key |
| `max_age` | `300` | How old a JWT may be, by its `iat`, in seconds, at most 900 |

Give either `jwks_url` or `public_keys`, not both. `/check` fetches the JWKS and lists its key IDs. A browser launch for a `jwt` partner must be a form `POST`, never a link.

## Decide who may get in

**New people.** `new_users` decides what happens when the partner names someone t10 doesn't know yet:
- `create`: t10 makes the account and adds them to your workspace as a member. It does so only when they pass `allow`.
- `linked_only` (the default): t10 refuses them until you link them, or until they arrive with an invitation.

**Rules for `create`.** `allow.email_domains` holds the email domains t10 accepts. `allow.claims` holds claims that must have the given value, such as `{"org": "acme"}`. Leave `allow` empty only for a partner you trust to send nobody but your own people.

**Linking an existing member.** Link the partner's subject, the person's ID in its system, to their t10 account:

```bash
curl -s -X POST $AUTH/v1/tenants/ten_acme/partners/<partner_id>/links -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d '{"subject": "k-1001", "user_id": "usr_…"}'
```

**Inviting someone through the partner.** `POST /v1/tenants/ten_acme/invitations` with a `role` and `partner_id` answers `invite`. The partner adds it to that person's link. An `oidc` partner gets a `launch_url` instead. Only arriving through that partner accepts the invitation.

**Claims under other names.** `claim_map` reads the subject, email, name, phone and second factor from other claims. Each is a dotted path, with optional `lowercase` and `trim`. For example, `{"subject": {"path": "data.user_id"}, "email": {"path": "mail", "lowercase": true}}`. A field you leave out keeps the adapter's default.

**Second factors.** If your workspace requires a second factor, a partner's sign-in counts only when you set `"vouches_mfa": true` and the partner says it checked one (`amr`, such as `otp` or `mfa`). For a partner whose claims never say, `claim_map.fixed_amr` states it. Use that only if you're sure the partner always checks a second factor.

## Hand over to the partner

Send the partner's developers [`partner-api.md`](partner-api.md) and:
- the partner ID and the launch URL, `https://auth.example.com/v1/partners/<partner_id>/launch`
- for `signed_link`: the signing key, over a channel you'd trust with a password, and the parameter names if you changed them
- for `oidc`: the redirect URI above
- for `jwt`: the issuer and audience you set

People the partner hands over land in Workbench, signed in to your workspace. Their sessions never leave it and never carry platform rights.

## Change, rotate and stop

| To | Call |
| --- | --- |
| Rotate a key | `PATCH /v1/tenants/ten_acme/partners/<partner_id>` with `{"secrets": {"secret": "<new key>"}}`. Links signed with the old key stop working at once, so agree on the moment with the partner |
| Stop trusting the partner | `PATCH …/partners/<partner_id>` with `{"status": "disabled"}`. Every session it started ends |
| Remove one person's link | `DELETE …/partners/<partner_id>/links/<subject>`. The sessions that link started end |

## When a hand-over is refused

The partner only sees the class of a refusal, such as `invalid_grant`. Your tenant's audit log says why: look for `partner.signin` with outcome `denied`. Its `reason` is one of:

| `reason` | Means | Usually |
| --- | --- | --- |
| `bad_signature` | The signature, ID token or JWT didn't verify, or used an algorithm you don't allow | A different key on each side; parameters signed in another order; a signed value changed by URL escaping |
| `expired` | Older than `max_age`, or from the future | A clock that drifts on the partner's host |
| `replayed` | That nonce or ID token was used before | A link reused, such as by a refresh or a link shared in a chat |
| `malformed` | Missing or unreadable parameters, or a signed value holding `&` | The partner's link builder |
| `no_subject` | No subject in the proof | `subject_param` or `claim_map.subject` |
| `wrong_partner` | Meant for another client or partner | `client_id`, or the token's `iss` or `aud` |
| `rejected_by_partner` | The provider answered with an error, or the person declined | The provider's own log |
| `partner_unavailable` | t10 couldn't reach the partner | The provider is down, or its address isn't reachable from auth-server |
| `partner_disabled` | You disabled it | |
| `not_linked` | Unknown person, and `new_users` or `allow` doesn't let t10 make an account | A link, an invitation, or the `allow` rules |
| `mfa_required` | Your workspace requires a second factor the partner didn't vouch for | `vouches_mfa` and the partner's `amr` |
| `inactive_member` | The person's membership is suspended | Their membership |

Successful hand-overs are `partner.signin` with outcome `success`, and accounts it made are `partner.create_user`.

For the deployment's operators, auth-server also logs each refusal as `partner sign-in refused` with `partner_id`, `tenant_id` and `reason`, but never the person. A partner it can't reach is a warning, `partner unreachable`, with the `cause`.

## Try it on a development deployment

A deployment in dev mode can serve a fake OIDC provider. Set `AUTH_FAKE_OIDC=on` beside `AUTH_PARTNERS=on`. It signs in whoever `login_hint` names, with the email `<login_hint>@fake.test`. Register it as an `oidc` partner:

```json
{"name": "Fake OIDC", "adapter": "oidc",
 "settings": {"issuer": "<auth-server's public URL>/dev/fake-oidc", "client_id": "t10-dev"},
 "secrets": {"client_secret": "fake-oidc-secret"}, "new_users": "create"}
```

Then open `<auth-server's public URL>/v1/partners/<partner_id>/launch?login_hint=alice` in a private browser window. You land in Workbench as `alice`.

For `signed_link`, register a partner with a key of your own, and sign links with the Python example in [`partner-api.md`](partner-api.md). On a demo deployment, `AUTH_WAIVE_PLATFORM_MFA=demo` lets an admin with no second factor register partners. Never set it anywhere real.
