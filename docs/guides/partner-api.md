---
title: "Partner API"
audience: consumer
kind: guide
status: current
summary: "How a partner app hands people it has already signed in to t10: signed links from the browser or the backend, and what t10 answers."
---

# Partner API

Your app has already signed someone in, and you want to send them to t10 without a second password. A tenant admin registers your app as a partner in their workspace ([`partner-setup.md`](partner-setup.md)). They choose how you prove who the person is: the adapter. This guide covers the three offered now: `signed_link`, for any system that can sign a link; `oidc`, for an app that is an OpenID Connect provider; and `jwt`, for a backend that can sign a JWT with its own private key.

From the admin you get:
- the partner ID, `prt_…`
- the launch URL, `https://<auth>/v1/partners/<partner_id>/launch`
- the shared signing key, for HMAC. With RSA or ECDSA, you give the admin your public key instead.

## Signing a link

A link carries the person's ID, a timestamp, a nonce and a signature:

| Parameter | Default name | Value |
| --- | --- | --- |
| The person's ID in your system | `uid` | Stable: never an email address that can change |
| When you signed | `ts` | Unix seconds or milliseconds, within 5 minutes (the admin may allow up to 15) |
| A nonce | `nonce` | Unique per link, up to 128 characters. A link works once |
| The signature | `sign` | Hex by default, or base64 |

Optional parameters you may add: `email`, `name`, `phone`, `amr` (space-separated, such as `pwd otp`, when you checked a second factor), `return_to` (one of the deployment's own apps; Workbench by default) and `invite` (an invitation the admin gave you).

The admin can rename the parameters, to match links your system already makes.

**What you sign:**
1. Take every parameter except the signature, or only the ones the admin listed.
2. Sort them by name.
3. Join them as `name=value` with `&`, with values as they are, not URL-escaped.
4. Sign that string with HMAC-SHA256 using the shared key, or with RSA (PKCS #1 v1.5) or ECDSA over SHA-256 using your private key.

MD5 and SHA-1 aren't accepted. A signed value can't contain `&`, because the string you sign doesn't escape it. If the admin lists the signed parameters, t10 reads only those: add `email`, `amr` and the rest to the list if t10 should use them.

```python
import hashlib, hmac, secrets, time, urllib.parse

def signed_link(launch_url, uid, key, **extra):
    params = {"uid": uid, "ts": str(int(time.time())), "nonce": secrets.token_hex(16), **extra}
    canonical = "&".join(f"{k}={params[k]}" for k in sorted(params))
    params["sign"] = hmac.new(key.encode(), canonical.encode(), hashlib.sha256).hexdigest()
    return launch_url + "?" + urllib.parse.urlencode(params)
```

## From the browser

Send the person to the signed link: a redirect, or a link they click. t10 checks it and signs the browser in. Someone else already signed in on that browser is signed out first. The person then lands in Workbench, or at `return_to`, in the admin's workspace, without seeing a t10 sign-in page. A form `POST` to the launch URL works too.

Launch only from something the person did, such as a click. Then nobody can sign another person's browser in to your account.

## From your backend

Exchange a link for tokens, sending the signed parameters as one query string:

```http
POST /v1/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:t10:params:oauth:grant-type:partner&partner_id=prt_…&proof=uid%3Dk-1001%26ts%3D…%26nonce%3D…%26sign%3D…
```

```json
{"access_token": "eyJ…", "token_type": "Bearer", "expires_in": 300, "refresh_token": "ses_….…"}
```

The access token works for t10's APIs, Ti included, as the person, in the admin's workspace. Refresh it with `grant_type=refresh_token`, `client_id=partner:<partner_id>` and the refresh token, which rotates each time. End the session with `POST /v1/revoke` using the same fields. The session lasts 12 hours idle and 7 days at most. It stays in that workspace, and it ends when the admin removes the person's link or disables your app.

## OpenID Connect

If your app is an OpenID Connect provider, register t10 as a client with the redirect URI `https://<auth>/v1/partners/<partner_id>/callback`, and give the admin your issuer URL, the client ID and the client secret. ID tokens must be signed with an asymmetric key (RS256, ES256, EdDSA and similar), published in your JWKS.

**From the browser.** Link the person to the launch URL. t10 sends them to your authorization endpoint with `state`, `nonce` and PKCE (`S256`); since they're already signed in with you, answer at once with a code. Add `login_hint=<their subject>` to the launch URL and t10 passes it on. The standard third-party-initiated login parameters, `iss` and `target_link_uri`, work too.

**From your backend.** Send an ID token you issued to t10's client ID, no older than 5 minutes (the admin may allow up to 15), as the proof:

```http
POST /v1/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:t10:params:oauth:grant-type:partner&partner_id=prt_…&proof=eyJ…
```

Each ID token works once, by its `jti`, or by its hash when it has none. The answer, refresh and revoke are as for a signed link.

t10 reads `sub`, `email`, `name`, `phone_number` and `amr`; the admin can map others. When a mapped claim isn't in the ID token, t10 asks your userinfo endpoint.

## A signed JWT

With `jwt`, you sign a JWT with your own private key and give the admin your public keys: a JWKS URL over `https`, or the keys themselves (a JWKS, or PEM public keys). Agree on the issuer and the audience with the admin.

| Claim | Value |
| --- | --- |
| `iss` | The issuer the admin set |
| `aud` | The audience the admin set, alone or among others |
| `iat` | When you signed: no older than 5 minutes (the admin may allow up to 15) |
| `sub` | The person's ID in your system, stable |
| `jti` | Optional: unique per JWT. Each JWT works once, by `jti`, or by its hash when it has none |
| `exp` | Optional. When set, it's checked too |

Sign with `ES256`, `RS256`, `PS256` or `EdDSA`, whichever the admin allows. `HS256` and `none` are refused. Put a `kid` in the header when your JWKS has several keys. As with an ID token, t10 reads `email`, `name`, `phone_number` and `amr`, and the admin can map others.

```python
import jwt, time, uuid  # PyJWT

def partner_jwt(subject, private_key_pem, issuer, audience, **claims):
    now = int(time.time())
    return jwt.encode({"iss": issuer, "aud": audience, "iat": now, "sub": subject,
                       "jti": str(uuid.uuid4()), **claims}, private_key_pem, algorithm="ES256")
```

**From your backend**, send it as the `proof` of the partner grant, as for an ID token above.

**From the browser**, post it in a form field named `proof` to the launch URL, with `return_to` and `invite` beside it if you need them. A JWT stays valid after t10 uses it, so it never goes in a URL: a `GET` with one answers `405`.

```html
<form method="post" action="https://<auth>/v1/partners/<partner_id>/launch">
  <input type="hidden" name="proof" value="eyJ…">
</form>
<script>document.forms[0].submit()</script>
```

## New people

The admin chooses what happens when a link names someone t10 doesn't know yet:
- **首次登录时自动创建 (create on first arrival).** t10 makes the account and adds them to the workspace as a member. It only does this when the link passes the admin's rules, such as an `email` in an allowed domain.
- **仅限已关联账号 (linked accounts only).** The admin links each person first. Or they give you an invitation, which you add to that person's link as `invite`.

## Errors

| Status | `error` | Means |
| --- | --- | --- |
| 400 | `invalid_grant` | The link was refused: its signature, age, a reused nonce, or a disabled partner. The admin's audit log says which |
| 403 | `not_linked` | t10 doesn't know this person, and the admin's rule doesn't let it make an account |
| 403 | `mfa_required` | The workspace requires a second factor, and you didn't vouch for one (or the admin doesn't trust yours) |
| 403 | `forbidden` | The person isn't an active member of the workspace |
| 429 | `rate_limited` | Too many hand-overs in a minute |
| 503 | `partner_unavailable` | Try again |

## Other ways to connect

More adapters are planned, each set up the same way: opaque tokens checked at your userinfo or introspection endpoint, and a plain OAuth 2 code flow. Until yours is offered, a small service of yours can check your own sign-in and issue signed links or JWTs for it.
