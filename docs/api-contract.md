# API contract

The interface between the three roles. Everything in this document is a shared
commitment: the frontend implements the client half, the backend implements the
server half, and DevOps enforces sections 7 and 8 at the edge.

Base URL: `https://api.safecart.local`. All paths below are relative to it.

---

## 1. Transport

Plain HTTP is refused by the client for every host except loopback
(`assertSecureTransport` in `frontend/src/api/client.ts`). Loopback is exempt so
the stack can be run locally without certificates; browsers already treat it as
a secure context.

The client sets `credentials: 'include'`, so the backend's CORS policy must name
the frontend origin explicitly. A wildcard `Access-Control-Allow-Origin` is not
valid alongside credentials, and we would not want one.

The client also sets `redirect: 'error'`. A 30x from an API endpoint is treated
as a fault rather than followed, because following it could replay the
`Authorization` header to another host.

## 2. Authentication

### `POST /auth/register`

```jsonc
// request
{ "email": "a@b.co", "password": "…", "publicKeyJwk": { /* ECDSA P-256 public key */ } }
```

Always responds `204`, whether or not the address was already registered.
A "that e-mail is taken" response is an account enumeration oracle, so the
client shows the same "check your inbox" screen either way.

`publicKeyJwk` is the public half of the key pair the browser generates at
sign-up. The backend stores it against the account and uses it to verify the
checkout dual signature (section 5).

### `POST /auth/login`

```jsonc
// request
{ "email": "a@b.co", "password": "…" }
// response 200
{ "mfaRequired": true, "challengeId": "…" }
```

A correct password never yields a session on its own. If the server ever
responds without `mfaRequired`, the client treats it as a downgrade attempt and
aborts (`beginLogin` in `frontend/src/app/AuthContext.tsx`).

Failures return `401` with a generic body. `429` with `Retry-After` once the
per-account rate limit is hit — five attempts per minute in the reference
implementation.

### `POST /auth/mfa/verify`

```jsonc
// request
{ "challengeId": "…", "code": "123456" }
// response 200
{ "accessToken": "…", "signingSecret": "…", "session": { /* see below */ } }
```

The challenge id is single-use. `session` is:

```jsonc
{
  "userId": "…", "email": "…", "role": "customer|support|admin",
  "expiresAt": 1772000000000,      // ms epoch, access token expiry
  "hardExpiresAt": 1772028800000,  // ms epoch, absolute session end
  "mfaVerified": true
}
```

`signingSecret` is the per-session HMAC key used in section 3. It is returned in
the body, not in a cookie, because the client must be able to read it and the
refresh cookie must not be readable.

### `POST /auth/device-key`

```jsonc
// request
{ "publicKeyJwk": { "kty": "EC", "crv": "P-256", "x": "…", "y": "…" } }
```

Responds `204`. Authenticated and signed like any other endpoint, so enrolment
is only possible after a completed second-factor login — that is exactly what
the key ends up attesting to.

The key pair is created at registration, but a user signing in from a second
browser has no key there: the private half is generated non-extractable and
never leaves the machine that made it. The client therefore generates a fresh
pair after MFA succeeds and enrols the public half here.

The backend must reject anything that is not an EC P-256 **public** key — in
particular a JWK carrying a `d` parameter, which would mean a private key was
sent. Storing multiple keys per account (one per browser) is the intended
model; the checkout signature is verified against any enrolled key.

### `POST /auth/refresh`

Takes the `sc_refresh` cookie and returns the same body as `/auth/mfa/verify`.

**Refresh tokens rotate on every use.** If a spent token is presented again, the
backend revokes every session for that user rather than just refusing — reuse
means either a replay or a stolen cookie. The client cooperates by making at
most one refresh call at a time (`refreshSession` is single-flight); without
that, two concurrent 401s would spend the token twice and log the user out.

### `POST /auth/logout`

Revokes the session server-side and clears the cookies. Responds `204`. The
client clears its in-memory state whether or not this call succeeds.

## 3. Request signing

Every authenticated request carries three extra headers:

| Header | Value |
| --- | --- |
| `X-SC-Timestamp` | client clock, ms epoch |
| `X-SC-Nonce` | 16 random bytes, hex |
| `X-SC-Signature` | `HMAC-SHA256(signingSecret, canonical)`, hex |

where `canonical` is these five lines joined with `\n`:

```
METHOD
/path
timestamp
nonce
SHA-256(body)      // hex; SHA-256 of the empty string when there is no body
```

Server-side rules:

1. Reject if the timestamp is more than 60 seconds from server time.
2. Reject if the nonce has been seen inside that window. Seen nonces need only
   be retained for twice the skew allowance.
3. Recompute the HMAC with the session's secret and compare in constant time.

This means a captured request cannot be replayed, nor retargeted at a different
endpoint or edited body — the method, path and body hash are all inside the
signed string. It is a defence in depth measure on top of TLS: it is what still
protects the request if TLS is terminated somewhere unexpected, such as a
corporate middlebox or a misconfigured proxy.

Reference implementations: `canonicalRequest` in `frontend/src/api/client.ts`,
`signatureValid` in `frontend/src/mock/server.ts`.

## 4. Validation and errors

Client-side validation exists for usability and is **not** trusted. The backend
validates every field independently — an attacker calls the endpoint directly.

Error bodies:

```jsonc
{ "error": "machine_readable_code", "fields": { "email": "already registered" } }
```

The client never renders the server's message text. It maps the status code to
one of a fixed set of user-facing strings (`frontend/src/api/errors.ts`) because
raw database errors leak schema detail. `fields` is accepted only as a flat
object of short plain strings; entries with markup, over-long values, or
non-identifier keys are dropped.

| Status | Client behaviour |
| --- | --- |
| 400 / 422 | show field errors |
| 401 | one refresh attempt, then sign out |
| 403 | "you do not have permission" |
| 409 | ask the user to reload |
| 429 | wait `Retry-After`, retry at most twice, then surface |
| 5xx | generic message |

Responses are also schema-validated on arrival (`frontend/src/api/schemas.ts`).
A 200 whose body is the wrong shape is discarded as `malformed-response` rather
than handed to a component.

## 5. Payments

### `GET /payments/gateway-key`

```jsonc
{ "keyId": "gw-2026-01", "spki": "<base64 SPKI RSA-2048>", "expiresAt": "2026-04-01T00:00:00.000Z" }
```

### `POST /orders`

Body is the dual-signed structure built by
`frontend/src/security/payment.ts`:

```jsonc
{
  "orderInfo": { "basket": [...], "totalMinor": 129000, "currency": "EGP",
                 "deliveryAddress": "…", "placedAt": "…" },
  "oiDigest": "<sha256 of canonical orderInfo>",
  "piDigest": "<sha256 of canonical paymentInfo>",
  "dualDigest": "<sha256(piDigest + oiDigest)>",
  "dualSignature": "<base64 ECDSA over dualDigest>",
  "sealedPaymentInfo": {
    "alg": "RSA-OAEP-256+A256GCM",
    "encryptedKey": "…", "iv": "…", "ciphertext": "…", "digest": "…"
  }
}
```

Merchant (backend) steps:

1. Recompute `SHA-256(canonical(orderInfo))` and compare to `oiDigest`.
2. Recompute `SHA-256(piDigest + oiDigest)` and compare to `dualDigest`.
3. Verify `dualSignature` against the account's registered public key.
4. **Recalculate the total from the SKUs.** Never trust `totalMinor` from the
   client — that is how an item gets bought for one pound.
5. Forward `sealedPaymentInfo` to the gateway. Do not attempt to open it; the
   merchant has no key for it and should not have one.

Gateway steps:

1. Unwrap the AES key with its RSA private key, decrypt with AES-GCM. The GCM
   tag failing is a hard reject.
2. Check the `oiDigest` sealed inside matches the one the merchant forwarded,
   and that the amount matches. This is the other half of the dual signature:
   it stops a dishonest merchant pairing a customer's card authorisation with a
   different basket.

Both sides must hash the **canonical** serialisation — keys sorted, no
insignificant whitespace (`canonicalise` in `frontend/src/security/payment.ts`).
JSON key order is not guaranteed across engines and a digest over a differently
ordered serialisation will not match.

The response is the order record, whose `cardLast4` is four digits. The full PAN
is never returned to any client.

## 6. Resources and authorisation

| Endpoint | Permission | Notes |
| --- | --- | --- |
| `GET /catalog` | none | public |
| `POST /orders` | `order:create` | customer only |
| `GET /orders` | `order:view-own` / `order:view-any` | customer sees only their own; support and admin see all |
| `GET /admin/audit` | `audit:view` | admin only |

The client mirrors this table in `frontend/src/security/rbac.ts` to decide what
to draw. That is a usability control, not a boundary — the client can be edited
in devtools. **Every endpoint must enforce the permission itself**, and return
`403` regardless of what the UI decided.

## 7. Cookies and headers (DevOps)

| Cookie | Flags |
| --- | --- |
| `sc_refresh` | `HttpOnly; Secure; SameSite=Strict; Path=/auth` |
| `sc_csrf` | `Secure; SameSite=Strict; Path=/` — deliberately readable |

`sc_csrf` must be readable by JavaScript: the client echoes it in the
`X-CSRF-Token` header on every state-changing request, and the server rejects a
mismatch. An attacker's page can cause the cookie to be *sent* but cannot *read*
it, so it cannot produce the header.

Response headers set at the proxy, mirrored on the dev server in
`frontend/vite.config.ts` so a policy violation shows up during development:

```
Content-Security-Policy: default-src 'self'; script-src 'self';
  style-src 'self' 'unsafe-inline'; img-src 'self' data:;
  connect-src 'self' https://api.safecart.local; frame-ancestors 'none';
  form-action 'self'; base-uri 'self'; object-src 'none'
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: no-referrer
Permissions-Policy: geolocation=(), camera=(), microphone=(), payment=()
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```

`style-src` still allows `'unsafe-inline'` because React injects inline styles;
removing it needs a nonce-based build step, which is noted as outstanding work
in the design document.

## 8. Rate limiting (DevOps + backend)

| Endpoint | Limit |
| --- | --- |
| `POST /auth/login` | 5 per account per minute, then `429` + `Retry-After` |
| `POST /auth/mfa/verify` | 5 per challenge, then the challenge is destroyed |
| `POST /orders` | 10 per session per minute |
| everything else | 120 per session per minute |

Limits are keyed on the account rather than only the source IP, so an attacker
spreading a password-guessing run across many addresses still hits the limit.
