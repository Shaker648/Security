# SafeCart — CSCI34H Computer Systems Security group project

A secure online store, built as the group project for 25CSCI34H (2025/2026).
The system is deliberately small in features and deep in security: a customer
signs in with a second factor, browses a catalogue, and pays by card in a way
that keeps the card number away from the merchant.

## The system we chose

An e-commerce checkout was picked because it is the one realistic system that
exercises most of the module syllabus at once rather than one topic in
isolation:

| Module topic | Where it appears in SafeCart |
| --- | --- |
| Symmetric-key encryption | AES-256-GCM content encryption of the payment envelope |
| Public-key encryption | RSA-OAEP wrapping of the AES content key, to the gateway |
| Digital signatures | ECDSA P-256 dual signature over the order/payment digests |
| Secure hash functions | SHA-256 digests binding order to payment; HMAC request signing |
| Key management | Gateway key published and rotated; client key non-extractable |
| SSL/TLS | Enforced transport, HSTS and cipher policy at the proxy |
| Web security | Authentication, RBAC, CSRF, XSS, session handling, CSP |
| Secure Electronic Transaction | The dual-signature checkout flow |

## Roles

| Role | Scope |
| --- | --- |
| Backend / Database Security | Identity store, password hashing, authorisation on every endpoint, order and audit persistence, payment gateway service |
| **Frontend / API Security** | **This repository's `frontend/` directory — client-side security controls and the API consumption layer** |
| DevOps / Infrastructure Security | TLS termination and certificates, security response headers, WAF and rate limiting, container hardening, CI checks |

The interface between the three roles is written down in
[`docs/api-contract.md`](docs/api-contract.md). Each role implements its own
half of the controls described there; several of them (CSRF, request signing,
authorisation) only work because both halves exist.

## Running the frontend

```bash
cd frontend
npm install
npm run dev      # http://localhost:5173
```

The dev server starts with an in-browser mock backend so the client is
demonstrable on its own. Seeded accounts, all with the password
`correct-horse-battery-staple`:

| Account | Role |
| --- | --- |
| `customer@safecart.local` | customer |
| `support@safecart.local` | support |
| `admin@safecart.local` | admin |

The second-factor step uses a real TOTP implementation; the **Show demo code**
button on the sign-in screen prints the code that is currently valid.

Note for the demo: reloading the page signs you out while the mock is in use.
The access token is held in memory by design and is normally restored from the
HttpOnly refresh cookie on boot, but the mock keeps its issued tokens in memory
too, so a reload clears both sides. Navigate with the links rather than the
address bar.

To point the same client at the real backend service instead:

```bash
VITE_USE_MOCK=false VITE_API_BASE=https://api.safecart.local npm run dev
```

## Other commands

```bash
npm test           # 149 Vitest cases
npm run typecheck  # tsc --noEmit
npm run build      # production bundle
```

## Documentation

- [`docs/frontend-security-design.md`](docs/frontend-security-design.md) — design and implementation of the frontend/API security module
- [`docs/threat-model.md`](docs/threat-model.md) — STRIDE analysis and OWASP Top 10 coverage for this role
- [`docs/api-contract.md`](docs/api-contract.md) — the interface the three roles agreed on
- [`docs/test-report.md`](docs/test-report.md) — functional and security test results
