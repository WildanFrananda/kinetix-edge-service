# kinetix-edge-service

The estate's programmable application edge: OpenResty running Lua generated from Teal, behind the gateway
(`kinetix-infrastructure/docs/EDGE-SERVICE.md`). This version serves one case, **X14, the browser token handler**
for the backoffice and seller web applications (§10 there), with sign-up on the seller web and, as the first part
of X21, a proxy to matching's merchant socket that carries the seller's session; plus health and metrics. Tokens
never reach JavaScript: the browser holds an opaque `HttpOnly` cookie, Redis holds identity's tokens, and identity
stays the only issuer.

## Routes

On port `8080`, plain HTTP on the Docker network. The gateway sends only `/bff/...` on the two application hosts.

| Method | Path | What it does |
| --- | --- | --- |
| `GET` | `/bff/session` | `{ authenticated, role, principalId, expiresAt }`, never a token; reading it does not extend the session |
| `POST` | `/bff/login` | `{ email, password }` → a session, or `{ mfaRequired: true }` (backoffice: `{ mfaRequired: true, passkeys }`, identity's flag, `false` when it gives none), or (backoffice) `{ mfaEnrolmentRequired: true }` |
| `POST` | `/bff/register` | seller web only: `{ email, password }` → identity creates the account (a `customer`) and the edge starts its session as a sign-in does: `201` with the session view, never a token |
| `POST` | `/bff/2fa/verify` | `{ code }` → a session, from the pending challenge; a wrong code keeps the challenge (`CODE_REFUSED`), one identity calls spent, exhausted or unknown ends it (`SIGN_IN_REQUIRED`) |
| `POST` | `/bff/2fa/passkey/options` | backoffice only: `{ options }`, identity's WebAuthn request options for the pending challenge, unchanged; the challenge stays pending |
| `POST` | `/bff/2fa/passkey/verify` | backoffice only: `{ credential }` (the WebAuthn assertion, a JSON object) → a session, as `/bff/2fa/verify`; a refused passkey keeps the challenge (`PASSKEY_REFUSED`), one identity calls spent, exhausted or unknown ends it (`SIGN_IN_REQUIRED`) |
| `POST` | `/bff/2fa/setup` | the secret and QR URL to show, from the pending enrolment |
| `POST` | `/bff/2fa/enable` | `{ code }` → `{ enabled: true }`; the user then signs in again |
| `POST` | `/bff/logout` | logs out at identity with the refresh token, deletes the session, expires both cookies (`204`, also when identity revoked the tokens and Redis then failed) |
| `GET`, `PUT`, `DELETE` | `/bff/edge/kill-switches`, `/bff/edge/kill-switches/<feature>` | backoffice admin only: list, enable (`ttlSeconds`, `retryAfter`, `messageKey`, `reason`), or disable X8 kill switches (`edge:kill:*`) with audit logs |
| `GET` | `/bff/ws/v1/matching/merchant`, `/bff/ws/v1/matching/merchant/websocket` | seller web only: a WebSocket upgrade from the app's own `Origin` with a `seller` session, proxied (query included) to matching's merchant socket through `${EDGE_API_UPSTREAM}`; the access token travels upstream in the `Sec-WebSocket-Protocol` entry `base64url.bearer.phx.<token>` and never back; the browser is answered `phoenix` only if it offered it |
| `GET` | `/bff/ws/v1/events`, `/ws/v1/events` | unified `camelCase` JSON event WebSocket (X21) with X7 per-principal socket caps, X2 inbound frame rate limits, courier command role guard, Redis `matching:position:*` latest-wins relay, and matching upstream bridge |
| any of `GET HEAD POST PUT PATCH DELETE` | `/bff/api/<path>` | forwarded to `${EDGE_API_UPSTREAM}/api/<path>` with the session's bearer; identity's throttled routes (`/api/v1/auth`, `/api/v1/couriers`) go to `${IDENTITY_HTTP_URL}` directly |
| any of `GET HEAD POST PUT PATCH DELETE` | `/api/v1/{auth,couriers,orders,cart,payment}...` | selective public API proxy (X1 token claims/roles, X2 Redis sliding-window rate limits, X5 Midtrans IP allowlist, X6 mobile version gate, X8 kill switches, X15 security headers, X16 body/JSON/`Idempotency-Key` early checks, X18 principal-class metrics, X19 `X-Kinetix-*` hint sanitization) |
| `GET` | `/health` | the process |
| `GET` | `/health/ready` | Redis answers `PING` as the edge user |

On port `9145`: `GET /metrics`.

Every answer carries `Cache-Control: no-store`. Every error is `{ error, message, requestId }`:

| Status | `error` |
| --- | --- |
| 400 | `INVALID_REQUEST`, `CLIENT_ADDRESS_REQUIRED`, `IDEMPOTENCY_KEY_REQUIRED` |
| 401 | `SIGN_IN_REFUSED`, `CODE_REFUSED`, `PASSKEY_REFUSED`, `SIGN_IN_REQUIRED`, `SESSION_REQUIRED`, `SESSION_ENDED` |
| 403 | `CSRF_REFUSED`, `ROLE_REFUSED`, `SELLER_REQUIRED` (the merchant socket; the session is kept) |
| 404, 405 | `NOT_FOUND`, `METHOD_NOT_ALLOWED` (with `Allow`) |
| 409 | `TWO_FACTOR_ALREADY_ENABLED`, `EMAIL_TAKEN` |
| 401, 403 | `TOKEN_REQUIRED`, `FORBIDDEN`, `WEBHOOK_FORBIDDEN` |
| 413, 414, 415, 426, 431 | `PAYLOAD_TOO_LARGE`, `URI_TOO_LONG`, `JSON_REQUIRED`, `UPGRADE_REQUIRED`, `HEADERS_TOO_LARGE` |
| 426 | `WEBSOCKET_REQUIRED` (with `Upgrade: websocket`) |
| 429 | `SIGN_IN_DELAYED`, `TOO_MANY_REQUESTS` (identity's, with its `Retry-After`) |
| 500, 502 | `INTERNAL_ERROR`, `IDENTITY_FAILED` |
| 503 | `SESSION_STORE_UNAVAILABLE`, `IDENTITY_UNAVAILABLE`, `API_UNAVAILABLE`, `FEATURE_DISABLED` |

`/bff/register` answers identity's validation refusal as `INVALID_REQUEST` with identity's own words in `message`
(`password must be longer than or equal to 12 characters`). A merchant socket refused by matching after the upgrade
reached it keeps matching's status and empty body.

## Applications

| App | Client name to identity | Roles | Idle / absolute | Cookie |
| --- | --- | --- | --- | --- |
| backoffice | `backoffice` | `admin` | 15 min / 8 h | browser-session (no `Max-Age`) |
| seller web | `seller-web` | `seller`, `customer` | 7 days / 30 days | `Max-Age` = 30 days |

Only the seller web offers sign-up and the merchant socket (to `seller` sessions); on the backoffice host both are
`404 NOT_FOUND`. Only the backoffice offers passkey sign-in; on the seller web both passkey routes are `404 NOT_FOUND`
and its challenge answer stays `{ mfaRequired: true }`. Passkey management (`/bff/api/v1/auth/passkeys/...`) is an
ordinary API call to identity, `DELETE` with its body included. A passkey belongs to the face it was made on, so on the
backoffice the edge tells identity the face in `X-Kinetix-Origin` (the face's configured origin, never a browser's
header) at sign-in, on both passkey routes and on passkey management; identity's `ORIGIN_UNKNOWN` is `502
IDENTITY_FAILED` at sign-in, the pending sign-in kept for the code.

The policy is code: `config/apps.tl`, `config/lifetimes.tl`, `config/timing.tl`, `config/forwarding.tl`.

## Configuration

Every variable is required; `.env.example` documents each. `EDGE_REDIS_HOST`, `EDGE_REDIS_PORT`, `EDGE_REDIS_USER`,
`EDGE_REDIS_PASSWORD`, `IDENTITY_HTTP_URL`, `EDGE_API_UPSTREAM` (`http://` only: the gateway's internal plaintext
listener), `KINETIX_BACKOFFICE_ORIGINS` (a comma-separated list of the backoffice's origins), `KINETIX_SELLER_HOST`, and `KINETIX_SERVICE_VERSION` (baked from the build
argument of that name).

The Redis ACL user the edge needs, exactly (the integration suite runs under it):

```
user edge on >PASSWORD ~edge:* resetchannels &matching:position:* -@all +auth +ping +get +set +del +hset +hgetall +pexpire +multi +exec +subscribe +psubscribe +unsubscribe +punsubscribe +incr +zadd +zremrangebyscore +zcard +zrank +zrem
```

Keys: `edge:session:<sha256 of the cookie>` (hash, idle TTL), `edge:pending:<sha256>` (hash, identity's challenge or
enrolment lifetime), `edge:refresh:<sha256>` (string, 15 s single-flight lock). Every key has a TTL.

## Metrics

`kinetix_http_requests_total{method,route,status}`, `kinetix_http_request_duration_seconds{method,route}`,
`kinetix_build_info{service="kinetix-edge-service",version}`, and, pre-published at zero:
`kinetix_edge_sessions_started_total{app}`, `kinetix_edge_sessions_ended_total{app,reason}`,
`kinetix_edge_refreshes_total{app,outcome}`, `kinetix_edge_csrf_refusals_total{app,reason}`,
`kinetix_edge_dependency_failures_total{dependency}`, `kinetix_edge_socket_upgrades_total{app,outcome}` (`upgraded`,
`refused`, `unavailable`, `not_websocket`, `origin_refused`, `session_refused`, `session_unavailable`, `role_refused`),
`kinetix_edge_session_revocations_total{app,outcome}` (`revoked`, `already_revoked`, `failed`: the tokens of a session
the edge ended without a logout), `kinetix_edge_api_requests_total{route,principal_class,status}`,
`kinetix_edge_api_request_duration_seconds{route,principal_class}`, and `kinetix_edge_decisions_total{rule,outcome}`.
`route` is the route template (`/bff/api/{path}`, `/api/v1/orders/{path}`), never a raw path.

## Everything runs in Docker

```sh
bin/dev sh bin/check         # tl check on every file, no any, no comments, 120 columns
bin/dev sh bin/build         # check, then generate build/lua (the service) and build/test
bin/dev sh bin/unit          # busted under resty
bin/dev sh bin/integration   # real OpenResty with the generated Lua, real Redis under the edge's ACL, fakes
bin/dev sh bin/ci            # build, unit, integration: the gate CI runs
bin/dev sh bin/mutate        # every security check mutated once; each must turn a test red
bin/dev down
```

`toolchain/Dockerfile` is the pinned OpenResty fat image plus `bin/install-toolchain` (Teal 0.24.8, busted 2.3.0,
lua-resty-http 0.18.0 and their dependencies, each checksummed). The production `Dockerfile` compiles with the same
script and runs the generated Lua on the same OpenResty build, as `edge` (uid 10001).

## Layout

```text
src/http/       routes, policies, sessions, sign-in, forwarding
src/adapters/   Redis, identity, HTTP, metrics, logging, environment
src/types/      one record or enum per file
config/         the policy, as code
declarations/   Teal declarations for OpenResty's API and the libraries used
nginx/          nginx.conf
tests/          unit, integration (fakes, scenarios), mutation
bin/            dev, check, build, unit, integration, test, ci, mutate, install-toolchain
```
