# conductor service API and proxy protocol (authoritative source)
| Item | Content |
|---|---|
| Document Status | Finalized; this is the authoritative source for the service API, database, and proxy protocol. |
| Service Operation and Configuration | [README.md](../README.md) |
| Podium Local Management Interface | `podium/docs/api.md §22` in the separate conductor product repository (runs on podium, not on this service) |
| Podium Connector Architecture | `podium/docs/architecture.md §11` in the separate conductor product repository |
This document describes all external behaviors of the conductor service: website pages and proxy routing, account APIs, external login, device authorization processes, PostgreSQL data format, request rate limits, the `/connect/v1` outbound tunnel and frame protocol. The login commands, persistence settings, and reconnection behaviors on the podium side are covered by the podium documentation; this document only references them at the protocol interface.
## 1. General Conventions
### 1.1 Address and Source
- The service process binds to only one address (`--host` / `--port`, default `127.0.0.1:8420`);
  External site sources are declared separately with `--public-url`, which determines verification links, `web_url` / `app_base_url` in the service list, and Origin checks. `public-url` only allows the scheme/host(/port) form—paths, queries, and fragments are all rejected; non-loopback hosts must use HTTPS (loopback localhost / 127.x / ::1 allow plain HTTP for local development).
- All entry points that are externally restricted require HTTPS/WSS; the conductor does not initiate any inbound connections toward podium, and podium only connects out via a single `/connect/v1` outbound WebSocket.
- The client IP is always taken from the conductor's direct transport peer, without reading any forwarded headers.
### 1.2 Request and Response Patterns
- **The JSON request body rules in this section only restrict conductor's own JSON API** (§3 Account API).
  and §4 Device Authorization). Website page returns HTML (§2.1); '/p/{service_id}' proxy path
  Forwarding to '/connect/v1' is podium's static resources, any HTTP request/responder, and
  WebSocket messages (§2.2, §7) have data forms determined by upstream content and are not bound by JSON rules.
- Account API When there is a request body or response body, both are JSON. Defines the request field's acceptance
  Mouth**Does not accept fields not listed** (400 upon receipt). Except for fields explicitly marked as optional by the interface, list them
  The field must exist and be of the correct type (string fields receiving non-strings are also 400). Request field annotation
  "None" **write interface**
  ('POST /logout' and two 'DELETE') do not define any request fields: no request body or tape
  An empty JSON object '{}' can be accepted, and the attached request body will be accepted once any field (or not JSON).
  Object) that is, returns 400. **Read interface (GET) does not read the request body** — the attached request body is
  Ignore, request accepted as usual (read path without validation). Successfully responded to annotation 204 No response
  Body.
- The time is unified as 'YYYY-MM-DDTHH:MM:SS.sssZ' (fixed three millisecond bits 'Z', not written).
  ` 00:00`); The resource primary key is UUID text.
- Unified form of error response '{"error": {"code": ..., "message": ...}} ', all English text:
| Status | code | Common Sources |
  |---|---|---|
  | 400 | `bad_request` | Request body format, illegal parameters, malformed proxy path |
  | 401 | `unauthorized` | Missing credentials, expired or revoked Cookie/token |
  | 403 | `forbidden` | Origin mismatch, internal endpoint accessed via proxy |
  | 404 | `not_found` | Resource does not exist; **cannot distinguish between resources of other accounts and non-existent resources for this account** |
  | 409 | `conflict` | Email already registered, device code already used, existing authorization |
  | 429 | `too_many_requests` | Request limit exceeded; includes `Retry-After` (remaining seconds, at least 1) |
  | 502 | `upstream_error` / `protocol_error` | Identity provider temporarily unavailable, local forwarding failed, frame protocol violation (proxy path) |
  | 503 | `service_offline` / `busy` | Service offline, concurrency limit reached |
  | 504 | `upstream_timeout` | Timeout during forwarding stage |
- Logs and error messages do not contain any credentials; paths with user_code have that segment replaced with `{redacted}` in the logs.
- Verification only occurs at write entry points (registration, login, device code creation, remote configuration); read paths only perform an "existence check" (returning 404 if not found) and do not repeat the verification.
### 1.3 Authentication Methods
| Credential | Form | Validity Period | Applicable To |
|---|---|---|---|
| Website Session | Host Cookie `conductor_session`, HttpOnly / Secure / SameSite=Lax / Path=/ | 7 days after password or external login issuance, fixed expiration, access does not extend it | Website pages, account API, proxy paths |
| Personal Access Token (PAT) | `Authorization: Bearer <token>` | 30 days after password, external-login, or approved device-login issuance | Account API (`/me`, `/services`), reverse-token issuance, client-token issuance, current PAT revocation |
| Reverse Token | `Authorization: Bearer <token>` | Valid until replaced or the device is deleted | `/connect/v1`, `DELETE /api/conductor/devices/{device_id}` (device self-deletion) |
| Client Token | `Authorization: Bearer <token>` | The earlier of one hour after issuance and the parent PAT expiry | Proxy paths for exactly one service |
| Team IAM Credential | `Authorization: Bearer ei_<credential-uuid>.<random>` | The configured expiration time, unless the credential is revoked earlier or the IAM account is disabled | Team API operations allowed by the credential permissions for exactly one team; `tasks:read` also permits Team Podium observation |
- Account APIs accept the credential types stated by their endpoint. Personal-service proxy requests with an `Authorization` header validate only a client token. Team Podium proxy requests accept a member PAT or an IAM credential with `tasks:read`. Proxy requests without that header may use the website Cookie; Team targets additionally require current Team membership.
- Website users obtain only the session Cookie. Podium obtains a PAT from the device-code process, uses that PAT to register, and stores the returned reverse token for the tunnel. Native clients obtain a PAT from password or external App sign-in, list services with it, and request a separate client token for each service they open.
- When a proxy request supplies an `Authorization` header and Site rejects that Bearer credential as expired, revoked, the wrong type, or otherwise invalid, the 401 response includes `WWW-Authenticate`. Personal targets use realm `conductor-proxy`; Team targets use realm `conductor-team-proxy`. A request without an `Authorization` header uses website Cookie authentication and does not receive this marker when its website session is rejected. Native clients use the marker to distinguish Site authentication failure from a 401 returned by the proxied Podium API.
- Credentials only store the SHA-256 digest; the original text appears only once in the issuance response; expired entries are cleaned up conveniently during write transactions, and reads are determined by `expires_at` (this is part of authentication, not resource validation).
- Passwords are stored using the standard library `hashlib.scrypt` (random 16-byte salt, n=32768, r=8, p=1, dklen=32) for salt and digest; login attempts with unknown emails also perform an equivalent scrypt calculation once, ensuring that neither response content nor timing leaks whether the account exists.
### 1.4 Browser Origin Rules
**Data modification requests** carrying cookies (POST / PUT / DELETE / PATCH, overriding account API and proxy paths) must include an `Origin` header that matches the site origin (default ports normalized for comparison); requests that are missing or mismatched will return 403. WebSocket handshakes initiated by the browser (with session cookies) also validate the Origin. Native-client and Podium Bearer requests do not carry cookies and are not affected by this rule.
## 2. Pages and Proxy Routing
### 2.1 Website Page (No server-side session logic, the page calls the account API itself in the browser)
| Path | Page | Description |
|---|---|---|
| `/` | Product Home | Introduction plus account navigation; calls `GET /api/conductor/me`, shows the account and Services for 200, Sign in for 401, and a retry action for other failures |
| `/login`, `/register` | Account Page | Login page lists external login methods according to configuration; both pages support `?next=` to redirect back to the original page |
| `/app-login/{provider}` | App External Login Confirmation | Confirms the provider selected in C Major before starting external authentication; accepts one `state` and one `code_challenge` query value |
| `/services` | Services List | Page calls `GET /api/conductor/me` itself, redirects to `/login?next=` if 401 |
| `/activate?code=<user_code>` | Device Authorization Confirmation | Login first if not logged in; approval must be done via POST, not GET |
| `/site/{asset}` | Page Resources | CSS / JS / fonts; only files within the site directory, out-of-bounds or non-existent files return 404 |
The standard page responses carry `Cache-Control: no-cache`, so a change is visible on the next reload. `/app-login/{provider}` carries `Cache-Control: no-store` because its query contains a short-lived App login request.
### 2.2 Personal Service and Team Podium Proxy Routing
`proxy_target_id` identifies either a personal service or one managed Team Podium instance. Unknown targets and targets unavailable to the authenticated caller return 404.
| Path | Method | Action |
|---|---|---|
| `/p/{proxy_target_id}` | GET | Redirect to `/p/{proxy_target_id}/web/` |
| `/p/{proxy_target_id}/web` | GET | Same as above (relative resource paths must land in a directory with a trailing slash) |
| `/p/{proxy_target_id}/web/{tail}` | GET / HEAD | musical static resources, forwarded to local `/web/{tail}` |
| `/p/{proxy_target_id}/api/{tail}` | GET / HEAD / POST / PUT / PATCH / DELETE | Podium public API, forwarded to local `/api/{tail}`; tails starting with `internal/`, `conductor/`, or `managed/` return 403 directly |
| `/p/{proxy_target_id}/ws/client` | GET (upgrade) | Real-time client events from the selected personal service or Team instance |
| `/p/{proxy_target_id}/ws/terminal` | GET (upgrade) | Personal services only; Team targets return 403 |
| `/p/{proxy_target_id}/{others}` | Any | `ws` / `ws/*` explicitly 403; others 404 |
- Personal-service authentication: website session Cookie or a client token bound to the requested service. A supplied but invalid Bearer returns 401 with `WWW-Authenticate: Bearer realm="conductor-proxy"`; a valid client token used for another service returns 404. A PAT or reverse token is not accepted for a personal-service target. If the service is offline, return 503 `service_offline`; if concurrency is full, return 503 `busy`. When an API path receives a method not on the allowed list, respond with 405 (still using the unified error format, with code set to `bad_request`).
- Team authentication: a current member may use a website session or PAT. Team IAM requires `tasks:read`. The selected target is resolved directly to its managed instance; internal addresses and managed credentials are never returned or forwarded to the caller. Revocation, expiry, membership removal, or loss of a required permission stops open Team HTTP responses and event WebSockets.
- Team session and task writes under `/api/sessions` return 403 `team_gateway_required`. This includes first tasks, follow-up tasks, cancellation, answers, and local queue-run actions. New or unknown write paths are denied by default, so another execution entry cannot bypass Team task acceptance.
- Non-execution writes use an explicit list. Personal members may record opened sessions and request file downloads. Uploads require `tasks:create`; Podium configuration resources require `config:write`. An IAM credential containing only `tasks:read` remains read-only and cannot send these writes.
- Task responses identify the assigned `instance_id`. Clients match it to `GET /teams/{team_id}/podiums` before opening `/ws/client`, so events come from the instance executing that task instead of an arbitrary Team instance.
- **Malformed paths are rejected before routing (400)**: if the original path contains encoded slashes (`/`), backslashes (literal or `\`), empty path segments (`//`), or `.` / `..` segments (including percent-encoded variants), it is rejected; the connector performs a second check on the local path using the same rules.
## 3. Account API
Prefix `/api/conductor`. Unless otherwise stated, the request body must be a JSON object and contain only the listed fields.
| Method & Endpoint | Request Fields | Success Response | Failure |
|---|---|---|---|
| `POST /register` | `email:string, password:string` | 201 `{"user":{"id","email"}}`   Session Cookie | 400 (email format / password length), 409 Email already registered, 429 |
| `POST /login` | `email:string, password:string` | 200 Same as above   Session Cookie | 401 (wrong password or email does not exist, same message), 429 |
| `POST /logout` | None | 204, session immediately deleted, Cookie expired | 401 |
| `GET /me` | None | 200 `{"user":{"id","email"}}` | 401 |
| `GET /services` | None | 200 `{"items":[...]}` | 401 |
| `POST /app-tokens` | `email:string, password:string` | 201 `{"token","expires_at","user":{"id","email"}}` | 401, 429 |
| `POST /app-tokens/exchange` | `code:string, code_verifier:string` | 201, same account-token response as `POST /app-tokens` | 400, 401 for an unknown, expired, used, or mismatched code; 429 |
| `DELETE /app-tokens/current` | Bearer | 204, current token immediately invalid | 401 |
| `POST /reverse-tokens` | PAT; `device_name:string, registration_key:string` | 201 on first registration or 200 on retry; `{"device_id","service_id","reverse_token"}` | 400, 401, 404, 429 |
| `POST /services/{service_id}/client-tokens` | PAT; no request fields | 201 `{"client_token","service_id","expires_at"}` | 400, 401, 404, 429 |
| `DELETE /devices/{device_id}` | Cookie (account owner) or the device's reverse token | 204, deletes the device, service, and client tokens and immediately disconnects their active connections | 400, 401, 404 |
Supplementary caliber:
- **Write-time validation**: The email must be a valid address (one `@`, domain with a dot, maximum 254 characters) after trimming leading and trailing spaces and converting to lowercase; the password length must be 12–128 characters; `device_name` and service display name 1–80 characters.
- Entries of `GET /services` are sorted by `name, id` and only include services of the current account:
  ```json
  {
    "items": [
      {
        "id": "<service_id UUID>",
        "device_id": "<device_id UUID>",
        "name": "Study MacBook",
        "online": true,
        "last_seen_at": "2026-11-23T10:00:00.000Z",
        "web_url": "<public-url>/p/<service_id>/web/",
        "app_base_url": "<public-url>/p/<service_id>"
      }
    ]
  }
  ```

`online` comes from the active connections registry and does not have a boolean column; `last_seen_at` indicates the most recent tunnel connection time, and is `null` if it has never connected.
- Logging out of the website causes the corresponding session to become invalid immediately. Deleting a device through the website, or signing out that Podium through its local interface (see podium/docs/api.md §22.4), deletes the device row in one transaction, cascades to its service row, and closes the active connection. Podium device-code login, including re-login, only issues a new PAT; it does not create or replace a device or service. The first reverse-token registration creates the device and service IDs. A retry with the same registration key retains those IDs while replacing the reverse token. Registering after the device has been deleted creates new IDs.
- Account and service ownership are based on the conductor database; IDs reported by podium itself are not considered in the determination.
### 3.1 Public Site Status
`GET /api/conductor/status` returns the Site process status and the web sign-in methods enabled on this instance. It does not require authentication and returns the same response when a Cookie or Bearer token is present. Query parameters and request bodies are ignored. A successful response is JSON with `Cache-Control: no-store` and does not create a session or set a Cookie.

The response has the following required fields. None of these fields are `null`.

| Field | Type | Description |
|---|---|---|
| `status` | string | Currently always `ok`. It means that the Site process handled this request successfully. It does not report database or external identity provider availability. |
| `login_methods` | array of objects | Web sign-in methods in password, Google, GitHub, and OIDC order. Password is always present; external providers are present only when enabled. |
| `login_methods[].id` | string | Stable identifier that is unique within the array. Current values are `password`, `google`, `github`, and `oidc`. |
| `login_methods[].flow` | string | `password` for the email and password form, or `browser_redirect` for an external provider. |
| `login_methods[].display_name` | string | Text to display to the user. The password method uses `Email and password`; an OIDC display name contains 1–64 characters and defaults to `SSO`. |
| `login_methods[].start_path` | string | Same-origin absolute path used to start sign-in. It starts with exactly one slash and has no scheme, host, query, or fragment. |

An instance with OIDC enabled can return:

```json
{
  "status": "ok",
  "login_methods": [
    {
      "id": "password",
      "flow": "password",
      "display_name": "Email and password",
      "start_path": "/api/conductor/login"
    },
    {
      "id": "oidc",
      "flow": "browser_redirect",
      "display_name": "Team SSO",
      "start_path": "/api/conductor/auth/oidc/start"
    }
  ]
}
```

For `flow: "password"`, send a JSON object containing `email:string` and `password:string` to `start_path` with POST. A successful request creates the website session described in §1.3.

For `flow: "browser_redirect"`, website login sends an empty JSON object to `start_path` with a same-origin POST. The optional `next:string` field follows the rules in §3.2. Open the returned `authorization_url` in the same browser session. A successful website callback creates a website session.

C Major starts the same provider through `/app-login/{provider}` instead. It supplies an App state and S256 PKCE challenge, receives a one-time code through the fixed App callback, and exchanges that code for the PAT described in §1.3. The complete request format is defined in §3.2.

Clients should process methods in response order and ignore unknown response fields. They must ignore methods whose `flow` they do not support or whose `start_path` does not meet the same-origin path constraints above.

An unexpected request handling failure returns HTTP 500 with `{"error":{"code":"internal_error","message":"internal server error"}}`. A connection failure, timeout, non-200 response, or invalid response means that Site status is unknown; it does not mean that the instance has no sign-in methods.

### 3.2 External Login API
See §3.1 Public Site Status when a client needs to discover every enabled web sign-in method, including password, before sign-in.

The API path prefix is `/api/conductor/auth`, and the provider ID only allows `google`, `github`, `oidc`. The three providers are configured separately; all are off by default. All responses carry `Cache-Control: no-store`, and callback redirects also carry `Referrer-Policy: no-referrer`.

App state, App PKCE verifier, and one-time login code are each generated from 32 independent random bytes and encoded as unpadded base64url strings of 43 characters. The App challenge is `base64url(SHA256(ASCII(code_verifier)))`; only S256 is supported. These App values are independent from the provider state and the provider PKCE values.

`GET /app-login/{provider}` requires exactly one `state` and one `code_challenge` query value in that format. An enabled provider returns a confirmation page containing `Continue to C Major with {display_name}`. Authentication starts only after the user selects Continue. Invalid parameters return 400, and an unknown or disabled provider returns 404. The page uses `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and frame-embedding protection.

| Method & Endpoint | Input | Success Response | Failure |
|---|---|---|---|
| `GET /providers` | None; no authentication required | 200 `{"providers":[{"id":"...","display_name":"..."},...]}`; sorted by Google, GitHub, OIDC, only enabled items listed | 200 with an empty array if no items are enabled |
| `POST /{provider}/start` | Same-origin browser request; either the website object with optional `next:string`, or `{"app":{"state":string,"code_challenge":string}}` with no other fields | 200 `{"authorization_url":"..."}`; browser binds cookie for 10 minutes | 400 for invalid input, 403 if Origin is missing or mismatched, 404 if provider unknown or not enabled, 429, 502 if identity provider temporarily unavailable |
| `GET /{provider}/callback` | Provider `state` in query string, and either a `code` or an `error`; optionally may include `iss` | Website success issues a session and redirects to the saved internal address; App success issues a one-time code and redirects to the fixed App address | 404 if provider unknown or not enabled; recognized failures use the matching website or App redirect; unrecognized or unbound requests return `/login?error=expired` |
| `POST /api/conductor/app-tokens/exchange` | Anonymous `application/json`; exactly `code:string, code_verifier:string` in the 43-character format | 201 `{"token","expires_at","user":{"id","email"}}` | 400 for invalid fields or encoding; 401 for an unknown, expired, used, or mismatched code; 429 |
List of providers and OIDC request initiation example:
```json
{"providers":[{"id":"oidc","display_name":"Team SSO"}]}
```

```http
POST /api/conductor/auth/oidc/start
Origin: https://conductor.example
Content-Type: application/json

{"next":"/services"}
```

App start and code exchange examples:

```http
POST /api/conductor/auth/oidc/start
Origin: https://conductor.example
Content-Type: application/json

{"app":{"state":"<43-character App state>","code_challenge":"<43-character S256 challenge>"}}
```

```http
POST /api/conductor/app-tokens/exchange
Content-Type: application/json

{"code":"<43-character one-time code>","code_verifier":"<43-character App verifier>"}
```

`next` only accepts `/services` or `/activate?code=<8-digit valid user_code character>`. If not provided, `/services` is used; other strings, additional query parameters, and external site addresses will also default to `/services`. A 400 error is returned if `next` is not a string or if undefined fields appear in the request. The login page must not redirect directly using the address in the callback query string.
Each time start generates 32-byte random numbers separately for state, PKCE verifier, and browser binding value. After base64url encoding without padding, they are all 43 characters long; OIDC also generates an independent nonce in the same format. The temporary cookie is named `__Host-conductor_login_<state>`, and its value is the browser binding text; its attributes are Path=/, Secure, HttpOnly, SameSite=Lax, no Domain, Max-Age=600. The state and cookie are stored in the database only as SHA-256 digests. Because the cookie name contains the state, multiple tabs in the same browser can complete login separately. After the request is consumed, the cookie is deleted using the same attributes.
The callback simultaneously verifies the provider ID, state, browser binding digest, validity period, as well as the issuer and client_id saved at initiation in the path. Matching records are read and deleted in a single transaction before requesting a token from the identity provider. Sessions cannot be issued if expired, binding does not match, or there are duplicate callbacks; if an external request fails midway, login must be restarted.
All authorization requests use the authorization code flow with S256 PKCE. The scopes for Google and custom OIDC are `openid email`, and they use a nonce; the scope for GitHub is `user:email`. Each method uses its exact callback URL:
| Provider | Callback URL |
|---|---|
| Google | `<public-url>/api/conductor/auth/google/callback` |
| GitHub | `<public-url>/api/conductor/auth/github/callback` |
| Custom OIDC | `<public-url>/api/conductor/auth/oidc/callback` |
Google and custom OIDC obtain authorization, token, and JWKS addresses through discovery. The ID Token only accepts RS256 and uses the JWKS returned by discovery to verify the signature; if the `kid` is unknown, the JWKS is re-read once. Verification requires a non-empty `sub`, matching `iss`, `aud` containing the client_id, and the nonce to be the same as in this request. When `aud` has multiple values, `azp` must be provided, and once provided, its value must equal the client_id. `exp` and `iat` must be finite values, and if `nbf` exists, it must also be a finite value; a 60-second clock skew is allowed when checking expiration time, future issuance time, and valid-from time.
The custom OIDC discovery URL is `<issuer without trailing slash>/.well-known/openid-configuration`. When creating an account for the first time, first use a valid email from the ID Token where `email_verified` is the boolean value `true`; if there is no such email, only request userinfo if the discovery provides an HTTPS userinfo_endpoint and the token response includes an access token. The `sub` in userinfo must exactly match the ID Token, and the email within it must also be valid with `email_verified` as the boolean value `true`; otherwise, the account cannot be created. GitHub uses a numeric user ID as the subject; when creating an account for the first time, choose the primary and verified email from the email interface. External access tokens, ID tokens, and authorization codes are neither written to the database nor returned to the browser.
Upon the first successful login, search for the local account based on the verified `(issuer, subject)`. If there is an existing mapping, retain the original local email. If there is no mapping, the provider must supply a verified email that passes the existing email format check; the server will create `users` and `external_identities` in a single transaction. If the email already belongs to another local account, the server does not automatically link the two accounts, but returns `account_exists`, and the user must log in using the existing method for that email.

A successful website request issues a website session. A successful App request creates a random one-time code that expires after 60 seconds, stores only its SHA-256 digest, clears the temporary binding cookie, and redirects with 303 to `cc.impush.conductor.cmajor:/signin?state=<App state>&code=<code>`. It does not create a website session. The App then submits the code and its verifier to `/api/conductor/app-tokens/exchange`. A successful exchange returns the same 30-day account-token response as password token issuance.
A failed website authentication request returns 303 to `/login?error=<code>&next=<saved-path>`. The login page only displays the fixed English text according to the table below, and unknown error codes do not display the text provided by the URL:
| error | Sign-in Page Copy |
|---|---|
| `cancelled` | `Sign-in was cancelled.` |
| `expired` | `Sign-in expired. Try again.` |
| `email_required` | `A verified email address is required.` |
| `account_exists` | `Use your existing sign-in method for this email.` |
| `provider_error` | `Sign-in failed. Try again.` |
When the identity provider returns `access_denied`, use `cancelled`; for other provider errors, use `provider_error`. If the requested callback cannot be confirmed, it does not accept the `next` in the query string, and does not issue a session, uniformly returning `/login?error=expired`. After the provider is closed, the unfinished callbacks of that provider also return 404 and do not exchange tokens.

For a verified App request, the same fixed errors redirect to `cc.impush.conductor.cmajor:/signin` with exactly one matching `state` and one `error`. The possible error values are `cancelled`, `email_required`, `account_exists`, and `provider_error`. Unknown, expired, or incorrectly bound requests continue to use `/login?error=expired`; no callback query value can choose a different App return address.
## 4. Podium Equipment Authorization
Process: podium applies for an authorization code → user opens the verification link in a logged-in browser to confirm → podium polls to get a one-time approval payload. `device_code` is a 32-byte random value URL-safe encoded (only storing the digest); `user_code` is an independent 8-character easy-to-read random string (alphabet excludes `I/L/O/0/1` to prevent miscopying). Authorization code expires in 5 minutes; `interval_seconds` is fixed at 3 seconds.
| Method & Endpoint | Request Fields | Successful Response | Failure |
|---|---|---|---|
| `POST /device-codes` | `device_name:string` (1–80 characters) | 201 `{"device_code","user_code","verification_url","expires_at","interval_seconds":3}`; `verification_url` = `<public-url>/activate?code=<user_code>` | 400, 429 |
| `GET /device-codes/{user_code}` | Cookie (read-only query for confirmation page only) | 200 `{"device_name","expires_at"}` | 401, 404 (code does not exist or expired), 429 |
| `POST /device-codes/approve` | Cookie; `user_code:string` | 204, status pending → approved | 400 (unknown/expired), 401, 409 (already used), 429 |
| `POST /device-codes/poll` | `device_code:string` | 200 `{"status":"pending"}`; after approval, returns once `200 {"status":"approved","token","expires_at","user":{"id","email"}}` | 400, 404 (expired/unknown), 429 |
- `poll` consumes an approved authorization using only the private `device_code` and creates one PAT in the same transaction. It does not create a device or service. A response that is lost cannot be retrieved; the Podium must start a new login.
- Device name display and authorization scope explanation are completed on the confirmation page (`GET /device-codes/{user_code}`), and the user must click confirm to approve; the URL opened from the menu only contains `user_code`, not `device_code`.
- `POST /reverse-tokens` hashes the canonical 43-character `registration_key` supplied by Podium. A retry with the same user and key retains the device and service IDs, issues a new reverse token, invalidates the previous reverse token, and disconnects its tunnel. The same key owned by another account returns 404.
- `POST /services/{service_id}/client-tokens` verifies that the service belongs to the PAT owner. A parent PAT revocation or service deletion cascades to its client tokens and closes their active HTTP and WebSocket flows; WebSockets close with code 1008. These two successful issuance responses carry `Cache-Control: no-store`.
## 5. Request Limit
Fixed time window: Counting starts as soon as a request arrives (successful requests are also counted). The window is aligned with full-cycle time points. Requests exceeding the limit will return 429 with `Retry-After` (remaining seconds of the window). The counting key is `SHA-256(scope   ':'   normalized subject)`; for non-logged-in emails, counting is based on the normalized address, without revealing whether the account exists. Expired entries are deleted within the same counting transaction.
| scope | Subject | Limit |
|---|---|---|
| `register_ip` | IP | 5 times per hour |
| `login_email` | Normalized email | 10 times per 15 minutes (combined for website password login and password-based PAT issuance) |
| `login_ip` | IP | 60 times per 15 minutes (combined for website password login, password-based PAT issuance, App code exchange, and external login initiation) |
| `device_create_ip` | IP | 5 times per 10 minutes |
| `device_info_ip` | IP | 20 times per 10 minutes |
| `device_poll_code` | Device code | 1 time per 3 seconds |
| `device_poll_ip` | IP | 120 times per 10 minutes |
| `device_approve_user` | Account ID | 10 times per 10 minutes |
| `reverse_token_pat` | PAT | 30 times per minute |
| `client_token_pat` | PAT | 30 times per minute |
## 6. Database
The service requires `CONDUCTOR_SERVICE_DATABASE_URL`, using the
`postgresql://` or `postgres://` URL form, and stores all data in the selected
database's `public` schema. Each process owns one asyncpg pool with one initial
connection and at most ten connections. New connections run
`SET search_path TO public`, and transactions use PostgreSQL's default
`READ COMMITTED` isolation. UTC time is standardized as
`YYYY-MM-DDTHH:MM:SS.sssZ`; account records use text UUIDs and team
records use PostgreSQL UUID columns; credentials and sessions store only
digests where their table definition requires a digest.

The table below describes the account, sign-in, device, and proxy records.
Team records are summarized in §9.2 and are fully defined by
`20261208_0004_enterprise_foundation.sql` and `20261209_0004_team_conversion.sql`
under `database/changes/`. Columns marked with
`COLLATE "C"` use
byte-by-byte PostgreSQL text ordering. All columns are `NOT NULL` except
`device_codes.user_id`, `services.last_seen_at`,
`external_login_requests.nonce`, `external_login_requests.app_state`, and
`external_login_requests.app_code_challenge`. The two App request fields must
either both be null or both contain canonical 43-character base64url values.

| Table | Fields (Full Definition) | Purpose |
|---|---|---|
| `meta` | `key TEXT COLLATE "C" PRIMARY KEY`; `value TEXT COLLATE "C"` | Metadata; contains `('schema_version', '6')` |
| `users` | `id TEXT COLLATE "C" PRIMARY KEY`; `email TEXT COLLATE "C" UNIQUE`; `password_salt BYTEA`; `password_hash BYTEA`; `created_at TEXT COLLATE "C"` | Accounts |
| `web_sessions` | `id_hash BYTEA PRIMARY KEY`; `user_id TEXT COLLATE "C" REFERENCES users(id) ON DELETE CASCADE`; `created_at TEXT COLLATE "C"`; `expires_at TEXT COLLATE "C"` | Website sessions, valid for 7 days after issuance |
| `app_tokens` | `token_hash BYTEA PRIMARY KEY`; `user_id TEXT COLLATE "C" REFERENCES users(id) ON DELETE CASCADE`; `created_at TEXT COLLATE "C"`; `expires_at TEXT COLLATE "C"` | PATs, valid for 30 days after issuance |
| `device_codes` | `code_hash BYTEA PRIMARY KEY`; `user_code_hash BYTEA UNIQUE`; `device_name TEXT COLLATE "C"`; `status TEXT COLLATE "C" CHECK(status IN ('pending','approved','consumed'))`; `user_id TEXT COLLATE "C" REFERENCES users(id) ON DELETE NO ACTION` (nullable); `created_at TEXT COLLATE "C"`; `expires_at TEXT COLLATE "C"` | Device authorization, valid for 5 minutes; `user_id` is written on approval |
| `devices` | `id TEXT COLLATE "C" PRIMARY KEY`; `user_id TEXT COLLATE "C" REFERENCES users(id) ON DELETE CASCADE`; `token_hash BYTEA UNIQUE`; `registration_key_hash BYTEA UNIQUE CHECK(length(registration_key_hash) = 32)`; `name TEXT COLLATE "C"`; `created_at TEXT COLLATE "C"` | Podium identity, reverse-token digest, registration-key digest, and display name |
| `services` | `id TEXT COLLATE "C" PRIMARY KEY`; `device_id TEXT COLLATE "C" UNIQUE REFERENCES devices(id) ON DELETE CASCADE`; `user_id TEXT COLLATE "C" REFERENCES users(id) ON DELETE CASCADE`; `name TEXT COLLATE "C"`; `created_at TEXT COLLATE "C"`; `last_seen_at TEXT COLLATE "C"` (nullable) | One service per Podium; online status comes only from the active connection registry |
| `client_tokens` | `token_hash BYTEA PRIMARY KEY CHECK(length(token_hash) = 32)`; `pat_hash BYTEA REFERENCES app_tokens(token_hash) ON DELETE CASCADE`; `service_id TEXT COLLATE "C" REFERENCES services(id) ON DELETE CASCADE`; `expires_at TEXT COLLATE "C"` | One service-specific client credential and its parent PAT |
| `rate_limits` | `scope TEXT COLLATE "C"`; `subject_hash BYTEA`; `window_started_at TEXT COLLATE "C"`; `attempts INTEGER`; `PRIMARY KEY(scope, subject_hash)` | §5 fixed-window request count |
| `external_identities` | `issuer TEXT COLLATE "C"`; `subject TEXT COLLATE "C"`; `user_id TEXT COLLATE "C" REFERENCES users(id) ON DELETE CASCADE`; `created_at TEXT COLLATE "C"`; `PRIMARY KEY(issuer, subject)` | Exact association between an external identity and a local account |
| `external_login_requests` | `state_hash BYTEA PRIMARY KEY CHECK(length(state_hash) = 32)`; `browser_hash BYTEA CHECK(length(browser_hash) = 32)`; `provider TEXT COLLATE "C" CHECK(provider IN ('google','github','oidc'))`; `issuer TEXT COLLATE "C"`; `client_id TEXT COLLATE "C"`; `verifier TEXT COLLATE "C" CHECK(length(verifier) = 43)`; `nonce TEXT COLLATE "C" CHECK(nonce IS NULL OR length(nonce) = 43)` (nullable); `next_path TEXT COLLATE "C"`; `app_state TEXT COLLATE "C"` (nullable); `app_code_challenge TEXT COLLATE "C"` (nullable); `expires_at TEXT COLLATE "C"` | One-time external login request, valid for 10 minutes; `nonce` is NULL for GitHub; App fields distinguish an App request from a website request |
| `app_login_codes` | `code_hash BYTEA PRIMARY KEY CHECK(length(code_hash) = 32)`; `user_id TEXT COLLATE "C" REFERENCES users(id) ON DELETE CASCADE`; `code_challenge TEXT COLLATE "C" CHECK(code_challenge ~ '^[A-Za-z0-9_-]{43}$')`; `expires_at TEXT COLLATE "C"` | One-time App login codes, valid for 60 seconds; only the code digest is stored |

Indexes: `idx_web_sessions_user ON web_sessions(user_id)`,
`idx_app_tokens_user ON app_tokens(user_id)`,
`idx_devices_user ON devices(user_id)`,
`idx_services_user ON services(user_id, name, id)`,
`idx_client_tokens_pat ON client_tokens(pat_hash)`,
`idx_client_tokens_service ON client_tokens(service_id)`,
`idx_client_tokens_expires ON client_tokens(expires_at)`,
`idx_external_identities_user ON external_identities(user_id)`,
`idx_external_login_requests_expires ON external_login_requests(expires_at)`,
and `idx_app_login_codes_expires ON app_login_codes(expires_at)`.

### 6.1 Schema initialization

The current `schema_version` is `6`. Before the HTTP listener opens, the
service begins a `READ COMMITTED` transaction, sets the local search path to
`public`, and runs `SELECT pg_advisory_xact_lock(842001::bigint)`. It queries
`pg_catalog.pg_class` and `pg_catalog.pg_namespace` for the 30 required table
names: the twelve account and proxy tables above plus the eighteen Team
tables listed in §9.2.

- If none of the names exist, the service creates every table and index and
  inserts `meta('schema_version', '6')` in the same transaction.
- If any name exists, all 30 names must exist as ordinary tables and `meta`
  must contain schema version `6`.
- A missing table, a name used by another PostgreSQL object type, a missing
  version row, or an unsupported version stops startup before the listener
  opens.
- A connection or initialization failure rolls back the transaction. A later
  start obtains the lock and checks the schema again.

The release database migration job applies ordered scripts in
`database/changes/` before the service starts. It recognizes an applied script
by its file name, so a script that a release tag shipped is never renamed or
changed; a change is a new script. The
`20261201_0002_app_login_codes.sql` script upgrades schema version 1 to version
2 in one transaction by adding the two App fields to
`external_login_requests`, creating `app_login_codes` and its expiry index,
updating `meta`, and recording the migration name. The service itself only
creates an empty schema or verifies an existing schema; it does not upgrade an
existing schema during startup.
`20261201_0003_service_tokens.sql` then upgrades version 2 to version 3 by
adding the required registration-key digest to `devices`, creating
`client_tokens`, and adding its PAT, service, and expiry indexes.
`20261208_0004_enterprise_foundation.sql` upgrades version 3 to version 4 by
adding tenant, IAM, LLM endpoint, image, volume, runtime,
session, task, request-key, answer, and scale-operation records under
Enterprise names. `20261209_0004_team_conversion.sql` brings that schema to Team
names before script 0005 uses them. It removes the business rows and the
registered runtime images, keeps Site accounts and personal services, renames
the tables, columns, functions, triggers, constraints, indexes, and sequences,
replaces the bodies of the two trigger functions, and creates
`team_memberships`.
`20261210_0005_runtime_image_config.sql` upgrades version 4 to version 5 by
adding `site_config` for dynamic site settings, `site_admin_tokens` for site
administration credentials, and `team_upgrade_operations` for rolling
runtime image upgrades.
`20261210_0006_team_memberships.sql` upgrades version 5 to version 6. It
gives each retained Site user without a membership one
`user_default_team` Owner membership. Reapplying its initialization keeps
existing Team rows unchanged.

The database itself must exist before the process starts. The service does not
read, import, or delete the former SQLite database and has no SQLite migration
path. An empty PostgreSQL deployment therefore begins without accounts,
sessions, tokens, device authorizations, devices, or services. Users and
clients must authenticate and authorize their devices again.

### 6.2 Transaction rules

- Account registration uses the `users.email` unique constraint and
  `INSERT ... ON CONFLICT(email) DO NOTHING RETURNING id` to determine whether
  the response is 201 or 409. The new user, `user_default_team`, and Owner
  membership commit together.
- Successful session, PAT, App-code, and device-code issuance locks the user
  row and checks `team_memberships` in the same transaction. If no membership
  exists, it creates one default Team and Owner membership before writing the
  usable credential. Concurrent logins therefore cannot create duplicate
  default Teams. Any existing member or Owner relationship prevents default
  Team creation.
- External account creation runs in one `READ COMMITTED` transaction. It takes
  transaction advisory lock
  `(8421, hashtext(jsonb_build_array($1::text, $2::text)::text))`, with issuer
  and subject bound in that order. The JSON array preserves the boundary
  between the two values. After obtaining the lock, the service checks the
  full issuer and subject, inserts the user only when the email is unused, and
  then inserts the identity and its initial Team membership. Any failure rolls
  back all related rows.
- External login request consumption locks the matching state row with
  `FOR UPDATE`. An expired request or a request saved for different provider
  settings is deleted. A browser digest mismatch leaves the request in place.
  A successful match deletes and returns the request once.
- App callback success deletes expired `app_login_codes` rows and inserts the
  new code digest, verified user ID, saved S256 challenge, and 60-second expiry
  in one transaction.
- App code exchange deletes and returns a row only when the code digest,
  computed S256 challenge, and expiry all match. It reads that user and writes
  the new `app_tokens` row in the same transaction. A wrong verifier does not
  consume the code, concurrent exchanges can succeed only once, and a token
  write failure restores the code through transaction rollback.
- Issuing a website session or PAT and deleting expired entries of the
  same type occur in one transaction. Authentication reads require
  `expires_at` to be later than the current time. Revocation deletes by digest.
- Device approval locks the matching user-code row with `FOR UPDATE` before
  changing a pending request to approved. Polling consumes an approved,
  unexpired device code with `DELETE ... RETURNING` and creates its PAT in the
  same transaction. A failed token insert restores the device code.
- Reverse-token registration locks the registration-key digest. It either
  creates one device and service or updates the existing reverse token while
  retaining both IDs. The PAT is checked again inside the transaction.
- Client-token issuance checks the PAT, PAT expiry, service owner, and service
  row in one transaction. It caps expiry at the parent PAT expiry and relies on
  cascading foreign keys for PAT revocation and service deletion.
- Device deletion reads its service ID and deletes the device in one
  transaction. The foreign key deletes the service. The active connection is
  closed only after the database operation succeeds.
- Each request-limit update takes transaction advisory lock
  `(8420, hashtext(scope))`, deletes expired rows for that scope, and inserts or
  increments the matching counter in one transaction. `RETURNING` determines
  whether the request remains within the configured limit.
## 7. Outbound Tunnel `/connect/v1` (`WS`, Reverse Token Bearer)
### 7.1 Connection Lifecycle
1. Handshake Authentication: The reverse token finds the `devices` row, then the device finds the unique `services` row;
   No token / token revoked / device has no services all result in 401.
2. Handshake Sequence: The podium first sends `hello` (reporting the local WebSocket single-message limit, `websocket_max_message_bytes`: a positive integer in bytes or `null` for unlimited), conductor replies with `ready` (carrying `service_id` and `protocol_version: 1`) after verification. Before registering the service as online, the conductor verifies the reverse token and service again under the device lock. A token replacement or device deletion completed during the handshake closes the socket with code 1008. `hello` waits for up to 60 seconds; frame violations are rejected with close code 1002.
3. A new connection for the same service replaces the old connection (the old connection is immediately closed, and any ongoing forwarding is aborted).
4. Liveness Determination: Both sides send a WebSocket ping every 20 seconds; no valid activity for 60 consecutive seconds is considered offline and cleaned up (the `online` field in the service list changes accordingly). Update `services.last_seen_at` upon connection.
5. Podium handles reconnection with 1/2/4/8/16/30-second delays and random jitter. If the handshake returns 401, Podium clears only the rejected reverse token, keeps the Site account PAT and registration key, and stops automatic connection attempts. The user must explicitly enable remote access again so Podium can request a replacement reverse token. Details are in `podium/docs/architecture.md §11` in the separate conductor product repository.
6. When the service is unavailable (offline), the conductor directly responds to new requests with 503, without queuing or replaying requests that may modify state.
### 7.2 Frame Format and Limitations
Each WebSocket message is a binary frame:
```text
4-byte big-endian unsigned integer = UTF-8 JSON header length | JSON header | raw data area
```
- JSON header up to 16 KiB, common fields: 'v' (always 1), 'id' (request frame is unique within the connection).
  UUID; 'hello' / 'ready' always means 'connection''), 'type'.
- HTTP's 'request_data' / 'response_data' data area can be up to 1 MiB per frame, with the request body and
  Response body is transmitted in blocks; There is no limit on the total number of request bodies (ultimately determined by Podium).
  'PODIUM_HTTP_MAX_BODY_BYTES' constraint, default 51 MiB, 50 MiB upload passable).
- HTTP **data to be writable** per request per direction is up to 8 MiB: client stops consumption and buffers reach the limit
  When conductor abandons the request stream (cuts off the client's response and sends it to Podium).
  'cancel(reason='client_disconnected')'), tunnel reads will not pause, and other requests will continue
  Interleaved forwarding; Downloads for continuous reads are not limited by the total number of response bodies.
- Up to 128 ongoing requests per connection; if exceeded, new requests return to 503 'busy'.
- 'ws_data' is not limited to 1 MiB: one data area carries a full client WebSocket
  Messages, with the upper limit being the number of bytes announced by 'hello' ('null' = same as local machine, no limit). conductor
  The receive limit for side '/connect/v1' therefore does not follow HTTP restrictions; Each request ID, each direction
  Only one complete message is read at a time, and the next message is read after downstream finishes to constrain queued memory. Exceeding the published amount
  When the positive integer limit is reached, close the corresponding client WebSocket (shutdown code 1009), without truncation or type change.
Frame type (the value of `headers` is a string or an array of strings — an array represents repeated headers with the same name, order preserved):
| `type` | Direction | Additional header fields | Data area | Meaning |
|---|---|---|---|---|
| `hello` | P→C | `websocket_max_message_bytes:int|null` | Empty | Podium reports the local WS single message limit |
| `ready` | C→P | `service_id:string, protocol_version:1` | Empty | conductor confirms it can receive proxy requests |
| `request_start` | C→P | `method, path, query, headers` | Empty | HTTP request starts; path has removed the '/p/{id}' prefix |
| `request_data` | C→P | None | Request body byte (≤1 MiB) | Request block |
| `request_end` | C→P | None | Empty | End of request body |
| `response_start` | P→C | `status:int, headers` | Empty | Local machine response status and header |
| `response_data` | P→C | None | Response body byte (≤1 MiB) | Response block |
| `response_end` | P→C | None | Empty | Response End |
| `ws_open` | C→P | `path, query, headers` | Empty | Client WS has been authenticated; headers only contain 'Sec-WebSocket-Protocol' (not provided as an empty object) |
| `ws_ready` | P→C | `status:101, subprotocol:string|null` | Empty | Local handshake completed; Returns only the protocol selected by podium |
| `ws_data` | Bidirectional | `opcode:'text'|' binary', direction:'to_podium'|' to_client'` | A complete WS message | Each frame corresponds exactly to one client message |
| `cancel` | C→P | `reason:'client_disconnected'|'upstream_timeout'` | None | Request canceled / client disconnected |
| `ws_close` | Bi-directional | `code:int, reason:string` | None | WebSocket closed (close code retained) |
| `error` | P→C | `code, message` | None | Single request forwarding failed |
### 7.3 Header and Query String Rules
**HTTP request headers are only forwarded if they are whitelisted** (header names are case-insensitive, multiple values preserve order):
`Accept`, `Accept-Language`, `Content-Type`, `Content-Encoding`, `Range`,
`If-None-Match`, `If-Modified-Since`, `If-Range`, `If-Match`,
`If-Unmodified-Since`, `Cache-Control`, `Pragma`.
All others are discarded—including `Host`, `Cookie`, `Authorization`, `Connection`,
`Transfer-Encoding`, `Forwarded`, `X-Forwarded-*`. When the connector makes a local request,
it sets `Host` to a fixed value, adds podium’s own local Basic / API Token (if not configured, none is included),
and enforces `Accept-Encoding: identity`; the local target address is determined by the connector configuration, and any address information from the remote end is not trusted. Query string parameters named `token` (including percent-encoded) are removed, and all other parameters retain their original order.
**HTTP response headers whitelist only**: `Content-Type`, `Content-Encoding`, `Content-Language`, `Content-Disposition`, `Cache-Control`, `ETag`, `Last-Modified`, `Expires`, `Accept-Ranges`, `Content-Range`, `X-Podium-Cache`, `Retry-After`, `Location`. All others are discarded — including `Set-Cookie`, connection-level headers, `Upgrade`, `WWW-Authenticate`, `Access-Control-*`, etc. The upstream `Content-Length` is always removed: the conductor determines the transfer method based on actual streaming output; `HEAD`, 204, and 304 do not send a response body. The connector does not decompress the native response body; `Content-Encoding` is forwarded intact along with the original bytes.
**`Location` rewrite in two steps**:
1. Connector: Absolute URLs pointing to the local machine in the response are first converted to local relative paths starting with `/`; absolute URLs pointing to other hosts are sent as is.
2. Conductor: Relative references are resolved according to the original request path, prefixed with `/p/{service_id}`, and the target must be a path allowed by §2.2; absolute URLs to other hosts are rejected and a 502 `upstream_error` is returned.
### 7.4 Timeouts and Error Mapping
- **Idle Timeout** (reclock every time a valid data block is received, without setting a total duration for the entire request):
  No request block or request_end → for 120 consecutive seconds after 'request_start'
  'cancel(reason='upstream_timeout')' and return to 504; 'request_end' after 120 seconds, none at all
  'response_start' → 504; 'response_start' followed by unresponsive blocks for 120 seconds
  'response_end' → Cut off client response concurrent 'cancel' (the response header has been sent and cannot be changed).
  Status code). 'ws_open' 20 seconds after 'ws_ready' → client handshake returns 504; after successful handshake
  No message idle timeout; only the survival rule in §7.1 is used.
- **Code mapping of 'error' frames to status** (mapping only when the response header is not issued; if it has been issued, only
  Terminate the response stream): 'busy' → 503, 'upstream_timeout' → 504, 'upstream_error'
  → 502, 'protocol_error' → 502, 'service_offline' → 503; unknown code press
  'upstream_error' processing.
- **Client actively disconnects**: conductor sends 'cancel(reason='client_disconnected')',
  No more writing HTTP responses.
- Frame protocol breach (format / order / over-limit) is considered fatal: the entire tunnel session is closed, service returns
  Offline, podium enters reconnection.
- The log does not record the request, responder, or any credentials.
### 7.5 Local Path Whitelist (Second Check on Connector Side)
- HTTP: `/web` and `/web/{tail}` (GET/HEAD only), `/api/{tail}` common methods; `/api/internal/*` and local management `/api/conductor/*` are never forwarded; other paths (including `/ws/baton` and bound paths) are rejected.
- WebSocket: only `/ws/client` and `/ws/terminal`.
- Paths containing backslashes, empty segments (`//`), `.` / `..` segments are all rejected; on the conductor side, there is an additional §2.2 raw path name check, and both sides jointly enforce the path rules of §4 of the design document.
- `Sec-WebSocket-Extensions` is not forwarded, and WebSocket compression is not negotiated on either side.
## 8. Safety Rules Checklist
- Remote identities (website sessions and client tokens) are verified in the conductor; the local podium's Basic / API Token is unrelated to remote identities and is only attached by the connector on local requests.
- Services for other accounts respond with 404 just like non-existent services; deleting a device also returns 404 — no resource existence is leaked.
- Internal endpoints (`/api/internal/*`, local management `/api/conductor/*`, private managed `/api/managed/*`, `/ws/baton`, the rest of `/ws/*`, any other paths) are all denied access via proxy; the proxy does not provide forwarding to any caller-selected target URL.
- Client headers are filtered through whitelists on both sides (§7.3); remote Cookies / Authorization / forwarding headers never reach the podium; local credentials (local Basic / API Token, query string tokens) never return to the client.
- Tokens and sessions only store digests; passwords are salted with scrypt; the original text appears only once in the issuance response; logs are sanitized (user_code path segment replaced) and do not record body or credentials.
- Origin rules override all modification requests with Cookies and browser WS handshakes (§1.4).
- Deleting sessions, PATs, or devices takes effect immediately. PAT revocation deletes its client tokens and closes their active flows. Device deletion cascades to services and client tokens, closes their active flows, and disconnects the reverse tunnel.

## 9. Team API

The Team API is the public integration point for Team membership,
machine credentials, LLM settings, Kubernetes runtime resources, sessions, and
agent tasks. Its prefix is `/api/conductor/team/v1`. Team clients
do not receive direct Podium credentials and do not call the private managed
Podium API.

### 9.1 Common request rules and authentication

- Resource IDs are canonical UUIDs. Times are UTC strings in
  `YYYY-MM-DDTHH:mm:ss.sssZ` form. JSON requests reject unknown fields and
  missing required fields. JSON responses use `Cache-Control: no-store`.
- Errors use `{"error":{"code":"...","message":"..."}}`. A resource from
  another team is reported as 404. Error messages never contain an IAM
  credential, LLM API token, registry password, or private Podium credential.
- `limit` defaults to 50 and must be 1–100. `offset` defaults to 0 and must be
  non-negative. Collection responses are `{"items":[],"total":0}`.
- A Team member uses the member's website session or PAT. IAM uses only
  `Authorization: Bearer ei_<credential-uuid>.<43-character-base64url>`. IAM
  credentials are valid for one team and are checked for expiry,
  revocation, account enablement, and permission on every request.
- Every authenticated Site user can create an additional Team. Team creation
  creates the caller's Owner membership in the same transaction and rejects a
  caller-supplied owner. Only an Owner can rename the Team or create, update,
  list, or revoke IAM accounts and credentials.
- Successful registration and token or session issuance ensure that the Site
  user has a Team membership. When none exists, the same transaction creates
  exactly one `user_default_team` and an Owner membership. Existing member and
  Owner relationships are preserved.
- IAM permissions are `tasks:create`, `tasks:read`, `tasks:cancel`,
  `tasks:answer`, `config:read`, and `config:write`. Owners have all six
  permissions. Members have task permissions and `config:read`; Owner-only
  management operations remain unavailable. `tasks:read` reads every task in the Team, not only tasks
  created by that IAM account.
- Session creation, task creation, task answers, and cluster scaling require
  `Idempotency-Key`. Session, task, and answer keys must be 1–128 ASCII
  characters. Scale keys must contain 1–255 characters. Reusing a key with the
  same request returns the original resource; reusing it with different input
  returns 409 `idempotency_conflict`.
- Cookie-authenticated modifying requests remain subject to §1.4. IAM bearer
  requests do not use a browser cookie. Production clients must use HTTPS.

The eighteen Team and administration tables are `teams`, `team_memberships`, `team_iam_accounts`,
`team_iam_credentials`, `team_llm_endpoints`,
`team_image_uploads`, `team_images`, `team_volumes`,
`team_runtime_clusters`, `team_runtime_instances`,
`team_agent_sessions`, `team_agent_tasks`,
`team_request_keys`, `team_task_answers`,
`team_scale_operations`, `site_config`, `site_admin_tokens`, and
`team_upgrade_operations`. Foreign keys include the team ID so a
request cannot associate records from different teams. IAM credential
tokens and site administration tokens are stored as SHA-256 digests, registry
passwords are not persisted,
and LLM API tokens are encrypted with AES-256-GCM and are never returned by
read APIs.

### 9.2 Team and IAM resources

| Method and path | Authentication | Request | Success |
|---|---|---|---|
| `POST /teams` | Site user | `name` | 201 Team plus caller's Owner membership |
| `GET /teams` | Site user | Pagination | 200 Teams joined by that user, including `role` |
| `GET /teams/{team_id}` | Member or Team IAM | None | 200 Team |
| `PATCH /teams/{team_id}` | Owner | `name` | 200 Team with the same ID |
| `POST /teams/{team_id}/iam-accounts` | Owner | `name`, non-empty `permissions` | 201 IamAccount |
| `GET /teams/{team_id}/iam-accounts` | Owner | Pagination | 200 list |
| `PATCH /teams/{team_id}/iam-accounts/{iam_account_id}` | Owner | At least one of `name`, `permissions`, `enabled` | 200 IamAccount |
| `POST /teams/{team_id}/iam-accounts/{iam_account_id}/credentials` | Owner | Optional `ttl_seconds` | 201 credential and one-time token |
| `GET /teams/{team_id}/iam-accounts/{iam_account_id}/credentials` | Owner | Pagination | 200 list without tokens |
| `DELETE /teams/{team_id}/iam-accounts/{iam_account_id}/credentials/{credential_id}` | Owner | None | 204; repeated revocation is also 204 |

`name` is trimmed and must contain 1–80 characters. `ttl_seconds` defaults to 2,592,000 and must be
3,600–7,776,000. A credential token is returned only by the create response;
store it before discarding that response.

| Resource | Response fields |
|---|---|
| Team | `id`, `name`, `created_at`; membership lists and create/rename responses also include `role` |
| IamAccount | `id`, `team_id`, `name`, `permissions`, `enabled`, `created_at`, `updated_at` |
| Credential | `id`, `iam_account_id`, `created_at`, `expires_at`, `revoked_at` |

Disabling an IAM account makes all its credentials fail immediately. Updating
permissions affects subsequent requests. Revoking a credential records
`revoked_at`; the original token cannot be recovered.

### 9.3 LLM endpoint configuration

LLM endpoint routes require `config:read` or `config:write` as shown below.
Creating or updating a secret returns 503 `unavailable` when endpoint encryption
is not configured.

| Method and path | Permission | Request | Success |
|---|---|---|---|
| `POST /teams/{team_id}/llm-endpoints` | `config:write` | All create fields below | 201 Endpoint |
| `GET /teams/{team_id}/llm-endpoints` | `config:read` | Pagination | 200 list |
| `GET /teams/{team_id}/llm-endpoints/{endpoint_id}` | `config:read` | None | 200 Endpoint |
| `PATCH /teams/{team_id}/llm-endpoints/{endpoint_id}` | `config:write` | At least one mutable field plus `If-Match` | 200 Endpoint |

| Field | Rule |
|---|---|
| `name` | Required on create; 1–80 characters |
| `provider` | Required and immutable; `codex` or `opencode` |
| `auth_mode` | Required and immutable; only `token` is accepted |
| `protocol` | Required and immutable; `openai_responses` or `openai_chat`; Codex requires `openai_responses` |
| `base_url` | Required; absolute HTTPS URL up to 2,048 characters, without user information, query, fragment, or whitespace; trailing slash is removed |
| `models` | Required; 1–100 unique values, each 1–200 characters without control characters |
| `api_key` | Required on create; 1–8,192 UTF-8 bytes; write-only |
| `enabled` | Optional on create, default `true`; mutable |

Endpoint responses contain `id`, `team_id`, `name`, `provider`,
`auth_mode`, `protocol`, `base_url`, `models`, `enabled`, `revision`,
`has_api_key`, `created_at`, and `updated_at`. They never contain `api_key`.
PATCH accepts only `name`, `base_url`, `models`, `api_key`, and `enabled` and
requires `If-Match: "<revision>"`. A missing header returns 428
`precondition_required`; a stale revision returns 412 `precondition_failed`.

A session saves the selected endpoint revision and an encrypted token snapshot.
Later endpoint updates do not change that session. Runtime processes receive the
token for their job only; it is not written to an image or provider checkpoint.

### 9.4 Runtime images and volumes

Official images have `team_id: null` and `base_image_id: null`. They are
registered in the database: on the first start with an empty image table, the
service seeds them from the protected
`CONDUCTOR_SERVICE_OFFICIAL_RUNTIME_IMAGES` declaration; after that, the
database is the only source of truth and the site administration API (§9.9)
registers new official images without a service restart. The default official
image for new clusters is the dynamic `site_config` value
`default_runtime_image_id`; the environment declaration only seeds it on the
first start. Team images must extend one enabled official image and
retain its Linux architecture, base layers, entry point, runtime user,
protected `/opt/conductor` files, provider versions, and reserved environment
settings.

| Method and path | Permission | Request | Success |
|---|---|---|---|
| `POST /teams/{team_id}/image-uploads` | `config:write` | `name` | 201 upload plus temporary registry credentials |
| `GET /teams/{team_id}/image-uploads/{upload_id}` | `config:read` | None | 200 Upload |
| `POST /teams/{team_id}/image-uploads/{upload_id}/complete` | `config:write` | `digest`, `architecture`, `base_image_id` | 201 Image, or 200 for an identical replay |
| `GET /teams/{team_id}/images` | `config:read` | Pagination | 200 visible official and team images |
| `PATCH /teams/{team_id}/images/{image_id}` | `config:write` | `enabled` | 200 Image |
| `POST /teams/{team_id}/volumes` | `config:write` | `name`, `claim_name` | 201 Volume |
| `GET /teams/{team_id}/volumes` | `config:read` | Pagination | 200 list |
| `PATCH /teams/{team_id}/volumes/{volume_id}` | `config:write` | `enabled` | 200 Volume |

The image upload creation response is
`{"upload":Upload,"registry_url":string,"repository":string,"username":string,"password":string}`.
Credentials expire after one hour and apply only to
`team/{team_id}/{upload_id}`. Push through the standard OCI
registry API, then complete with a lowercase `sha256:<64 hex digits>` digest,
`amd64` or `arm64`, and an official `base_image_id`.

Upload states are `pending`, `completed`, and `expired`. Completion verifies the
manifest, architecture, official base layers, protected paths, entry point,
runtime user, environment, and volume declarations before creating an immutable
digest reference. Expected conflict codes include `upload_expired`,
`upload_conflict`, `image_not_uploaded`, `image_base_mismatch`,
`image_architecture_mismatch`, and `image_contract_invalid`. Official images
cannot be disabled and return 409 `image_immutable`.

Image responses contain `id`, `team_id`, `base_image_id`, `name`,
`reference`, `architecture`, `runtime_contract_version`, `podium_version`,
`baton_version`, `provider_versions`, `enabled`, and `created_at`. Upload
responses contain `id`, `team_id`, `name`, `repository`, `state`,
`expires_at`, `image_id`, and `created_at`.

Volume registration inspects an existing PVC in the team namespace. Its
name must be a valid DNS subdomain of at most 253 characters. The claim must be
Bound, use filesystem volume mode, and include `ReadWriteMany`; otherwise the
API returns `volume_not_found` or `volume_access_incompatible`. Volume responses
contain `id`, `team_id`, `name`, `claim_name`, `access_mode`, `enabled`,
and `created_at`. Disabling an image or volume prevents future selection and
does not alter an existing cluster.

Image upload requires a registry integration that can issue repository-scoped
push and pull credentials and inspect manifests and layers. Without it, upload
routes return 503 `image_upload_unavailable`. Volume and cluster routes require
the Kubernetes runtime integration; without it they return 503
`resource_reconcile_unavailable`.

### 9.5 Runtime cluster and scaling

Each team has at most one runtime cluster. Create it after selecting the
image and optional registered shared volume.

| Method and path | Permission | Request | Success |
|---|---|---|---|
| `POST /teams/{team_id}/runtime-cluster` | `config:write` | Optional `image_id`, `replicas`, `max_baton_processes`, `shared_volume_id` | 201 RuntimeCluster |
| `GET /teams/{team_id}/runtime-cluster` | `config:read` | None | 200 RuntimeCluster |
| `GET /teams/{team_id}/runtime-cluster/instances` | `config:read` | Pagination | 200 list |
| `GET /teams/{team_id}/podiums` | `tasks:read` | Pagination | 200 connection descriptor list with `proxy_target_id`, `web_url`, `app_base_url`, and `task_gateway_base` |
| `POST /teams/{team_id}/runtime-cluster/scale` | `config:write` | `replicas` and `Idempotency-Key` | 202 ScaleOperation, or 200 when already complete |
| `GET /teams/{team_id}/runtime-cluster/scale-operations/{operation_id}` | `config:read` | None | 200 ScaleOperation |
| `POST /teams/{team_id}/runtime-cluster/upgrade` | `config:write` | `image_id` and `Idempotency-Key` | 202 UpgradeOperation, or 200 when already complete |
| `GET /teams/{team_id}/runtime-cluster/upgrade` | `config:read` | None | 200 most recent UpgradeOperation |
| `GET /teams/{team_id}/runtime-cluster/upgrade-operations/{operation_id}` | `config:read` | None | 200 UpgradeOperation |

`image_id` defaults to the dynamic default official image recorded in
`site_config` (§9.4); a missing or unavailable default returns 409
`default_image_unavailable`. `replicas` defaults to 5
and must be 1–100. `max_baton_processes` defaults to 10 and must be 1–100. When
`shared_volume_id` is omitted, Site creates the configured team RWX state
claim. When it is present, it must select an enabled registered volume from the
same team. A second cluster returns 409 `runtime_cluster_exists`.

RuntimeCluster fields are `id`, `team_id`, `image_id`, `replicas`,
`desired_replicas`, `max_baton_processes`, `shared_volume_id`, `state_storage`,
`state`, `failure_code`, `created_at`, `updated_at`, and
`default_image_id`. Cluster states are
`provisioning`, `ready`, `degraded`, and `failed`. `replicas` is the applied
count; `desired_replicas` is the requested count during scaling.
`default_image_id` is the current dynamic default official image from
`site_config`, or null when none is configured.

`state_storage` is returned with this complete structure:

```json
{
  "mode": "team_shared",
  "persistent": true,
  "claim_name": "string",
  "claim_uid": null,
  "storage_class": "string",
  "size_gib": 1,
  "access_mode": "ReadWriteMany",
  "retention": "Retain"
}
```

`claim_uid` is null until Site observes and verifies the PVC; it contains the
Kubernetes claim UID after verification. `size_gib` is a positive integer.
The shared claim is mounted at `/data`; private workspaces use session-specific
directories on that claim. Pod deletion, scaling, and task completion do not
delete it. Scaling retains the original storage-class, size, access mode, claim
name, and claim UID; it cannot change the storage declaration. A missing claim,
changed claim UID, non-Bound claim, non-filesystem volume, non-RWX mode, or
other declaration mismatch reports `state_storage_incompatible` and does not
replace the saved storage configuration.

Instance fields are `id`, `cluster_id`, `ordinal`, `boot_id`,
`admission_state`, `state`, `failure_code`, `max_baton_processes`,
`reserved_turns`, `live_baton_processes`, `spawn_reservations`, `waiting_jobs`,
`bound_sessions`, and `observed_at`. Admission states are `active`, `draining`,
and `stopped`; instance states are `starting`, `ready`, `unavailable`, and
`recovery_required`. A missing or older-than-ten-seconds observation cannot
admit new work.

ScaleOperation fields are `id`, `team_id`, `cluster_id`,
`from_replicas`, `target_replicas`, `state`, `retiring_instance_ids`,
`blocked_sessions`, `active_tasks`, `error`, `created_at`, and `updated_at`.
States are `scaling_up`, `draining`, `applying`, `completed`, and `failed`.
Only one unfinished scale operation is allowed. Scale-down first stops new
admission on retiring instances, waits for active tasks and checkpoints, and
changes session ownership only after the old runtime is confirmed stopped.
There is no forced scale-down field.

UpgradeOperation fields are `id`, `team_id`, `cluster_id`,
`from_image_id`, `target_image_id`, `state`, `current_ordinal`, `error`,
`created_at`, and `updated_at`. States are `draining`, `replacing`,
`completed`, and `failed`. The upgrade target must be an enabled image visible
to the team with the same architecture as the current image; otherwise
the request returns 404 `image_not_found` or 409
`image_architecture_mismatch`. Only one unfinished upgrade is allowed per
cluster, and an upgrade cannot start while a scale operation is unfinished
(409 `scale_in_progress`); a scale request during an upgrade fails the same
way (409 `upgrade_in_progress`). Upgrading to the current image completes
immediately.

An upgrade switches the cluster image declaration first, then replaces
instances one at a time from the lowest ordinal: the instance stops admitting
new tasks, its active tasks and checkpoints finish, the Pod is deleted, and
the StatefulSet — whose update strategy is `OnDelete`, so template changes
never replace Pods on their own — recreates it from the new image before the
next ordinal starts. Instances that are not draining keep serving tasks during
the whole upgrade. If the replacement Pod does not become ready within ten
minutes, the operation is marked `failed` with
`upgrade_replacement_timeout`; replaced instances keep the new image,
unreplaced ones keep the old image, and a new upgrade request (including one
back to the previous image) resumes from that state.

### 9.6 Sessions and tasks

Session and task routes are the supported wrapper around managed Podium work.
A session keeps one provider, model, endpoint snapshot, runtime cluster, and
workspace for its lifetime. Tasks in one session execute in `session_seq` order;
different sessions can run concurrently.

Site assigns `ready_ticket` values from a PostgreSQL sequence to runnable
sessions, not to every task in one team-wide queue. An idle session gets
a ticket when it has a queued head task. When its current task reaches a
confirmed terminal state and another queued task remains, Site assigns a new
ticket; sessions that were already waiting therefore remain ahead of that
session's next task. Concurrent submissions to one session first take its row
lock, assign `session_seq`, and then preserve this ticket rule.

Schedulers scan sessions by ascending `ready_ticket` and consider only each
session's lowest nonterminal `session_seq`. A session whose preferred instance
is full or temporarily unavailable keeps its ticket and session affinity, but
the scheduler continues scanning later tickets so work for other sessions can
use available instances. Reserving a turn clears that session's ticket. The
next ticket is assigned only after the active task is confirmed finished and
the next queued task becomes eligible. Tickets define candidate order, not
completion order; the scheduler does not preempt a running task and does not
offer a public priority field.

| Method and path | Permission | Request | Success |
|---|---|---|---|
| `POST /teams/{team_id}/sessions` | `tasks:create` | SessionCreate and `Idempotency-Key` | 202 session and first task |
| `GET /teams/{team_id}/sessions` | `tasks:read` | Pagination | 200 list |
| `GET /teams/{team_id}/sessions/{session_id}` | `tasks:read` | None | 200 Session |
| `POST /teams/{team_id}/sessions/{session_id}/tasks` | `tasks:create` | TaskCreate and `Idempotency-Key` | 202 Task |
| `GET /teams/{team_id}/sessions/{session_id}/tasks` | `tasks:read` | Pagination | 200 tasks in `session_seq` order |
| `GET /teams/{team_id}/tasks` | `tasks:read` | Pagination; optional `state` and `session_id` | 200 team task list |
| `GET /teams/{team_id}/tasks/{task_id}` | `tasks:read` | None | 200 Task detail |
| `POST /teams/{team_id}/tasks/{task_id}/cancel` | `tasks:cancel` | Empty JSON object | 202 while stopping, otherwise 200 terminal Task |
| `POST /teams/{team_id}/tasks/{task_id}/answers` | `tasks:answer` | `waiting_token`, `answer`, and `Idempotency-Key` | 202 Task |

SessionCreate contains required `llm_endpoint_id`, required `model`, optional
`workspace`, and required `first_task`. The endpoint must be enabled, the model
must be in its model list, and a runtime cluster must exist. Workspace defaults
to `{"kind":"private"}`. A shared workspace is
`{"kind":"shared","path":"relative/path"}`; its path is at most 1,024
characters and cannot be absolute or contain empty, `.` or `..` segments.

TaskCreate contains required non-empty `text` up to 1 MiB UTF-8, optional
`agent` and `thought_level` strings of 1–100 characters, and optional
`timeout_seconds` from 60 to 86,400 with default 3,600. The deadline starts when
Site accepts the task, including time in the queue. A session cannot change its
endpoint, model, image, cluster, or workspace through a later task.

| Session field | Meaning |
|---|---|
| `id`, `team_id`, `cluster_id` | Stable UUIDs |
| `home_instance_id` | Preferred instance, or null before assignment or after safe release |
| `owner_instance_id`, `owner_boot_id`, `owner_epoch` | Current execution owner and monotonic ownership version |
| `checkpoint_generation`, `checkpoint_manifest_sha256` | Last committed provider checkpoint, or null |
| `podium_session_id` | Private Podium session ID, or null before first delivery |
| `provider`, `model`, `llm_endpoint_id`, `llm_endpoint_revision` | Immutable provider snapshot |
| `workspace` | Accepted workspace object |
| `active_task_id`, `queued_tasks`, `blocked_reason` | Current queue state |
| `created_at`, `updated_at` | Timestamps |

Task fields are `id`, `team_id`, `session_id`, `session_seq`,
`created_by`, `state`, `queue_reason`, `instance_id`, `podium_session_id`,
`podium_turn_id`, `response`, `waiting`, `error`, `created_at`, `updated_at`,
`deadline_at`, `started_at`, `finished_at`, `observed_at`, `phase`, and
`observation`. Collection responses set `response` and `waiting` to null; use
the task detail route for their current values.

Task states are `queued`, `dispatching`, `accepted`, `running`,
`waiting_input`, `runtime_unconfirmed`, `cancelling`, `completed`, `failed`,
`cancelled`, `timed_out`, and `incomplete`. Terminal states are `completed`,
`failed`, `cancelled`, `timed_out`, and `incomplete`. `phase` is null or one of
`restoring`, `executing`, and `checkpointing`. `observation` is `pending`,
`fresh`, `stale`, or `finished`.

For queued tasks, `queue_reason` is null when runnable or one of
`session_busy`, `capacity_full`, `home_unavailable`, `runtime_starting`, and
`recovery_required`. A session with lost required state has
`blocked_reason: "session_state_unavailable"` and rejects new tasks. When the
team queue reaches `CONDUCTOR_SERVICE_TEAM_MAX_QUEUED_TASKS`, new
tasks return 429 `queue_full` with `Retry-After: 1`.

Cancellation and deadlines have these public meanings:

- Cancelling a queued task that has no capacity reservation changes it directly
  to `cancelled` with `error.code: "user_cancelled"`, activates the next queued
  task for that session, and does not call Podium because the task was never
  delivered.
- Cancelling a task in `dispatching`, `accepted`, `running`, `waiting_input`, or
  `runtime_unconfirmed` records the cancellation intent and changes the public
  state to `cancelling`. Site sends `user_cancelled` to Podium and keeps the
  turn reservation and session owner until Podium confirms termination,
  process cleanup, and required checkpoint handling. The confirmed public
  result is `cancelled` with `error.code: "user_cancelled"`.
- `deadline_at` starts at Site acceptance and includes queue time and time spent
  waiting for input. A queued task that reaches its deadline changes directly
  to `timed_out` with `error.code: "deadline_exceeded"` and is never delivered.
  An admitted task first changes to `cancelling` with the same error code. Site
  sends `deadline_exceeded`; after Podium reports its private
  `cancelled/deadline_exceeded` result and processes are cleaned up, Site maps
  the public state to `timed_out` while retaining the error code.
- A task already confirmed as `completed`, `failed`, or `incomplete` keeps that
  result when a later cancellation or deadline check arrives. A task already in
  `checkpointing` keeps its pending execution result and finishes checkpoint
  handling rather than discarding the only saved provider state.

Capacity and ownership remain reserved until the runtime confirms process
termination and checkpoint handling. An unreachable runtime uses
`runtime_unconfirmed`; Site does not treat a lost HTTP connection or old
observation as proof that execution stopped, and it does not automatically
rerun a task that may already have changed an external system.

### 9.7 Agent questions and answers

Task detail can contain a Waiting object with `token`, `kind`, `title`,
`description`, `options`, and `questions`. Each question contains `title`,
`description`, `options`, and `multi_select`. The token identifies that exact
waiting event and must be sent as `waiting_token`; a stale token returns 409
`not_waiting`.

An answer is one of the following forms:

- `{"text":"..."}` for free text;
- `{"choice":"option"}` or `{"choice":["option-a","option-b"]}` for
  single or multiple selection, with optional `text` where allowed;
- `{"answers":[QuestionAnswer,...]}` for a request containing multiple
  questions, with exactly one item per question;
- `{"decline":true}` for non-permission requests that allow decline.

Choices must match the current options. Permission questions do not accept free
text approval or decline. All answer text together is limited to 1 MiB. Reusing
an answer idempotency key with the same waiting token and answer returns the
same task; changing the token or content returns an idempotency conflict.

### 9.8 Integration sequence and operating requirements

1. Sign in normally. If the Site user has no Team membership, Site creates
   `user_default_team` and the user's Owner membership in the login transaction.
2. As an Owner, optionally rename the Team, then create an IAM account with only the required permissions and
   issue its credential. Save the returned token once.
3. Configure endpoint encryption, then create a token-authenticated Codex or
   OpenCode endpoint. Read it back and retain its `id` and `revision`.
4. List official images. To use a Team image, create an upload, push to
   the returned repository, complete the upload by digest, and use its image ID.
5. Optionally register an existing Bound Filesystem RWX claim in the team
   namespace. Otherwise let Site create the default retained RWX claim.
6. Create the runtime cluster. Poll the cluster and instances until the cluster
   is `ready` and at least one active instance has a fresh `ready` observation.
7. Create a session with its first task. Poll task detail until a terminal state
   or `waiting_input`; submit an answer with the current waiting token when
   required. Use the team task list for fleet-wide status.
8. Scale through the scale endpoint and poll its operation. Do not start a
   release or remove storage while an operation is draining sessions.

The Site deployment supplies the worker service account and namespace. The
worker uses its Kubernetes-projected service account token and CA certificate;
it never uses team IAM or a runtime Pod credential for Kubernetes API
access. Protected deployment RBAC must allow namespace creation and observation
only for the configured team prefix. A deployment-owned RoleBinding
template or admission policy must grant the worker `get`, `list`, `watch`,
`create`, `update`, and `patch` access to StatefulSets, Services, PVCs, Secrets,
NetworkPolicies, service accounts, and the required RoleBindings in each
team namespace. Pods and Pod status allow only `get`, `list`, and `watch`
for readiness and termination diagnostics. The binding must be active before
runtime resources are created in a new team namespace. It must not grant
unrestricted cluster administrator, Pod exec, node modification, or arbitrary
role-binding permissions.

The runtime driver creates a `podium-runtime` service account with API-token
automount disabled and does not grant it Kubernetes API permissions. The driver
also creates the namespace-local `podium-runtime` Opaque Secret. Its
`managed-token` is a random Site-generated Bearer credential and its
`database-url` comes from protected Site configuration; they provide private
Site-to-Podium authentication and managed PostgreSQL access. This Secret is
separate from team IAM, LLM endpoint tokens, and registry pull
credentials.

The storage class must provide RWX filesystem claims with durable write and
rename behavior. The registry integration must restrict upload and pull
credentials to one repository. Managed instance resolution must use the
private instance credential and address selected by Site; neither value is
returned to team clients.

Official images use runtime contract version 1, entry point
`/opt/conductor/bin/runtime-start`, and user `10001:10001`. They contain fixed
Podium, Baton, Codex, and OpenCode versions. Team images may add business
tools and dependencies but cannot replace protected runtime files, provider
versions, authentication behavior, entry point, runtime user, reserved
environment values, or `/data` storage. Runtime startup uses the image contents
directly and does not download Podium into a task Pod.

### 9.9 Site administration API

The site administration routes under `/api/conductor/site-admin/v1` register
official runtime images and change the dynamic default image configuration.
They authenticate with a site administration token in the
`Authorization: Bearer` header, independent of user accounts and team
IAM. Tokens are created with
`python -m conductor_service admin-token create --label <name>` inside the
Site deployment; the plaintext token is printed exactly once and only its
SHA-256 digest is stored in `site_admin_tokens`. An unknown, malformed, or
revoked token returns 401; every successful use records `last_used_at`.

| Method and path | Request | Success |
|---|---|---|
| `POST /runtime-images` | One official image declaration with the same fields as `CONDUCTOR_SERVICE_OFFICIAL_RUNTIME_IMAGES` | 201 Image; 200 when the same id holds identical fields |
| `GET /runtime-images` | Pagination | 200 official image list |
| `PUT /runtime-config/default-image` | `image_id` | 200 `{"default_image_id": string}` |

The image `id` is supplied by the caller; release automation derives it with
`uuid5` over the image reference so a repeated release replays idempotently.
Registering a different declaration under an existing id returns 409
`image_conflict`; identity fields are immutable, matching the database
trigger on `team_images`. Setting the default image requires a
registered and enabled official image, otherwise 404 `image_not_found` or 409
`image_unavailable`. New runtime clusters read the default from `site_config`
at creation time, so a default change takes effect immediately without a
service restart; existing clusters keep their current image until their owner
requests an upgrade (§9.5).
