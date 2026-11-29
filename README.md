# conductor service

The conductor service holds user accounts, registered Podium services, and the
browser authorization flow that makes a Podium service available to remote
clients. Its public behavior is defined in [`docs/api.md`](docs/api.md).

## What it does

- Account registration and password login with scrypt-hashed passwords, plus
  optional Google, GitHub and private OIDC browser sign-in. All successful
  methods issue the same browser session cookie (`conductor_session`,
  HttpOnly / Secure / SameSite=Lax).
- iOS app tokens (bearer, 30-day fixed expiry) and their revocation.
- Podium device authorization: device codes, user codes, browser approval,
  one-time polling that creates the device and its single service.
- Service listing per account (online status from live connections) and
  device removal with immediate connection teardown.
- The outbound podium connection endpoint (`/connect/v1`, device-token
  authenticated) and the HTTP / WebSocket service proxy under
  `/p/{service_id}/...`, serving the same musical build as podium's local
  `/web/`.
- Its own website (home, login, register, services list, device
  authorization confirmation) served straight from the package.
- Fixed-window rate limits per IP / email / code / account (design doc §6).
- SQLite storage with a monotonic `schema_version` and single-transaction
  migrations (design doc §9); unattended upgrades back the file up, verify
  the upgraded service, and restore the backup when the checks fail (see
  "Unattended upgrade behavior" below).

The authoritative protocol for every endpoint, the database shape and the
proxy/tunnel wire contract is [docs/api.md](docs/api.md); the podium-side
management API and connector live in the podium package
(`podium/docs/api.md` §22, `podium/docs/architecture.md` §11).

## Site pages

The service serves its own website straight from the package
(`src/conductor_service/site/`, plain HTML / CSS / JS, no build step).
The visuals follow the finalized S4 boards in `designs/web/` with the
terminal-skin token values; page behavior lives in `site.js` and talks to
the account APIs.

| Path | Page |
|---|---|
| `/` | Product home (intro + sign-in / register entries) |
| `/login`, `/register` | Account pages; login lists enabled external providers and both pages honor `?next=` |
| `/services` | Signed-in service list (session checked by the page; 401 jumps to `/login?next=`) |
| `/activate?code=...` | Podium device authorization confirmation |
| `/site/{asset}` | Page assets (css, js, fonts) |

Same-build musical support: the musical frontend build uses relative asset
URLs, so one build loads both under podium's `/web/` and under the proxied
`/p/{service_id}/web/` prefix (design doc §8). `/p/{id}/web` without the
trailing slash redirects to `/p/{id}/web/` so the relative asset URLs keep
resolving inside the service prefix.

## Unattended upgrade behavior (design doc §9)

At startup the service reads the `schema_version` recorded in the database's
`meta` table:

| Recorded version | What happens |
|---|---|
| none (fresh file) | The schema is created at the current version; nothing is backed up. |
| current version | The service starts as it is. |
| older version | The file is first copied to `conductor-service.db.pre-upgrade` in the same directory, then the pending migrations run inside one transaction. Every version between the recorded one and this program's must be registered in `_MIGRATIONS` (an empty tuple when its changes are pure additions); a claimed-but-unregistered version stops the startup before anything is written. |
| newer version | The service refuses to start (exit code 1); a newer database must not be opened by an older program. |

A migration failure rolls the whole startup step back: the file keeps its
old version, no service starts, and the process exits with code 1.

After a real upgrade the service runs automatic checks before its real
address opens, covering the §9 list. While the checks run, the app answers
only on a loopback-only listener on an ephemeral port — the configured
address stays closed — so no outside write can land between the pre-upgrade
backup and a possible restore:

- the recorded database version matches this program;
- the stored digest shapes that the account login and the device handshake
  paths read, and the account / device / service references (including that
  each service belongs to the same account as its device);
- the documented unauthenticated answers of the site page, the account
  APIs, a proxied service path, and a rejected `/connect/v1` handshake;
- a full account journey through the real public APIs: the checks register
  a short-lived account, sign in with it, authorize a device, open the
  tunnel with the fresh device token, answer one proxied HTTP request and
  one proxied WebSocket exchange from their own end of the tunnel, and then
  remove everything they created. As a normal client they are subject to
  the request limits (design doc §6) — an exhausted limit fails the check
  honestly.

An upgraded startup must either end up serving or restore. When any check
fails or crashes, or the real service address cannot open after the checks
passed, the process stops and the service itself restores the pre-upgrade
database backup over the file: the backup is staged next to the database,
the database being discarded is checkpointed first (its WAL content merges
into the main file, so nothing committed is ever lost and no stale WAL can
replay into the restored file), and the swap is one atomic rename. The
process then exits with code 3 and prints the handover instruction on
stderr: the previous program files must be restored before the service
starts again, after which the old version runs against the restored
database and podium devices reconnect with their persisted tokens. On
success the backup file stays in place as the rollback point for a
downgrade. A startup that finds the database already at its own version
binds its address straight away; if that bind fails, the database is
unchanged and the failure is a plain startup error.

The install layout is outside this design (design doc §9), and which
program consumes exit code 3 on a given host — the process supervisor, the
installer or the release tooling — is an installation-environment decision
that is still open. Until that program exists, the exit code, the stderr
instruction and the restored backup file are the complete handover.

An upgrade never regenerates device tokens or sessions, so no one signs in
again and every service keeps its id.

## Run locally

```bash
uv run conductor-service --help

# A throwaway instance for a manual try: give every run its own fresh
# subdirectory under $HOME/.agents/tmp/ — reusing a directory would carry
# over its database, accounts and device authorizations.
run_home=$(mktemp -d "$HOME/.agents/tmp/conductor-service-XXXXXX")
uv run conductor-service --port 8420 --home "$run_home"
```

Configuration comes from flags and environment variables (flags win):

| Flag | Environment variable | Default |
|---|---|---|
| `--host` | `CONDUCTOR_SERVICE_HOST` | `127.0.0.1` |
| `--port` | `CONDUCTOR_SERVICE_PORT` | `8420` |
| `--home` | `CONDUCTOR_SERVICE_HOME` | `~/.local/share/conductor-service` |
| `--public-url` | `CONDUCTOR_SERVICE_PUBLIC_URL` | `http://127.0.0.1:<port>` |

`public-url` must be the scheme/host(/port) origin only — no path, query or
fragment. Remote entry points are HTTPS-only (design doc §3): non-loopback
origins must use HTTPS, and the service refuses to start with a plain-HTTP
public URL for any other host. Plain HTTP is allowed for loopback hosts
(localhost / 127.x / ::1) where local development terminates TLS elsewhere.

### External sign-in configuration

Google, GitHub and private OIDC have independent environment-variable
switches. All three switches default to `false`, so a password-only deployment
does not need any provider variables.

| Switch | Required when the switch is `true` | Optional |
|---|---|---|
| `CONDUCTOR_SERVICE_GOOGLE_ENABLED` | `CONDUCTOR_SERVICE_GOOGLE_CLIENT_ID`, `CONDUCTOR_SERVICE_GOOGLE_CLIENT_SECRET` | none |
| `CONDUCTOR_SERVICE_GITHUB_ENABLED` | `CONDUCTOR_SERVICE_GITHUB_CLIENT_ID`, `CONDUCTOR_SERVICE_GITHUB_CLIENT_SECRET` | none |
| `CONDUCTOR_SERVICE_OIDC_ENABLED` | `CONDUCTOR_SERVICE_OIDC_ISSUER`, `CONDUCTOR_SERVICE_OIDC_CLIENT_ID`, `CONDUCTOR_SERVICE_OIDC_CLIENT_SECRET` | `CONDUCTOR_SERVICE_OIDC_DISPLAY_NAME` (default `SSO`) |

An explicit switch accepts only `true` or `false`, ignoring surrounding
whitespace and letter case. When a switch is false or omitted, the service
ignores the other variables in that group. When it is true, every required
value must be non-empty. The OIDC issuer must be an absolute HTTPS URL without
user information, a query or a fragment; paths are allowed. The optional
display name is trimmed and must contain 1–64 characters without control
characters.

Register the exact callback URI for every enabled client:

| Provider | Callback URI |
|---|---|
| Google | `<public-url>/api/conductor/auth/google/callback` |
| GitHub | `<public-url>/api/conductor/auth/github/callback` |
| Private OIDC | `<public-url>/api/conductor/auth/oidc/callback` |

Password-only example (no external provider variables are set):

```bash
uv run conductor-service
```

Private OIDC-only example using placeholder values:

```bash
export CONDUCTOR_SERVICE_PUBLIC_URL=https://conductor.example
export CONDUCTOR_SERVICE_OIDC_ENABLED=true
export CONDUCTOR_SERVICE_OIDC_ISSUER=https://id.example/realms/team
export CONDUCTOR_SERVICE_OIDC_CLIENT_ID=replace-with-client-id
export CONDUCTOR_SERVICE_OIDC_CLIENT_SECRET=replace-with-client-secret
export CONDUCTOR_SERVICE_OIDC_DISPLAY_NAME="Team SSO"
uv run conductor-service
```

For that example, register
`https://conductor.example/api/conductor/auth/oidc/callback` with the OIDC
provider. The service discovers metadata at
`https://id.example/realms/team/.well-known/openid-configuration`.

External sign-in can create a local account on the first successful login, but
only when the provider supplies a verified email address. Later logins use the
provider's stable issuer and subject identifier. An existing local account with
the same email is never linked automatically; the user must use the sign-in
method already associated with that email.

## Test

```bash
uv run pytest conductor/tests
```

## API surface

The authoritative contract is [docs/api.md](docs/api.md) (the design
document §4–§7). The endpoint groups in brief:

- site pages `/`, `/login`, `/register`, `/services`, `/activate?code=...`
  and their `/site/{asset}` files;
- account APIs under `/api/conductor/*`: `POST /register`, `POST /login`,
  `POST /logout`, `GET /me`, `GET /services`, `POST /app-tokens`,
  `DELETE /app-tokens/current`, `POST /device-codes`,
  `GET /device-codes/{user_code}`, `POST /device-codes/approve`,
  `POST /device-codes/poll`, `DELETE /devices/{device_id}`;
- external browser sign-in under `/api/conductor/auth/*`: `GET /providers`,
  `POST /{provider}/start`, `GET /{provider}/callback`;
- the proxied service paths `/p/{service_id}/web/`, `/p/{service_id}/api/...`,
  `/p/{service_id}/ws/client`, `/p/{service_id}/ws/terminal`;
- the podium outbound tunnel `WS /connect/v1`.
