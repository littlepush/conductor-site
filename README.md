# conductor service

The conductor service holds user accounts, registered Podium services, and the
browser authorization flow that makes a Podium service available to remote
clients. Its public behavior is defined in [`docs/api.md`](docs/api.md).

## What it does

- Account registration and password login with scrypt-hashed passwords, plus
  optional Google, GitHub and private OIDC browser sign-in. All successful
  website methods issue the same browser session cookie (`conductor_session`,
  HttpOnly / Secure / SameSite=Lax).
- Personal access tokens (bearer, 30-day fixed expiry) issued by password,
  external sign-in, or approved Podium device login, plus their revocation.
- Podium device authorization: device codes, user codes, browser approval,
  and one-time polling that signs the Podium in without registering a service.
- Service-specific credentials: repeatable Podium registration issues a
  reverse token, while native clients receive one-hour client tokens.
- Service listing per account (online status from live connections) and
  device removal with immediate connection teardown.
- The outbound podium connection endpoint (`/connect/v1`, reverse-token
  authenticated) and the HTTP / WebSocket proxy under `/p/{proxy_target_id}/...`.
  A target is either a personal service tunnel or an authorized managed Team
  Podium instance, and both serve the same musical build as Podium's local `/web/`.
- Its own website (home, login, register, services list, device
  authorization confirmation) served straight from the package.
- Fixed-window rate limits per IP / email / code / account.
- PostgreSQL storage with an explicit schema version and transactional schema
  initialization.
- Team memberships with Owner-managed IAM credentials, encrypted LLM
  endpoint settings, persistent task queues, and per-team Podium runtime
  clusters on Kubernetes.
- Official and team runtime images, optional registered RWX persistent
  volumes, session affinity, task status queries, cancellation, and answers to
  agent questions.

The authoritative protocol for every endpoint, the database shape and the
proxy/tunnel wire contract is [docs/api.md](docs/api.md). The Podium management
API and connector documentation remain in the separate conductor product
repository under `podium/docs/`.

## Access roles and credentials

Site serves five kinds of access without sharing one bearer credential across
their different purposes:

| Accessor | Sign-in result | Service access |
|---|---|---|
| Website browser | A seven-day website session cookie after password, Google, GitHub, or configured OIDC sign-in | The same cookie can open services owned by the signed-in account. Browser WebSockets and modifying requests must also satisfy the same-origin checks. |
| Podium | A 30-day PAT after browser approval of a five-minute device code | The PAT registers this Podium and receives a reverse token. Only the reverse token can open `/connect/v1`; replacing it keeps the same device and service IDs. |
| Native client, including C Major | A 30-day PAT after password or external App sign-in | The PAT lists services and requests a one-hour client token for one selected personal service. Only that client token is accepted by the personal-service proxy. |
| Team member | The member's existing website session or PAT | Every account receives a default Team and Owner membership on first successful authentication. Members can belong to multiple Teams and can open their Team Podium targets. |
| Team IAM account | An `ei_` bearer credential issued once by a Team Owner | Permissions are selected from `tasks:create`, `tasks:read`, `tasks:cancel`, `tasks:answer`, `config:read`, and `config:write`. `tasks:read` permits only Team Podium reads and event observation; proxy writes require their corresponding permission. A credential is valid only for its Team and until it expires, is revoked, or its IAM account is disabled. |

Revoking a PAT immediately removes its client tokens and closes the HTTP and
WebSocket flows that use them. Deleting a Podium device also removes its
service and client tokens, closes their active flows, and disconnects the
reverse tunnel.

## Site pages

The service serves its own website straight from the package
(`src/conductor_service/site/`, plain HTML / CSS / JS, no build step).
The visuals follow the finalized S4 boards in `designs/web/` with the
terminal-skin token values; page behavior lives in `site.js` and talks to
the account APIs.

| Path | Page |
|---|---|
| `/` | Product home; checks the website session and shows Services for a signed-in account, Sign in for 401, or a retry action for other failures |
| `/login`, `/register` | Account pages; login lists enabled external providers and both pages honor `?next=` |
| `/app-login/{provider}` | C Major external sign-in confirmation page |
| `/services` | Signed-in service list (session checked by the page; 401 jumps to `/login?next=`) |
| `/activate?code=...` | Podium device authorization confirmation |
| `/site/{asset}` | Page assets (css, js, fonts) |

Final site boards are indexed under `designs/web/screens/`. The signed-in
responsive states use these desktop and mobile references:

| State | Desktop | Mobile (390 × 844) |
|---|---|---|
| Services | `S4.3-site-services.png` | `S4.3-site-services-mobile.png` |
| Services empty | `S4.3.1-site-services-empty.png` | `S4.3.1-site-services-empty-mobile.png` |
| Delete confirmation | `S4.3.2-site-delete-confirm.png` | `S4.3.2-site-delete-confirm-mobile.png` |
| Device authorization | `S4.4-site-device-authorization.png` | `S4.4-site-device-authorization-mobile.png` |

Same-build musical support: the musical frontend build uses relative asset
URLs, so one build loads both under podium's `/web/` and under the proxied
`/p/{service_id}/web/` prefix (design doc §8). `/p/{id}/web` without the
trailing slash redirects to `/p/{id}/web/` so the relative asset URLs keep
resolving inside the service prefix.

## Database startup

`CONDUCTOR_SERVICE_DATABASE_URL` is required and must be a `postgresql://` or
`postgres://` connection URL. The selected database must already exist, and
the service uses its `public` schema. Database names, credentials and TLS
parameters belong in this URL and must be supplied through the environment.

Before opening the HTTP listener, the service starts a `READ COMMITTED`
transaction and takes a PostgreSQL transaction advisory lock. It then handles
the `public` schema as follows:

| Database state | Startup behavior |
|---|---|
| None of the 30 service table names exist | Create all tables and indexes, write `meta('schema_version', '6')`, and commit. |
| All 30 names are ordinary tables and the version is `6` | Use the existing schema. |
| Any service table is missing, has the wrong object type, or has a missing or unsupported version | Stop before opening the listener. |
| Connection or schema creation fails | Roll back the transaction and stop. |

The release database migration job applies the ordered SQL files under
`database/changes/` before starting the new service version. It recognizes an
applied script by its file name, so a script that a release tag shipped is
never renamed or changed; a change is a new script. In particular,
`20261201_0002_app_login_codes.sql` upgrades schema version 1 to version 2 by
adding the App request fields, the one-time-code table, and its expiry index.
`20261201_0003_service_tokens.sql` upgrades version 2 to version 3 by adding
registration-key digests and the service-specific client-token table.
`20261208_0004_enterprise_foundation.sql` upgrades version 3 to version 4 by
adding tenant, IAM, endpoint, image, volume, runtime, session, task,
idempotency, answer, and scale-operation records under Enterprise names.
`20261209_0004_team_conversion.sql` brings that schema to Team names: it removes
the business rows and the registered runtime images, keeps Site accounts and
personal services, renames the tables, columns, functions, triggers,
constraints, indexes, and sequences, and creates `team_memberships`.
`20261210_0005_runtime_image_config.sql` adds dynamic runtime images and Site
administration records. `20261210_0006_team_memberships.sql` gives each retained
Site user without a membership one `user_default_team` Owner membership and
upgrades schema version 5 to version 6.
The service verifies an existing schema but does not modify it during startup.

This repository has no SQLite import path. The first PostgreSQL deployment
starts with an empty database. Existing website sessions, personal access tokens,
device authorizations and registered services are not copied from the former
SQLite database. Users must register or sign in again, iOS clients must sign
in again, and each Podium must complete device authorization again. The new
database assigns new device and service IDs.

## Run locally

Run the following commands from the root of this standalone repository. It has
its own `pyproject.toml` and `uv.lock`; no parent uv workspace or conductor
product checkout is required. Install the locked development environment:

```bash
uv sync --locked
```

Create an empty PostgreSQL database, set its connection URL, and start the
service. The first service start creates the 30 tables and records schema
version `6`; no separate schema command is required:

```bash
createdb conductor_site
export CONDUCTOR_SERVICE_DATABASE_URL=postgresql://localhost/conductor_site
uv run conductor-service --port 8420
```

Configuration comes from flags and environment variables (flags win):

| Flag | Environment variable | Default |
|---|---|---|
| none | `CONDUCTOR_SERVICE_DATABASE_URL` | Required |
| `--host` | `CONDUCTOR_SERVICE_HOST` | `127.0.0.1` |
| `--port` | `CONDUCTOR_SERVICE_PORT` | `8420` |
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
export CONDUCTOR_SERVICE_DATABASE_URL=postgresql://localhost/conductor_site
uv run conductor-service
```

Private OIDC-only example using placeholder values:

```bash
export CONDUCTOR_SERVICE_DATABASE_URL=postgresql://localhost/conductor_site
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

C Major can use any enabled external provider through
`/app-login/{provider}`. The confirmation page starts the same provider login,
then returns a 60-second one-time code to the fixed C Major callback. The app
exchanges that code and its PKCE verifier at
`POST /api/conductor/app-tokens/exchange` for the same 30-day account-token
type used by password sign-in. The code is single-use and is stored only as a
SHA-256 digest.

### Team runtime configuration

Team APIs are always registered. Task records and IAM authentication use
PostgreSQL even when Kubernetes runtime settings are absent. Runtime-cluster,
image, and volume requests return 503 until the complete runtime configuration
is present. The queue limit and two endpoint-encryption variables are
independent of the runtime group. The encryption variables must
be set together. If any variable from `CONDUCTOR_SERVICE_DEFAULT_RUNTIME_IMAGE_ID`
through `PODIUM_MEMORY_LIMIT_MIB` is present, every variable in that runtime
group is required.

| Environment variable | Meaning |
|---|---|
| `CONDUCTOR_SERVICE_TEAM_MAX_QUEUED_TASKS` | Maximum queued tasks per team; default `10000` |
| `CONDUCTOR_SERVICE_ENDPOINT_ENCRYPTION_KEYS` | Non-empty JSON object mapping key IDs to base64url-encoded 32-byte AES keys |
| `CONDUCTOR_SERVICE_ENDPOINT_ENCRYPTION_ACTIVE_KEY_ID` | Key ID used for new and updated LLM endpoint secrets; both encryption variables must be set together |
| `CONDUCTOR_SERVICE_DEFAULT_RUNTIME_IMAGE_ID` | UUID of the default item in the official image list |
| `CONDUCTOR_SERVICE_OFFICIAL_RUNTIME_IMAGES` | JSON array of immutable official image declarations described below |
| `CONDUCTOR_SERVICE_TEAM_NAMESPACE_PREFIX` | Lowercase DNS label prefix, 1–40 characters |
| `PODIUM_STATE_STORAGE_CLASS` | Kubernetes storage class used for the default RWX state volume |
| `PODIUM_STATE_STORAGE_SIZE_GIB` | Positive size in GiB for the default state volume |
| `PODIUM_STATE_ACCESS_MODE` | Protected deployment contract value fixed to `ReadWriteMany`; the public API cannot change it |
| `PODIUM_CPU_REQUEST_MILLICORES`, `PODIUM_CPU_LIMIT_MILLICORES` | Positive CPU request and limit; the request must not exceed the limit |
| `PODIUM_MEMORY_REQUEST_MIB`, `PODIUM_MEMORY_LIMIT_MIB` | Positive memory request and limit; the request must not exceed the limit |

Each official image declaration contains exactly `id`, `name`, `reference`,
`architecture`, `runtime_contract_version`, `podium_version`, `baton_version`,
`provider_versions`, `layer_digests`, `rootfs_diff_ids`, `entrypoint`, `user`,
`env`, and `volumes`. References must use an immutable `sha256` digest;
architectures are `amd64` or `arm64`; contract version is `1`; provider
versions contain `codex` and `opencode`; the entry point is
`/opt/conductor/bin/runtime-start`; and the user is `10001:10001`.

The default runtime driver uses the in-cluster Kubernetes service account. It
creates one namespace per team, a StatefulSet, a headless Service,
runtime credentials, and either the configured default RWX claim or a
registered claim. Grant that service account only the resource permissions
needed by these objects. The backing storage must support `ReadWriteMany`,
filesystem mode, durable writes, and `Retain` behavior.

The Site deployment manifest supplies the worker `serviceAccountName` and the
Site namespace. Kubernetes projects the worker token, CA certificate, and
namespace into the Site Pod; team IAM and runtime Pod credentials are
not used to call the Kubernetes API. The deployment's protected RBAC manifests
must create the cluster permission for namespaces under the configured prefix
and define the namespace-scoped RoleBinding template or admission policy for
every generated team namespace. That binding must be effective before
the worker creates runtime resources in the new namespace. The worker needs
the resource permissions listed in
[docs/api.md §9.8](docs/api.md#98-integration-sequence-and-operating-requirements),
but it must not receive unrestricted cluster administrator access.

The runtime driver creates the `podium-runtime` service account in each
team namespace and sets `automountServiceAccountToken: false` on both the
service account and runtime Pods. It also creates an Opaque Secret named
`podium-runtime`: `managed-token` is a new random Bearer credential generated
by Site, and `database-url` comes from the protected Site database setting.
The StatefulSet reads those two values into `PODIUM_MANAGED_TOKEN` and
`PODIUM_MANAGED_DATABASE_URL`. This Secret is the source of private
Site-to-Podium authentication; it is separate from team IAM, LLM tokens,
and the repository-scoped registry pull Secret.

Image upload requires a registry adapter that can issue credentials restricted
to one repository, inspect OCI manifests and layers, and issue matching pull
credentials. When team runtime configuration is present, the default
Kubernetes runtime driver resolves the private Podium address and credential
for each selected instance and the command-line service runs task delivery.
The programmatic `serve` entry point also accepts an explicit instance resolver,
runtime resource driver, and registry adapter. A deployment that offers image
upload must provide a registry adapter whose repository-scoped credential
service has been verified. Without that adapter, official images remain
available but image-upload requests return `image_upload_unavailable`.

Use the Team API in this order: create a Team, create an IAM
account and its credential, configure an LLM endpoint, select an official image
or complete a Team image upload, optionally register an existing RWX
claim, create the runtime cluster, wait for `state: "ready"`, and then create a
session with its first task. See [docs/api.md §9](docs/api.md#9-team-api)
for every request, response, permission, state, and idempotency rule.

## Test

```bash
uv sync --locked
uv run ruff check .
uv run ruff format --check .
uv run pytest
```

## Release

This repository does not publish or deploy itself. The `conductor-shell`
repository records exact conductor-site and conductor product commits, runs
their combined checks, builds the site image, and deploys that image by digest.
Run releases only from a clean `conductor-shell` `main` checkout that matches
`origin/main`. The release script is in that repository, not this one.

The first production release has two explicit commands. Prepare and merge the
version change first:

```bash
# Run from the conductor-shell repository root.
./scripts/release.sh --prepare patch
```

After the production OIDC settings have been added to the Kubernetes Secret,
publish the exact prepared version reported by the first command:

```bash
./scripts/release.sh --publish X.Y.Z
```

For later releases, use a version increment or an explicit version. The script
prepares the version change and publishes it after the required checks pass:

```bash
./scripts/release.sh patch
```

## API surface

The authoritative contract is [docs/api.md](docs/api.md). The endpoint groups
in brief:

- site pages `/`, `/login`, `/register`, `/app-login/{provider}`, `/services`,
  `/activate?code=...` and their `/site/{asset}` files;
- account APIs under `/api/conductor/*`: `POST /register`, `POST /login`,
  `POST /logout`, `GET /me`, `GET /services`, `POST /app-tokens`,
  `POST /app-tokens/exchange`, `DELETE /app-tokens/current`, `POST /device-codes`,
  `GET /device-codes/{user_code}`, `POST /device-codes/approve`,
  `POST /device-codes/poll`, `POST /reverse-tokens`,
  `POST /services/{service_id}/client-tokens`, `DELETE /devices/{device_id}`;
- external browser sign-in under `/api/conductor/auth/*`: `GET /providers`,
  `POST /{provider}/start`, `GET /{provider}/callback`;
- team APIs under `/api/conductor/team/v1`: team and IAM
  administration, LLM endpoint configuration, image upload and selection,
  volume registration, runtime-cluster creation and scaling, and session/task
  creation, listing, cancellation, and answers;
- the proxy paths `/p/{proxy_target_id}/web/`, `/p/{proxy_target_id}/api/...`,
  and `/p/{proxy_target_id}/ws/client`; personal services also expose
  `/p/{proxy_target_id}/ws/terminal`, while Team task writes use the Team API;
- the podium outbound tunnel `WS /connect/v1`.
