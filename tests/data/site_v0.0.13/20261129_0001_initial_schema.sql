-- Initial conductor_site schema (service schema version 1).
-- Applied by the release db-migrate job with one transaction per script and
-- ON_ERROR_STOP, so a failed script leaves no partial state. The service
-- itself never creates schema objects; it verifies the result at startup.
-- Each script records itself in schema_migrations inside the same
-- transaction, which is how the job decides what to skip on retries.

CREATE TABLE schema_migrations (
    name       TEXT COLLATE "C" PRIMARY KEY,
    applied_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE meta (
    key   TEXT COLLATE "C" PRIMARY KEY,
    value TEXT COLLATE "C" NOT NULL
);

CREATE TABLE users (
    id            TEXT COLLATE "C" PRIMARY KEY,
    email         TEXT COLLATE "C" NOT NULL UNIQUE,
    password_salt BYTEA NOT NULL,
    password_hash BYTEA NOT NULL,
    created_at    TEXT COLLATE "C" NOT NULL
);

CREATE TABLE web_sessions (
    id_hash    BYTEA PRIMARY KEY,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT COLLATE "C" NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_web_sessions_user ON web_sessions(user_id);

CREATE TABLE app_tokens (
    token_hash BYTEA PRIMARY KEY,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT COLLATE "C" NOT NULL,
    expires_at TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_app_tokens_user ON app_tokens(user_id);

CREATE TABLE device_codes (
    code_hash      BYTEA PRIMARY KEY,
    user_code_hash BYTEA NOT NULL UNIQUE,
    device_name    TEXT COLLATE "C" NOT NULL,
    status         TEXT COLLATE "C" NOT NULL
        CHECK(status IN ('pending', 'approved', 'consumed')),
    user_id        TEXT COLLATE "C" REFERENCES users(id),
    created_at     TEXT COLLATE "C" NOT NULL,
    expires_at     TEXT COLLATE "C" NOT NULL
);

CREATE TABLE devices (
    id         TEXT COLLATE "C" PRIMARY KEY,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash BYTEA NOT NULL UNIQUE,
    name       TEXT COLLATE "C" NOT NULL,
    created_at TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_devices_user ON devices(user_id);

CREATE TABLE services (
    id           TEXT COLLATE "C" PRIMARY KEY,
    device_id    TEXT COLLATE "C" NOT NULL UNIQUE
        REFERENCES devices(id) ON DELETE CASCADE,
    user_id      TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT COLLATE "C" NOT NULL,
    created_at   TEXT COLLATE "C" NOT NULL,
    last_seen_at TEXT COLLATE "C"
);

CREATE INDEX idx_services_user ON services(user_id, name, id);

CREATE TABLE rate_limits (
    scope             TEXT COLLATE "C" NOT NULL,
    subject_hash      BYTEA NOT NULL,
    window_started_at TEXT COLLATE "C" NOT NULL,
    attempts          INTEGER NOT NULL,
    PRIMARY KEY(scope, subject_hash)
);

CREATE TABLE external_identities (
    issuer     TEXT COLLATE "C" NOT NULL,
    subject    TEXT COLLATE "C" NOT NULL,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TEXT COLLATE "C" NOT NULL,
    PRIMARY KEY(issuer, subject)
);

CREATE INDEX idx_external_identities_user ON external_identities(user_id);

CREATE TABLE external_login_requests (
    state_hash   BYTEA NOT NULL PRIMARY KEY CHECK(length(state_hash) = 32),
    browser_hash BYTEA NOT NULL CHECK(length(browser_hash) = 32),
    provider     TEXT COLLATE "C" NOT NULL
        CHECK(provider IN ('google', 'github', 'oidc')),
    issuer       TEXT COLLATE "C" NOT NULL,
    client_id    TEXT COLLATE "C" NOT NULL,
    verifier     TEXT COLLATE "C" NOT NULL CHECK(length(verifier) = 43),
    nonce        TEXT COLLATE "C" CHECK(nonce IS NULL OR length(nonce) = 43),
    next_path    TEXT COLLATE "C" NOT NULL,
    expires_at   TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_external_login_requests_expires ON external_login_requests(expires_at);

INSERT INTO meta(key, value) VALUES ('schema_version', '1');

INSERT INTO schema_migrations(name) VALUES ('20261129_0001_initial_schema.sql');
