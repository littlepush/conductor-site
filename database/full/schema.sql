-- Complete conductor_site schema (service schema version 6).
-- This file documents the full baseline after every applied change script.
-- The release db-migrate job applies database/changes/; the service verifies
-- the resulting schema at startup and never creates schema objects itself.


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
    id                    TEXT COLLATE "C" PRIMARY KEY,
    user_id               TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash            BYTEA NOT NULL UNIQUE,
    registration_key_hash BYTEA NOT NULL UNIQUE CHECK(length(registration_key_hash) = 32),
    name                  TEXT COLLATE "C" NOT NULL,
    created_at            TEXT COLLATE "C" NOT NULL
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

CREATE TABLE client_tokens (
    token_hash BYTEA PRIMARY KEY CHECK(length(token_hash) = 32),
    pat_hash   BYTEA NOT NULL REFERENCES app_tokens(token_hash) ON DELETE CASCADE,
    service_id TEXT COLLATE "C" NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    expires_at TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_client_tokens_pat ON client_tokens(pat_hash);
CREATE INDEX idx_client_tokens_service ON client_tokens(service_id);
CREATE INDEX idx_client_tokens_expires ON client_tokens(expires_at);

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
    state_hash         BYTEA NOT NULL PRIMARY KEY CHECK(length(state_hash) = 32),
    browser_hash       BYTEA NOT NULL CHECK(length(browser_hash) = 32),
    provider           TEXT COLLATE "C" NOT NULL
        CHECK(provider IN ('google', 'github', 'oidc')),
    issuer             TEXT COLLATE "C" NOT NULL,
    client_id          TEXT COLLATE "C" NOT NULL,
    verifier           TEXT COLLATE "C" NOT NULL CHECK(length(verifier) = 43),
    nonce              TEXT COLLATE "C" CHECK(nonce IS NULL OR length(nonce) = 43),
    next_path          TEXT COLLATE "C" NOT NULL,
    app_state          TEXT COLLATE "C",
    app_code_challenge TEXT COLLATE "C",
    expires_at         TEXT COLLATE "C" NOT NULL,
    CONSTRAINT external_login_requests_app_fields_check CHECK(
        (app_state IS NULL AND app_code_challenge IS NULL)
        OR (
            app_state IS NOT NULL
            AND app_code_challenge IS NOT NULL
            AND app_state ~ '^[A-Za-z0-9_-]{43}$'
            AND app_code_challenge ~ '^[A-Za-z0-9_-]{43}$'
        )
    )
);

CREATE INDEX idx_external_login_requests_expires ON external_login_requests(expires_at);

CREATE TABLE app_login_codes (
    code_hash      BYTEA PRIMARY KEY CHECK(length(code_hash) = 32),
    user_id        TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_challenge TEXT COLLATE "C" NOT NULL
        CHECK(code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    expires_at     TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_app_login_codes_expires ON app_login_codes(expires_at);

INSERT INTO meta(key, value) VALUES ('schema_version', '3');

INSERT INTO schema_migrations(name) VALUES ('20261129_0001_initial_schema.sql');
INSERT INTO schema_migrations(name) VALUES ('20261201_0002_app_login_codes.sql');
INSERT INTO schema_migrations(name) VALUES ('20261201_0003_service_tokens.sql');

-- Keep the version 4 scripts identical to the release change scripts.
\ir ../changes/20261208_0004_enterprise_foundation.sql
\ir ../changes/20261209_0004_team_conversion.sql

-- Keep the runtime image configuration identical to the release change script.
\ir ../changes/20261210_0005_runtime_image_config.sql

-- Record the Owner memberships of retained Site accounts.
\ir ../changes/20261210_0006_team_memberships.sql
