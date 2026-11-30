-- Add App external-login delivery storage (service schema version 2).
-- Applied by the release db-migrate job in one transaction.

ALTER TABLE external_login_requests
    ADD COLUMN app_state TEXT COLLATE "C",
    ADD COLUMN app_code_challenge TEXT COLLATE "C",
    ADD CONSTRAINT external_login_requests_app_fields_check CHECK(
        (app_state IS NULL AND app_code_challenge IS NULL)
        OR (
            app_state IS NOT NULL
            AND app_code_challenge IS NOT NULL
            AND app_state ~ '^[A-Za-z0-9_-]{43}$'
            AND app_code_challenge ~ '^[A-Za-z0-9_-]{43}$'
        )
    );

CREATE TABLE app_login_codes (
    code_hash      BYTEA PRIMARY KEY CHECK(length(code_hash) = 32),
    user_id        TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_challenge TEXT COLLATE "C" NOT NULL
        CHECK(code_challenge ~ '^[A-Za-z0-9_-]{43}$'),
    expires_at     TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_app_login_codes_expires ON app_login_codes(expires_at);

UPDATE meta SET value = '2' WHERE key = 'schema_version' AND value = '1';

INSERT INTO schema_migrations(name) VALUES ('20261201_0002_app_login_codes.sql');
