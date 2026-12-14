-- Add service-specific credentials (service schema version 3).
-- Applied by the release db-migrate job in one transaction.

ALTER TABLE devices
    ADD COLUMN registration_key_hash BYTEA NOT NULL UNIQUE
        CHECK(length(registration_key_hash) = 32);

CREATE TABLE client_tokens (
    token_hash BYTEA PRIMARY KEY CHECK(length(token_hash) = 32),
    pat_hash   BYTEA NOT NULL REFERENCES app_tokens(token_hash) ON DELETE CASCADE,
    service_id TEXT COLLATE "C" NOT NULL REFERENCES services(id) ON DELETE CASCADE,
    expires_at TEXT COLLATE "C" NOT NULL
);

CREATE INDEX idx_client_tokens_pat ON client_tokens(pat_hash);
CREATE INDEX idx_client_tokens_service ON client_tokens(service_id);
CREATE INDEX idx_client_tokens_expires ON client_tokens(expires_at);

UPDATE meta SET value = '3' WHERE key = 'schema_version' AND value = '2';

INSERT INTO schema_migrations(name) VALUES ('20261201_0003_service_tokens.sql');
