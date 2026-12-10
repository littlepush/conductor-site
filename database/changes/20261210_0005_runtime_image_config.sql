-- Runtime image configuration: dynamic official images, site admin tokens,
-- and team cluster upgrade operations.

CREATE TABLE site_config (
    key        TEXT COLLATE "C" PRIMARY KEY,
    value      JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE site_admin_tokens (
    id           UUID PRIMARY KEY,
    label        TEXT COLLATE "C" NOT NULL CHECK(length(label) BETWEEN 1 AND 80),
    token_hash   BYTEA NOT NULL UNIQUE CHECK(length(token_hash) = 32),
    created_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ,
    CHECK(revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE TABLE team_upgrade_operations (
    team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id               UUID PRIMARY KEY,
    cluster_id       UUID NOT NULL,
    from_image_id    UUID NOT NULL,
    target_image_id  UUID NOT NULL,
    state            TEXT COLLATE "C" NOT NULL CHECK(state IN (
        'draining', 'replacing', 'completed', 'failed'
    )),
    current_ordinal  INTEGER,
    request_key      TEXT COLLATE "C" NOT NULL,
    request_hash     BYTEA NOT NULL CHECK(length(request_hash) = 32),
    error_code       TEXT COLLATE "C",
    error_message    TEXT COLLATE "C",
    created_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, request_key),
    FOREIGN KEY(team_id, cluster_id)
        REFERENCES team_runtime_clusters(team_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX idx_team_upgrade_operations_active_cluster
    ON team_upgrade_operations(cluster_id)
    WHERE state IN ('draining', 'replacing');

UPDATE meta SET value = '5' WHERE key = 'schema_version' AND value = '4';

INSERT INTO schema_migrations(name) VALUES ('20261210_0005_runtime_image_config.sql');
