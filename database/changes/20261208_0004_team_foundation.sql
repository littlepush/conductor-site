-- Add team tenancy, IAM, endpoint, and task foundation tables (schema version 4).
-- Applied by the release db-migrate job in one transaction.

CREATE FUNCTION team_text_array_is_unique(values_to_check TEXT[])
RETURNS BOOLEAN
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT COUNT(*) = COUNT(DISTINCT value) FROM unnest(values_to_check) AS value
$$;

CREATE FUNCTION team_models_are_valid(models_to_check TEXT[])
RETURNS BOOLEAN
LANGUAGE SQL
IMMUTABLE
STRICT
AS $$
    SELECT COALESCE(
        bool_and(
            length(model) BETWEEN 1 AND 200
            AND model !~ '[[:cntrl:]]'
        ),
        false
    )
    FROM unnest(models_to_check) AS model
$$;

CREATE TABLE teams (
    id         UUID PRIMARY KEY,
    name       TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE team_memberships (
    team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    role       TEXT COLLATE "C" NOT NULL CHECK(role IN ('owner', 'member')),
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY(team_id, user_id)
);

CREATE INDEX idx_team_memberships_user
    ON team_memberships(user_id, created_at DESC, team_id DESC);

CREATE TABLE team_iam_accounts (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id            UUID PRIMARY KEY,
    name          TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    permissions   TEXT[] NOT NULL CHECK(
        cardinality(permissions) BETWEEN 1 AND 6
        AND permissions <@ ARRAY[
            'tasks:create', 'tasks:read', 'tasks:cancel', 'tasks:answer',
            'config:read', 'config:write'
        ]::TEXT[]
        AND team_text_array_is_unique(permissions)
    ),
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL,
    updated_at    TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id)
);

CREATE INDEX idx_team_iam_accounts_list
    ON team_iam_accounts(team_id, created_at DESC, id DESC);

CREATE TABLE team_iam_credentials (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id             UUID PRIMARY KEY,
    iam_account_id UUID NOT NULL,
    token_hash     BYTEA NOT NULL UNIQUE CHECK(length(token_hash) = 32),
    created_at     TIMESTAMPTZ NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    revoked_at     TIMESTAMPTZ,
    UNIQUE(team_id, id),
    FOREIGN KEY(team_id, iam_account_id)
        REFERENCES team_iam_accounts(team_id, id) ON DELETE RESTRICT,
    CHECK(expires_at > created_at),
    CHECK(revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX idx_team_iam_credentials_account
    ON team_iam_credentials(team_id, iam_account_id, created_at DESC, id DESC);

CREATE TABLE team_llm_endpoints (
    team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id               UUID PRIMARY KEY,
    name             TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    provider         TEXT COLLATE "C" NOT NULL CHECK(provider IN ('codex', 'opencode')),
    auth_mode        TEXT COLLATE "C" NOT NULL CHECK(auth_mode = 'token'),
    protocol         TEXT COLLATE "C" NOT NULL
        CHECK(protocol IN ('openai_responses', 'openai_chat')),
    base_url         TEXT COLLATE "C" NOT NULL CHECK(length(base_url) BETWEEN 1 AND 2048),
    models           TEXT[] NOT NULL CHECK(
        cardinality(models) BETWEEN 1 AND 100
        AND team_text_array_is_unique(models)
        AND team_models_are_valid(models)
    ),
    encrypted_api_key BYTEA NOT NULL,
    revision         BIGINT NOT NULL DEFAULT 1 CHECK(revision > 0),
    enabled          BOOLEAN NOT NULL DEFAULT true,
    created_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    CHECK(
        (provider = 'codex' AND protocol = 'openai_responses')
        OR provider = 'opencode'
    )
);

CREATE INDEX idx_team_llm_endpoints_list
    ON team_llm_endpoints(team_id, created_at DESC, id DESC);

CREATE TABLE team_images (
    id                       UUID PRIMARY KEY,
    team_id            UUID REFERENCES teams(id) ON DELETE RESTRICT,
    base_image_id            UUID REFERENCES team_images(id) ON DELETE RESTRICT,
    name                     TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    reference                TEXT COLLATE "C" NOT NULL UNIQUE,
    architecture             TEXT COLLATE "C" NOT NULL,
    runtime_contract_version INTEGER NOT NULL CHECK(runtime_contract_version = 1),
    podium_version           TEXT COLLATE "C" NOT NULL CHECK(length(podium_version) BETWEEN 1 AND 100),
    baton_version            TEXT COLLATE "C" NOT NULL CHECK(length(baton_version) BETWEEN 1 AND 100),
    provider_versions        JSONB NOT NULL,
    enabled                  BOOLEAN NOT NULL DEFAULT true,
    created_at               TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    CHECK(
        (team_id IS NULL AND base_image_id IS NULL)
        OR (team_id IS NOT NULL AND base_image_id IS NOT NULL)
    )
);

CREATE FUNCTION validate_team_image()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    base_team_id UUID;
    base_architecture TEXT;
BEGIN
    IF TG_OP = 'UPDATE' AND (
        NEW.team_id IS DISTINCT FROM OLD.team_id
        OR NEW.base_image_id IS DISTINCT FROM OLD.base_image_id
        OR NEW.reference IS DISTINCT FROM OLD.reference
        OR NEW.architecture IS DISTINCT FROM OLD.architecture
        OR NEW.runtime_contract_version IS DISTINCT FROM OLD.runtime_contract_version
        OR NEW.podium_version IS DISTINCT FROM OLD.podium_version
        OR NEW.baton_version IS DISTINCT FROM OLD.baton_version
        OR NEW.provider_versions IS DISTINCT FROM OLD.provider_versions
    ) THEN
        RAISE EXCEPTION 'registered image identity and contract fields are immutable'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.team_id IS NOT NULL THEN
        SELECT team_id, architecture
          INTO base_team_id, base_architecture
          FROM team_images
         WHERE id = NEW.base_image_id;
        IF NOT FOUND OR base_team_id IS NOT NULL OR base_architecture <> NEW.architecture THEN
            RAISE EXCEPTION 'team image must use an official base image of the same architecture'
                USING ERRCODE = 'foreign_key_violation';
        END IF;
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER team_images_validate
BEFORE INSERT OR UPDATE ON team_images
FOR EACH ROW EXECUTE FUNCTION validate_team_image();

CREATE TABLE team_image_uploads (
    team_id  UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id             UUID PRIMARY KEY,
    name           TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    repository     TEXT COLLATE "C" NOT NULL,
    state          TEXT COLLATE "C" NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    image_id       UUID,
    completion_hash BYTEA CHECK(completion_hash IS NULL OR length(completion_hash) = 32),
    created_at     TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, repository),
    FOREIGN KEY(team_id, image_id)
        REFERENCES team_images(team_id, id) ON DELETE RESTRICT
);

CREATE TABLE team_volumes (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id            UUID PRIMARY KEY,
    name          TEXT COLLATE "C" NOT NULL CHECK(length(name) BETWEEN 1 AND 80),
    claim_name    TEXT COLLATE "C" NOT NULL,
    access_mode   TEXT COLLATE "C" NOT NULL CHECK(access_mode = 'ReadWriteMany'),
    enabled       BOOLEAN NOT NULL DEFAULT true,
    created_at    TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, claim_name)
);

CREATE TABLE team_runtime_clusters (
    team_id       UUID NOT NULL UNIQUE REFERENCES teams(id) ON DELETE RESTRICT,
    id                  UUID PRIMARY KEY,
    image_id            UUID NOT NULL REFERENCES team_images(id) ON DELETE RESTRICT,
    replicas            INTEGER NOT NULL CHECK(replicas BETWEEN 1 AND 100),
    desired_replicas    INTEGER NOT NULL CHECK(desired_replicas BETWEEN 1 AND 100),
    max_baton_processes INTEGER NOT NULL CHECK(max_baton_processes BETWEEN 1 AND 100),
    shared_volume_id    UUID,
    state_storage       JSONB NOT NULL,
    state               TEXT COLLATE "C" NOT NULL
        CHECK(state IN ('provisioning', 'ready', 'degraded', 'failed')),
    failure_code        TEXT COLLATE "C",
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    FOREIGN KEY(team_id, shared_volume_id)
        REFERENCES team_volumes(team_id, id) ON DELETE RESTRICT
);

CREATE FUNCTION validate_runtime_cluster_image()
RETURNS TRIGGER
LANGUAGE plpgsql
AS $$
DECLARE
    image_team_id UUID;
BEGIN
    SELECT team_id INTO image_team_id
      FROM team_images
     WHERE id = NEW.image_id;
    IF NOT FOUND OR (image_team_id IS NOT NULL AND image_team_id <> NEW.team_id) THEN
        RAISE EXCEPTION 'runtime image does not belong to this team'
            USING ERRCODE = 'foreign_key_violation';
    END IF;
    RETURN NEW;
END
$$;

CREATE TRIGGER team_runtime_clusters_validate_image
BEFORE INSERT OR UPDATE OF team_id, image_id ON team_runtime_clusters
FOR EACH ROW EXECUTE FUNCTION validate_runtime_cluster_image();

CREATE TABLE team_runtime_instances (
    team_id               UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id                          UUID PRIMARY KEY,
    cluster_id                  UUID NOT NULL,
    ordinal                     INTEGER NOT NULL CHECK(ordinal >= 0),
    admission_state             TEXT COLLATE "C" NOT NULL
        CHECK(admission_state IN ('active', 'draining', 'stopped')),
    boot_id                     UUID,
    confirmed_stopped_boot_id   UUID,
    confirmed_stopped_at        TIMESTAMPTZ,
    pod_uid                     TEXT COLLATE "C",
    state                       TEXT COLLATE "C" NOT NULL
        CHECK(state IN ('starting', 'ready', 'unavailable', 'recovery_required')),
    failure_code                TEXT COLLATE "C",
    first_ready_at              TIMESTAMPTZ,
    observed_live_baton         INTEGER CHECK(observed_live_baton IS NULL OR observed_live_baton >= 0),
    observed_spawn_reservations INTEGER CHECK(
        observed_spawn_reservations IS NULL OR observed_spawn_reservations >= 0
    ),
    observed_waiting_jobs       INTEGER CHECK(observed_waiting_jobs IS NULL OR observed_waiting_jobs >= 0),
    observed_admitted_turns     INTEGER CHECK(
        observed_admitted_turns IS NULL OR observed_admitted_turns >= 0
    ),
    observed_at                 TIMESTAMPTZ,
    created_at                  TIMESTAMPTZ NOT NULL,
    updated_at                  TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, cluster_id, id),
    UNIQUE(cluster_id, ordinal),
    CHECK(
        (confirmed_stopped_boot_id IS NULL) = (confirmed_stopped_at IS NULL)
    ),
    FOREIGN KEY(team_id, cluster_id)
        REFERENCES team_runtime_clusters(team_id, id) ON DELETE RESTRICT
);

CREATE SEQUENCE team_ready_ticket_sequence AS BIGINT;

CREATE TABLE team_agent_sessions (
    team_id              UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id                         UUID PRIMARY KEY,
    cluster_id                 UUID NOT NULL,
    home_instance_id           UUID,
    owner_instance_id          UUID,
    owner_boot_id              UUID,
    owner_epoch                BIGINT NOT NULL DEFAULT 0 CHECK(owner_epoch >= 0),
    checkpoint_generation      UUID,
    checkpoint_manifest_sha256 TEXT COLLATE "C",
    checkpoint_bindings        JSONB NOT NULL DEFAULT '[]'::JSONB,
    podium_session_id          TEXT COLLATE "C",
    provider                   TEXT COLLATE "C" NOT NULL CHECK(provider IN ('codex', 'opencode')),
    model                      TEXT COLLATE "C" NOT NULL,
    endpoint_id                UUID NOT NULL,
    endpoint_revision          BIGINT NOT NULL CHECK(endpoint_revision > 0),
    endpoint_snapshot          JSONB NOT NULL,
    encrypted_api_key          BYTEA NOT NULL,
    workspace                  JSONB NOT NULL,
    active_task_id             UUID,
    next_seq                   BIGINT NOT NULL DEFAULT 1 CHECK(next_seq > 0),
    ready_ticket               BIGINT,
    blocked_reason             TEXT COLLATE "C",
    created_at                 TIMESTAMPTZ NOT NULL,
    updated_at                 TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, podium_session_id),
    UNIQUE(ready_ticket),
    FOREIGN KEY(team_id, cluster_id)
        REFERENCES team_runtime_clusters(team_id, id) ON DELETE RESTRICT,
    FOREIGN KEY(team_id, cluster_id, home_instance_id)
        REFERENCES team_runtime_instances(team_id, cluster_id, id) ON DELETE RESTRICT,
    FOREIGN KEY(team_id, cluster_id, owner_instance_id)
        REFERENCES team_runtime_instances(team_id, cluster_id, id) ON DELETE RESTRICT,
    FOREIGN KEY(team_id, endpoint_id)
        REFERENCES team_llm_endpoints(team_id, id) ON DELETE RESTRICT
);

CREATE INDEX idx_team_agent_sessions_ready
    ON team_agent_sessions(team_id, ready_ticket)
    WHERE ready_ticket IS NOT NULL;

CREATE TABLE team_agent_tasks (
    team_id       UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id                  UUID PRIMARY KEY,
    session_id          UUID NOT NULL,
    session_seq         BIGINT NOT NULL CHECK(session_seq > 0),
    created_by_kind     TEXT COLLATE "C" NOT NULL CHECK(created_by_kind IN ('user', 'iam')),
    created_by_id       TEXT COLLATE "C" NOT NULL,
    request_body        JSONB NOT NULL,
    request_hash        BYTEA NOT NULL CHECK(length(request_hash) = 32),
    state               TEXT COLLATE "C" NOT NULL CHECK(state IN (
        'queued', 'dispatching', 'accepted', 'running', 'waiting_input',
        'runtime_unconfirmed', 'cancelling', 'completed', 'failed', 'cancelled',
        'timed_out', 'incomplete'
    )),
    terminal_target     TEXT COLLATE "C" CHECK(terminal_target IN ('cancelled', 'timed_out')),
    instance_id         UUID,
    owner_epoch         BIGINT CHECK(owner_epoch IS NULL OR owner_epoch >= 0),
    phase               TEXT COLLATE "C" CHECK(phase IN ('restoring', 'executing', 'checkpointing')),
    admitted            BOOLEAN NOT NULL DEFAULT false,
    dispatch_claim_id   UUID,
    dispatch_claim_until TIMESTAMPTZ,
    accepted_boot_id    UUID,
    podium_session_id   TEXT COLLATE "C",
    podium_turn_id      TEXT COLLATE "C",
    ever_spawned        BOOLEAN NOT NULL DEFAULT false,
    processes_reaped    BOOLEAN NOT NULL DEFAULT false,
    response            TEXT COLLATE "C",
    waiting             JSONB,
    error_code          TEXT COLLATE "C",
    error_message       TEXT COLLATE "C",
    cancel_requested_at TIMESTAMPTZ,
    started_at          TIMESTAMPTZ,
    finished_at         TIMESTAMPTZ,
    observed_at         TIMESTAMPTZ,
    podium_updated_at   TIMESTAMPTZ,
    deadline_at         TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL,
    updated_at          TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, id, session_id),
    UNIQUE(session_id, session_seq),
    FOREIGN KEY(team_id, session_id)
        REFERENCES team_agent_sessions(team_id, id) ON DELETE RESTRICT,
    FOREIGN KEY(team_id, instance_id)
        REFERENCES team_runtime_instances(team_id, id) ON DELETE RESTRICT,
    CHECK(
        admitted = (state IN (
            'dispatching', 'accepted', 'running', 'waiting_input',
            'runtime_unconfirmed', 'cancelling'
        ))
    )
);

CREATE UNIQUE INDEX idx_team_agent_tasks_one_admitted
    ON team_agent_tasks(session_id) WHERE admitted;
CREATE INDEX idx_team_agent_tasks_queued
    ON team_agent_tasks(session_id, session_seq) WHERE state = 'queued';
CREATE INDEX idx_team_agent_tasks_instance
    ON team_agent_tasks(instance_id) WHERE admitted;
CREATE INDEX idx_team_agent_tasks_deadline
    ON team_agent_tasks(deadline_at)
    WHERE state NOT IN ('completed', 'failed', 'cancelled', 'timed_out', 'incomplete');
CREATE INDEX idx_team_agent_tasks_dispatch_claim
    ON team_agent_tasks(dispatch_claim_until) WHERE state = 'dispatching';
CREATE INDEX idx_team_agent_tasks_list
    ON team_agent_tasks(team_id, created_at DESC, id DESC);

ALTER TABLE team_agent_sessions
    ADD CONSTRAINT team_agent_sessions_active_task_fkey
    FOREIGN KEY(team_id, active_task_id, id)
    REFERENCES team_agent_tasks(team_id, id, session_id)
    DEFERRABLE INITIALLY DEFERRED;

CREATE TABLE team_task_answers (
    team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id               UUID PRIMARY KEY,
    task_id          UUID NOT NULL,
    waiting_revision UUID NOT NULL,
    answer           JSONB NOT NULL,
    request_hash     BYTEA NOT NULL CHECK(length(request_hash) = 32),
    state            TEXT COLLATE "C" NOT NULL CHECK(state IN ('pending', 'accepted', 'rejected')),
    result_code      TEXT COLLATE "C",
    created_at       TIMESTAMPTZ NOT NULL,
    updated_at       TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    FOREIGN KEY(team_id, task_id)
        REFERENCES team_agent_tasks(team_id, id) ON DELETE RESTRICT
);

CREATE TABLE team_request_keys (
    team_id UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id            UUID PRIMARY KEY,
    operation     TEXT COLLATE "C" NOT NULL,
    parent_id     TEXT COLLATE "C" NOT NULL,
    key           TEXT COLLATE "C" NOT NULL CHECK(length(key) BETWEEN 1 AND 255),
    request_hash  BYTEA NOT NULL CHECK(length(request_hash) = 32),
    session_id    UUID,
    task_id       UUID,
    answer_id     UUID,
    created_at    TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, operation, parent_id, key),
    FOREIGN KEY(team_id, session_id)
        REFERENCES team_agent_sessions(team_id, id) ON DELETE RESTRICT,
    FOREIGN KEY(team_id, task_id)
        REFERENCES team_agent_tasks(team_id, id) ON DELETE RESTRICT,
    FOREIGN KEY(team_id, answer_id)
        REFERENCES team_task_answers(team_id, id) ON DELETE RESTRICT
);

CREATE TABLE team_scale_operations (
    team_id          UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
    id                     UUID PRIMARY KEY,
    cluster_id             UUID NOT NULL,
    from_replicas          INTEGER NOT NULL CHECK(from_replicas BETWEEN 1 AND 100),
    target_replicas        INTEGER NOT NULL CHECK(target_replicas BETWEEN 1 AND 100),
    state                  TEXT COLLATE "C" NOT NULL CHECK(state IN (
        'scaling_up', 'draining', 'applying', 'completed', 'failed'
    )),
    retiring_instance_ids  UUID[] NOT NULL DEFAULT '{}'::UUID[],
    request_key            TEXT COLLATE "C" NOT NULL,
    request_hash           BYTEA NOT NULL CHECK(length(request_hash) = 32),
    error_code             TEXT COLLATE "C",
    error_message          TEXT COLLATE "C",
    created_at             TIMESTAMPTZ NOT NULL,
    updated_at             TIMESTAMPTZ NOT NULL,
    UNIQUE(team_id, id),
    UNIQUE(team_id, request_key),
    FOREIGN KEY(team_id, cluster_id)
        REFERENCES team_runtime_clusters(team_id, id) ON DELETE RESTRICT
);

CREATE UNIQUE INDEX idx_team_scale_operations_active_cluster
    ON team_scale_operations(cluster_id)
    WHERE state IN ('scaling_up', 'draining', 'applying');

UPDATE meta SET value = '4' WHERE key = 'schema_version' AND value = '3';

INSERT INTO schema_migrations(name) VALUES ('20261208_0004_team_foundation.sql');
