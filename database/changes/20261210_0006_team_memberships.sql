-- Replace the former business schema with Team names and membership ownership.
-- Existing business rows are intentionally removed; Site accounts and personal services remain.

DO $$
DECLARE
    table_record RECORD;
    object_record RECORD;
    user_record RECORD;
    new_team_id UUID;
BEGIN
    IF to_regclass('public.enterprises') IS NOT NULL THEN
        TRUNCATE TABLE enterprises CASCADE;
        DROP INDEX IF EXISTS idx_enterprises_owner;
        ALTER TABLE enterprises DROP COLUMN owner_user_id;
        ALTER TABLE enterprises RENAME TO teams;

        ALTER TABLE enterprise_iam_accounts RENAME TO team_iam_accounts;
        ALTER TABLE enterprise_iam_credentials RENAME TO team_iam_credentials;
        ALTER TABLE enterprise_llm_endpoints RENAME TO team_llm_endpoints;
        ALTER TABLE enterprise_images RENAME TO team_images;
        ALTER TABLE enterprise_image_uploads RENAME TO team_image_uploads;
        ALTER TABLE enterprise_volumes RENAME TO team_volumes;
        ALTER TABLE enterprise_runtime_clusters RENAME TO team_runtime_clusters;
        ALTER TABLE enterprise_runtime_instances RENAME TO team_runtime_instances;
        ALTER TABLE enterprise_agent_sessions RENAME TO team_agent_sessions;
        ALTER TABLE enterprise_agent_tasks RENAME TO team_agent_tasks;
        ALTER TABLE enterprise_task_answers RENAME TO team_task_answers;
        ALTER TABLE enterprise_request_keys RENAME TO team_request_keys;
        ALTER TABLE enterprise_scale_operations RENAME TO team_scale_operations;
        ALTER TABLE enterprise_upgrade_operations RENAME TO team_upgrade_operations;

        FOR table_record IN
            SELECT table_name
              FROM information_schema.columns
             WHERE table_schema = 'public' AND column_name = 'enterprise_id'
        LOOP
            EXECUTE format(
                'ALTER TABLE %I RENAME COLUMN enterprise_id TO team_id',
                table_record.table_name
            );
        END LOOP;

        ALTER FUNCTION enterprise_text_array_is_unique(TEXT[])
            RENAME TO team_text_array_is_unique;
        ALTER FUNCTION enterprise_models_are_valid(TEXT[])
            RENAME TO team_models_are_valid;
        ALTER FUNCTION validate_enterprise_image() RENAME TO validate_team_image;

        FOR object_record IN
            SELECT constraint_record.conname AS object_name,
                   table_class.relname AS table_name
              FROM pg_catalog.pg_constraint constraint_record
              JOIN pg_catalog.pg_class table_class
                ON table_class.oid = constraint_record.conrelid
              JOIN pg_catalog.pg_namespace namespace_record
                ON namespace_record.oid = table_class.relnamespace
             WHERE namespace_record.nspname = 'public'
               AND constraint_record.conname LIKE '%enterprise%'
        LOOP
            EXECUTE format(
                'ALTER TABLE %I RENAME CONSTRAINT %I TO %I',
                object_record.table_name,
                object_record.object_name,
                replace(object_record.object_name, 'enterprise', 'team')
            );
        END LOOP;

        FOR table_record IN
            SELECT c.relname AS object_name
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'public'
               AND c.relkind = 'i'
               AND c.relname LIKE '%enterprise%'
        LOOP
            EXECUTE format(
                'ALTER INDEX %I RENAME TO %I',
                table_record.object_name,
                replace(table_record.object_name, 'enterprise', 'team')
            );
        END LOOP;

        FOR table_record IN
            SELECT c.relname AS object_name
              FROM pg_catalog.pg_class c
              JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = 'public'
               AND c.relkind = 'S'
               AND c.relname LIKE '%enterprise%'
        LOOP
            EXECUTE format(
                'ALTER SEQUENCE %I RENAME TO %I',
                table_record.object_name,
                replace(table_record.object_name, 'enterprise', 'team')
            );
        END LOOP;

        FOR object_record IN
            SELECT trigger_record.tgname AS object_name,
                   table_class.relname AS table_name
              FROM pg_catalog.pg_trigger trigger_record
              JOIN pg_catalog.pg_class table_class
                ON table_class.oid = trigger_record.tgrelid
              JOIN pg_catalog.pg_namespace namespace_record
                ON namespace_record.oid = table_class.relnamespace
             WHERE namespace_record.nspname = 'public'
               AND NOT trigger_record.tgisinternal
               AND trigger_record.tgname LIKE '%enterprise%'
        LOOP
            EXECUTE format(
                'ALTER TRIGGER %I ON %I RENAME TO %I',
                object_record.object_name,
                object_record.table_name,
                replace(object_record.object_name, 'enterprise', 'team')
            );
        END LOOP;

        DELETE FROM site_config WHERE key = 'default_runtime_image_id';
    END IF;

    IF to_regclass('public.team_memberships') IS NULL THEN
        CREATE TABLE team_memberships (
            team_id    UUID NOT NULL REFERENCES teams(id) ON DELETE RESTRICT,
            user_id    TEXT COLLATE "C" NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
            role       TEXT COLLATE "C" NOT NULL CHECK(role IN ('owner', 'member')),
            created_at TIMESTAMPTZ NOT NULL,
            PRIMARY KEY(team_id, user_id)
        );
        CREATE INDEX idx_team_memberships_user
            ON team_memberships(user_id, created_at DESC, team_id DESC);
    END IF;

    FOR user_record IN
        SELECT id FROM users
         WHERE NOT EXISTS (
             SELECT 1 FROM team_memberships WHERE team_memberships.user_id = users.id
         )
         ORDER BY id
    LOOP
        new_team_id := gen_random_uuid();
        INSERT INTO teams(id, name, created_at)
        VALUES (new_team_id, 'user_default_team', CURRENT_TIMESTAMP);
        INSERT INTO team_memberships(team_id, user_id, role, created_at)
        VALUES (new_team_id, user_record.id, 'owner', CURRENT_TIMESTAMP);
    END LOOP;
END
$$;

UPDATE meta SET value = '6' WHERE key = 'schema_version' AND value = '5';

INSERT INTO schema_migrations(name)
VALUES ('20261210_0006_team_memberships.sql')
ON CONFLICT(name) DO NOTHING;
