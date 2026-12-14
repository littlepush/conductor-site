-- Bring the version 4 schema from Enterprise names to Team names and membership
-- ownership. Applied by the release db-migrate job in one transaction.
--
-- Site releases up to site_v0.0.13 applied 20261208_0004_enterprise_foundation.sql.
-- A released script is never edited, so this script runs after it and applies
-- the change. It runs before 20261210_0005_runtime_image_config.sql, which
-- references teams(id) and team_runtime_clusters. The job orders scripts by
-- file name, and the date in this file name places it between the two.
--
-- Effect on existing data, as the version 6 schema intends:
--   * Every row of the tables that belong to an enterprise is removed,
--     including registered runtime images. Site accounts, sessions, tokens,
--     devices, and personal services are kept.
--   * Table, column, function, trigger, constraint, index, and sequence names
--     change from enterprise to team.
--   * The bodies of the two trigger functions are replaced, because renaming
--     a function keeps its body and the old bodies use the old names.
--   * team_memberships is created when it is missing. The Owner memberships
--     of retained Site users are created by 20261210_0006_team_memberships.sql.
-- A fresh database runs this script on empty tables and reaches the same schema.

DO $conversion$
DECLARE
    table_record RECORD;
    object_record RECORD;
BEGIN
    IF to_regclass('public.enterprises') IS NOT NULL THEN
        -- 20261208_0004_enterprise_foundation.sql created these tables. Every
        -- row of them and of the tables that reference them is removed.
        -- team_upgrade_operations is not among them: script 0005 creates it.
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

        CREATE OR REPLACE FUNCTION validate_team_image()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        AS $function$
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
        $function$;

        CREATE OR REPLACE FUNCTION validate_runtime_cluster_image()
        RETURNS TRIGGER
        LANGUAGE plpgsql
        AS $function$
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
        $function$;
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

END
$conversion$;

INSERT INTO schema_migrations(name) VALUES ('20261209_0004_team_conversion.sql');
