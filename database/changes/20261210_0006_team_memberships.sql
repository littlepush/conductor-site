-- Give every retained Site user one Owner membership of a default Team, and
-- record schema version 6. The change of the version 4 schema to Team names,
-- including team_memberships, is in 20261209_0004_team_conversion.sql.
-- Reapplying this initialization keeps existing Team rows unchanged.

DO $$
DECLARE
    user_record RECORD;
    new_team_id UUID;
BEGIN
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
