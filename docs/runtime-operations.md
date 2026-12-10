# Runtime image operations

This manual covers the dynamic runtime image configuration: how official
images are registered, how the default image is changed, and how enterprise
cluster upgrades are operated. It complements the API reference in
`docs/api.md` (§9.4, §9.5, §9.9).

## Concepts

- Official runtime images live in the `enterprise_images` table with
  `enterprise_id` NULL. The database is the only source of truth.
- The dynamic default image for new clusters is the `site_config` row with key
  `default_runtime_image_id`. Cluster creation reads it directly, so a change
  takes effect immediately and never requires a service restart.
- Existing clusters keep their current image. Their owners start a rolling
  upgrade themselves from the services page or the upgrade endpoint.

## First start seeding

When the service starts with an empty official image table and the
`CONDUCTOR_SERVICE_OFFICIAL_RUNTIME_IMAGES` environment declaration is
present, it inserts the declared images and writes
`default_runtime_image_id` from `CONDUCTOR_SERVICE_DEFAULT_RUNTIME_IMAGE_ID`.
Once any official image exists in the database, the environment declaration
is ignored and only logged as a warning; configuration is then changed only
through the site administration API.

## Site administration tokens

Create the first token inside the Site deployment:

```
python -m conductor_service admin-token create --label release-pipeline
```

The command connects with `CONDUCTOR_SERVICE_DATABASE_URL`, initializes or
verifies the schema, and prints the token id and the plaintext token once.
Store the plaintext in a protected CI variable; it cannot be recovered later.

Revoking is a single SQL statement inside `psql`:

```
UPDATE site_admin_tokens SET revoked_at = now() WHERE id = '<token id>';
```

Revocation takes effect on the next request. Create a replacement token
before revoking when a caller must keep working.

## Registering images and changing the default

The release pipeline performs these calls, but they also work manually with
`curl`:

```
curl -X POST "$SITE/api/conductor/site-admin/v1/runtime-images" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d @image.json
```

`image.json` uses the exact field set of the environment declaration. Use a
stable id derived from the image reference (for example `uuid5` over the
digest reference) so a retry replays instead of failing with
`image_conflict`. Then:

```
curl -X PUT "$SITE/api/conductor/site-admin/v1/runtime-config/default-image" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"image_id": "<id>"}'
```

Both endpoints are idempotent: registering the same image again returns 200,
and setting the same default is a no-op write.

## Enterprise cluster upgrades

Enterprise owners start an upgrade from the services page ("Runtime cluster"
section) or with:

```
curl -X POST "$SITE/api/conductor/enterprise/v1/enterprises/$EID/runtime-cluster/upgrade" \
  -H "Authorization: Bearer $IAM_TOKEN" -H "Idempotency-Key: $KEY" \
  -H "Content-Type: application/json" -d '{"image_id": "<id>"}'
```

The reconciler drains and replaces one instance at a time; running tasks are
never interrupted. Poll
`GET .../runtime-cluster/upgrade` for the operation state.

Failure handling: an operation stuck in `replacing` for ten minutes is marked
`failed` with `upgrade_replacement_timeout` (typical cause: the new image
cannot start). Replaced instances keep the new image, the rest keep the old
one. Issue a new upgrade request — including one pointing back to the
previous image — to converge the cluster again. Permanent resource errors
(such as a rejected manifest) mark the operation `failed` with
`resource_reconcile_failed`; fix the resource and retry.

While an upgrade is unfinished, scale requests are rejected with
`scale_in_progress` on the upgrade side and `upgrade_in_progress` on the
scale side. Let one operation finish before starting the other.

## Rollback notes

The code change is backward compatible with the environment seeding path, so
a rollback of the service keeps working: the extra tables remain unused, and
the `OnDelete` update strategy simply means Pod replacement only happens
through the upgrade flow or manual Pod deletion.
