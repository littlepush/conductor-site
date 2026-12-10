"""Enterprise runtime image validation and persistent volume registration."""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import PurePosixPath
from typing import Protocol
from urllib.parse import urlsplit

import asyncpg

from conductor_service.config import EnterpriseRuntimeConfig, OfficialRuntimeImage
from conductor_service.db import Database

_DIGEST_PATTERN = re.compile(r"^sha256:[0-9a-f]{64}$")
_DNS_LABEL_PATTERN = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_CREDENTIAL_ENV_NAME_PATTERN = re.compile(
    r"(?:^|_)(?:API_?KEY|PAT|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|"
    r"PRIVATE_?KEY|ACCESS_?KEY|AUTH_?TOKEN|AUTH_?SECRET)(?:_|$)"
)
_CREDENTIAL_ENV_NAMES = frozenset(
    {
        "DATABASE_URL",
        "DOCKER_AUTH_CONFIG",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "PGPASSWORD",
        "REDIS_URL",
    }
)
_PROTECTED_ROOT = ("opt", "conductor")
_CONTROLLED_ENV_NAMES = frozenset(
    {
        "CODEX_HOME",
        "HOME",
        "PATH",
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_STATE_HOME",
    }
)
_RESERVED_ENV_PREFIXES = ("BATON_", "CONDUCTOR_", "PODIUM_")
_FORBIDDEN_VOLUMES = (
    PurePosixPath("/opt/conductor"),
    PurePosixPath("/data"),
    PurePosixPath("/run/conductor"),
)


class ArtifactError(Exception):
    """A stable API error raised by image and volume operations."""

    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


@dataclass(frozen=True)
class RegistryCredentials:
    """Repository-scoped registry credentials returned by a verified adapter."""

    registry_url: str
    username: str = field(repr=False)
    password: str = field(repr=False)


@dataclass(frozen=True)
class RegistryImageMetadata:
    """OCI manifest and configuration values used for admission checks."""

    digest: str
    os: str
    architecture: str
    layer_digests: tuple[str, ...]
    rootfs_diff_ids: tuple[str, ...]
    entrypoint: tuple[str, ...]
    user: str
    env: dict[str, str]
    volumes: frozenset[str]


@dataclass(frozen=True)
class RegistryLayerEntry:
    """One normalized tar entry from an OCI image layer."""

    path: str
    kind: str
    link_target: str | None = None


@dataclass(frozen=True)
class VolumeObservation:
    """Kubernetes properties needed before a claim can be registered."""

    bound: bool
    volume_mode: str
    access_modes: tuple[str, ...]


class RegistryAdapter(Protocol):
    """A registry integration whose repository scope was verified out of band."""

    async def issue_upload_credentials(
        self, repository: str, expires_at: datetime
    ) -> RegistryCredentials:
        """Issue temporary push credentials restricted to exactly one repository."""

    async def inspect_image(self, repository: str, digest: str) -> RegistryImageMetadata | None:
        """Read the candidate manifest and image configuration without executing it."""

    async def layer_entries(
        self, repository: str, layer_digest: str
    ) -> tuple[RegistryLayerEntry, ...]:
        """Stream and parse one layer, returning entries without extracting its files."""

    async def issue_pull_credentials(self, repository: str) -> RegistryCredentials:
        """Issue Kubernetes pull credentials restricted to exactly one repository."""

    async def close(self) -> None:
        """Release network resources owned by the adapter."""


class VolumeInspector(Protocol):
    """Read persistent volume claims in one enterprise namespace."""

    async def inspect_volume(self, namespace: str, claim_name: str) -> VolumeObservation | None:
        """Return the current claim properties, or None when the claim is absent."""


def enterprise_namespace(config: EnterpriseRuntimeConfig, enterprise_id: str) -> str:
    """Return the deterministic namespace shared by one enterprise runtime cluster."""

    suffix = enterprise_id.replace("-", "")[:20]
    return f"{config.namespace_prefix}-{suffix}"


DEFAULT_IMAGE_CONFIG_KEY = "default_runtime_image_id"

logger = logging.getLogger(__name__)


def _default_image_id_from_value(value: object) -> str:
    """Extract the image id from one site_config JSONB value."""
    if isinstance(value, str):
        value = json.loads(value)
    image_id = value.get("image_id") if isinstance(value, dict) else None
    if not isinstance(image_id, str):
        raise RuntimeError("the default runtime image config is malformed")
    try:
        return str(uuid.UUID(image_id))
    except ValueError as exc:
        raise RuntimeError("the default runtime image config is malformed") from exc


class EnterpriseArtifacts:
    """Persist official and enterprise images plus verified shared volumes."""

    def __init__(
        self,
        database: Database,
        config: EnterpriseRuntimeConfig,
        registry: RegistryAdapter | None,
        volume_inspector: VolumeInspector,
    ) -> None:
        self._db = database
        self._config = config
        self._registry = registry
        self._volume_inspector = volume_inspector
        self._official_images = {image.id: image for image in config.official_images}

    async def initialize(self) -> None:
        """Seed official images and the default image config from the environment.

        The database is the only source of truth after the first boot. When
        any official image already exists, the environment declaration is
        ignored so that site administration API updates never require a
        service restart.
        """
        async with self._db.pool.acquire() as connection, connection.transaction():
            official_count = await connection.fetchval(
                "SELECT count(*) FROM enterprise_images WHERE enterprise_id IS NULL"
            )
            if official_count > 0:
                if self._official_images:
                    logger.warning(
                        "official runtime images are already registered; the %s"
                        " declaration is ignored",
                        "CONDUCTOR_SERVICE_OFFICIAL_RUNTIME_IMAGES",
                    )
            else:
                now = datetime.now(UTC)
                for image in self._official_images.values():
                    await self._insert_official_image(connection, image, now)
                    stored = await connection.fetchrow(
                        "SELECT * FROM enterprise_images WHERE id = $1", uuid.UUID(image.id)
                    )
                    if stored is None or not self._matches_official_image(stored, image):
                        raise RuntimeError("an official runtime image conflicts with the database")
            default = await connection.fetchval(
                "SELECT value FROM site_config WHERE key = $1", DEFAULT_IMAGE_CONFIG_KEY
            )
            if default is None and self._official_images:
                await self._write_default_image(connection, self._config.default_image_id)
            configured = await connection.fetchval(
                "SELECT value FROM site_config WHERE key = $1", DEFAULT_IMAGE_CONFIG_KEY
            )
            if configured is None:
                logger.warning(
                    "the default runtime image is not configured;"
                    " new runtime clusters cannot be created until it is set"
                )
                return
            try:
                default_id = _default_image_id_from_value(configured)
            except RuntimeError:
                logger.warning("the default runtime image config is malformed")
                return
            default = await connection.fetchrow(
                "SELECT enterprise_id, enabled FROM enterprise_images WHERE id = $1",
                uuid.UUID(default_id),
            )
            if default is None or default["enterprise_id"] is not None or not default["enabled"]:
                logger.warning("the configured default runtime image is unavailable")

    async def register_official_image(
        self, image: OfficialRuntimeImage, now: datetime
    ) -> tuple[asyncpg.Record, str]:
        """Insert one official image; replay returns 'replay', insert returns 'created'."""
        async with self._db.pool.acquire() as connection, connection.transaction():
            existing = await connection.fetchrow(
                "SELECT * FROM enterprise_images WHERE id = $1", uuid.UUID(image.id)
            )
            if existing is not None:
                if not self._matches_official_image(existing, image):
                    raise ArtifactError(
                        409,
                        "image_conflict",
                        "an official runtime image with the same id holds different fields",
                    )
                return existing, "replay"
            try:
                await self._insert_official_image(connection, image, now)
            except asyncpg.UniqueViolationError as exc:
                raise ArtifactError(
                    409,
                    "image_conflict",
                    "an official runtime image with the same reference already exists",
                ) from exc
            stored = await connection.fetchrow(
                "SELECT * FROM enterprise_images WHERE id = $1", uuid.UUID(image.id)
            )
            assert stored is not None
            return stored, "created"

    async def list_official_images(
        self, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        rows = await self._db.pool.fetch(
            "SELECT * FROM enterprise_images WHERE enterprise_id IS NULL"
            " ORDER BY created_at, id LIMIT $1 OFFSET $2",
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_images WHERE enterprise_id IS NULL"
        )
        return list(rows), int(total)

    async def set_default_image(self, image_id: str, now: datetime) -> None:
        """Point the default runtime image config at one enabled official image."""
        async with self._db.pool.acquire() as connection, connection.transaction():
            row = await connection.fetchrow(
                "SELECT enterprise_id, enabled FROM enterprise_images WHERE id = $1",
                uuid.UUID(image_id),
            )
            if row is None or row["enterprise_id"] is not None:
                raise ArtifactError(404, "image_not_found", "official runtime image not found")
            if not row["enabled"]:
                raise ArtifactError(
                    409, "image_unavailable", "the official runtime image is disabled"
                )
            await self._write_default_image(connection, image_id, now)

    @staticmethod
    async def read_default_image_id(connection: asyncpg.Connection) -> str | None:
        """Read the configured default image id, or None when not yet configured."""
        value = await connection.fetchval(
            "SELECT value FROM site_config WHERE key = $1", DEFAULT_IMAGE_CONFIG_KEY
        )
        if value is None:
            return None
        return _default_image_id_from_value(value)

    @staticmethod
    async def _insert_official_image(
        connection: asyncpg.Connection, image: OfficialRuntimeImage, now: datetime
    ) -> None:
        await connection.execute(
            "INSERT INTO enterprise_images("
            " id, enterprise_id, base_image_id, name, reference, architecture,"
            " runtime_contract_version, podium_version, baton_version, provider_versions,"
            " enabled, created_at)"
            " VALUES ($1, NULL, NULL, $2, $3, $4, $5, $6, $7, $8, true, $9)",
            uuid.UUID(image.id),
            image.name,
            image.reference,
            image.architecture,
            image.runtime_contract_version,
            image.podium_version,
            image.baton_version,
            json.dumps(image.provider_versions),
            now,
        )

    @staticmethod
    async def _write_default_image(
        connection: asyncpg.Connection, image_id: str, now: datetime | None = None
    ) -> None:
        stamp = now or datetime.now(UTC)
        await connection.execute(
            "INSERT INTO site_config(key, value, updated_at)"
            " VALUES ($1, $2::jsonb, $3)"
            " ON CONFLICT(key) DO UPDATE"
            " SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at",
            DEFAULT_IMAGE_CONFIG_KEY,
            json.dumps({"image_id": image_id}),
            stamp,
        )

    async def close(self) -> None:
        if self._registry is not None:
            await self._registry.close()

    async def create_upload(
        self, enterprise_id: str, name: str, now: datetime
    ) -> tuple[asyncpg.Record, RegistryCredentials]:
        if self._registry is None:
            raise ArtifactError(
                503,
                "image_upload_unavailable",
                "repository-scoped registry credentials are not configured",
            )
        upload_id = uuid.uuid4()
        repository = f"enterprise/{enterprise_id}/{upload_id}"
        expires_at = now + timedelta(hours=1)
        credentials = await self._registry.issue_upload_credentials(repository, expires_at)
        self._validate_registry_url(credentials.registry_url)
        if not credentials.username or not credentials.password:
            raise ArtifactError(
                503, "image_upload_unavailable", "registry credentials are incomplete"
            )
        row = await self._db.pool.fetchrow(
            "INSERT INTO enterprise_image_uploads("
            " enterprise_id, id, name, repository, state, expires_at, image_id,"
            " completion_hash, created_at)"
            " VALUES ($1, $2, $3, $4, 'pending', $5, NULL, NULL, $6) RETURNING *",
            uuid.UUID(enterprise_id),
            upload_id,
            name,
            repository,
            expires_at,
            now,
        )
        assert row is not None
        return row, credentials

    async def get_upload(
        self, enterprise_id: str, upload_id: str, now: datetime
    ) -> asyncpg.Record | None:
        row = await self._db.pool.fetchrow(
            "UPDATE enterprise_image_uploads"
            " SET state = CASE WHEN state = 'pending' AND expires_at <= $3"
            "                  THEN 'expired' ELSE state END"
            " WHERE enterprise_id = $1 AND id = $2 RETURNING *",
            uuid.UUID(enterprise_id),
            uuid.UUID(upload_id),
            now,
        )
        return row

    async def complete_upload(
        self,
        enterprise_id: str,
        upload_id: str,
        digest: str,
        architecture: str,
        base_image_id: str,
        now: datetime,
    ) -> tuple[asyncpg.Record, bool]:
        completion_hash = hashlib.sha256(
            json.dumps(
                {
                    "architecture": architecture,
                    "base_image_id": base_image_id,
                    "digest": digest,
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode()
        ).digest()
        upload = await self.get_upload(enterprise_id, upload_id, now)
        if upload is None:
            raise ArtifactError(404, "image_upload_not_found", "image upload not found")
        if upload["state"] == "expired":
            raise ArtifactError(409, "upload_expired", "image upload has expired")
        if upload["state"] == "completed":
            if upload["completion_hash"] != completion_hash:
                raise ArtifactError(409, "upload_conflict", "image upload was already completed")
            image = await self._db.pool.fetchrow(
                "SELECT * FROM enterprise_images WHERE enterprise_id = $1 AND id = $2",
                uuid.UUID(enterprise_id),
                upload["image_id"],
            )
            assert image is not None
            return image, False

        if self._registry is None:
            raise ArtifactError(
                503,
                "image_upload_unavailable",
                "repository-scoped registry credentials are not configured",
            )

        base = await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_images WHERE id = $1 AND enterprise_id IS NULL AND enabled",
            uuid.UUID(base_image_id),
        )
        official = self._official_images.get(base_image_id)
        if base is None or official is None:
            raise ArtifactError(
                409, "image_base_mismatch", "base_image_id is not an enabled official image"
            )
        metadata = await self._registry.inspect_image(upload["repository"], digest)
        if metadata is None:
            raise ArtifactError(409, "image_not_uploaded", "the image manifest was not uploaded")
        await self._validate_candidate(
            self._registry, upload["repository"], digest, architecture, official, metadata
        )
        pull_credentials = await self._registry.issue_pull_credentials(upload["repository"])
        self._validate_registry_url(pull_credentials.registry_url)
        if not pull_credentials.username or not pull_credentials.password:
            raise ArtifactError(
                503, "image_upload_unavailable", "registry pull credentials are incomplete"
            )
        reference = self._image_reference(
            pull_credentials.registry_url, upload["repository"], digest
        )
        image_id = uuid.uuid4()
        async with self._db.pool.acquire() as connection, connection.transaction():
            current = await connection.fetchrow(
                "SELECT * FROM enterprise_image_uploads"
                " WHERE enterprise_id = $1 AND id = $2 FOR UPDATE",
                uuid.UUID(enterprise_id),
                uuid.UUID(upload_id),
            )
            assert current is not None
            if current["state"] == "completed":
                if current["completion_hash"] != completion_hash:
                    raise ArtifactError(
                        409, "upload_conflict", "image upload was already completed"
                    )
                image = await connection.fetchrow(
                    "SELECT * FROM enterprise_images WHERE enterprise_id = $1 AND id = $2",
                    uuid.UUID(enterprise_id),
                    current["image_id"],
                )
                assert image is not None
                return image, False
            if current["state"] == "expired" or current["expires_at"] <= now:
                await connection.execute(
                    "UPDATE enterprise_image_uploads SET state = 'expired' WHERE id = $1",
                    current["id"],
                )
                raise ArtifactError(409, "upload_expired", "image upload has expired")
            image = await connection.fetchrow(
                "INSERT INTO enterprise_images("
                " id, enterprise_id, base_image_id, name, reference, architecture,"
                " runtime_contract_version, podium_version, baton_version, provider_versions,"
                " enabled, created_at)"
                " VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, true, $11) RETURNING *",
                image_id,
                uuid.UUID(enterprise_id),
                uuid.UUID(base_image_id),
                current["name"],
                reference,
                architecture,
                official.runtime_contract_version,
                official.podium_version,
                official.baton_version,
                json.dumps(official.provider_versions),
                now,
            )
            await connection.execute(
                "UPDATE enterprise_image_uploads"
                " SET state = 'completed', image_id = $2, completion_hash = $3 WHERE id = $1",
                current["id"],
                image_id,
                completion_hash,
            )
            assert image is not None
            return image, True

    async def list_images(
        self, enterprise_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        enterprise_uuid = uuid.UUID(enterprise_id)
        rows = await self._db.pool.fetch(
            "SELECT * FROM enterprise_images"
            " WHERE enterprise_id IS NULL OR enterprise_id = $1"
            " ORDER BY created_at, id LIMIT $2 OFFSET $3",
            enterprise_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_images"
            " WHERE enterprise_id IS NULL OR enterprise_id = $1",
            enterprise_uuid,
        )
        return list(rows), int(total)

    async def update_image(
        self, enterprise_id: str, image_id: str, enabled: bool
    ) -> asyncpg.Record:
        row = await self._db.pool.fetchrow(
            "SELECT * FROM enterprise_images"
            " WHERE id = $1 AND (enterprise_id IS NULL OR enterprise_id = $2)",
            uuid.UUID(image_id),
            uuid.UUID(enterprise_id),
        )
        if row is None:
            raise ArtifactError(404, "image_not_found", "image not found")
        if row["enterprise_id"] is None:
            raise ArtifactError(409, "image_immutable", "official images cannot be modified")
        updated = await self._db.pool.fetchrow(
            "UPDATE enterprise_images SET enabled = $3"
            " WHERE enterprise_id = $1 AND id = $2 RETURNING *",
            uuid.UUID(enterprise_id),
            uuid.UUID(image_id),
            enabled,
        )
        assert updated is not None
        return updated

    async def register_volume(
        self, enterprise_id: str, name: str, claim_name: str, now: datetime
    ) -> asyncpg.Record:
        namespace = enterprise_namespace(self._config, enterprise_id)
        observation = await self._volume_inspector.inspect_volume(namespace, claim_name)
        if observation is None:
            raise ArtifactError(404, "volume_not_found", "persistent volume claim not found")
        if (
            not observation.bound
            or observation.volume_mode != "Filesystem"
            or "ReadWriteMany" not in observation.access_modes
        ):
            raise ArtifactError(
                409,
                "volume_access_incompatible",
                "persistent volume claim must be Bound, Filesystem, and ReadWriteMany",
            )
        try:
            row = await self._db.pool.fetchrow(
                "INSERT INTO enterprise_volumes("
                " enterprise_id, id, name, claim_name, access_mode, enabled, created_at)"
                " VALUES ($1, $2, $3, $4, 'ReadWriteMany', true, $5) RETURNING *",
                uuid.UUID(enterprise_id),
                uuid.uuid4(),
                name,
                claim_name,
                now,
            )
        except asyncpg.UniqueViolationError as exc:
            raise ArtifactError(
                409, "volume_exists", "persistent volume claim is registered"
            ) from exc
        assert row is not None
        return row

    async def list_volumes(
        self, enterprise_id: str, limit: int, offset: int
    ) -> tuple[list[asyncpg.Record], int]:
        enterprise_uuid = uuid.UUID(enterprise_id)
        rows = await self._db.pool.fetch(
            "SELECT * FROM enterprise_volumes WHERE enterprise_id = $1"
            " ORDER BY created_at, id LIMIT $2 OFFSET $3",
            enterprise_uuid,
            limit,
            offset,
        )
        total = await self._db.pool.fetchval(
            "SELECT COUNT(*) FROM enterprise_volumes WHERE enterprise_id = $1",
            enterprise_uuid,
        )
        return list(rows), int(total)

    async def update_volume(
        self, enterprise_id: str, volume_id: str, enabled: bool
    ) -> asyncpg.Record:
        row = await self._db.pool.fetchrow(
            "UPDATE enterprise_volumes SET enabled = $3"
            " WHERE enterprise_id = $1 AND id = $2 RETURNING *",
            uuid.UUID(enterprise_id),
            uuid.UUID(volume_id),
            enabled,
        )
        if row is None:
            raise ArtifactError(404, "volume_not_found", "volume not found")
        return row

    @staticmethod
    def valid_digest(value: object) -> bool:
        return isinstance(value, str) and _DIGEST_PATTERN.fullmatch(value) is not None

    @staticmethod
    def valid_claim_name(value: object) -> bool:
        if not isinstance(value, str) or len(value) > 253:
            return False
        return all(_DNS_LABEL_PATTERN.fullmatch(label) is not None for label in value.split("."))

    @staticmethod
    def _matches_official_image(row: asyncpg.Record, image: OfficialRuntimeImage) -> bool:
        provider_versions = row["provider_versions"]
        if isinstance(provider_versions, str):
            provider_versions = json.loads(provider_versions)
        return (
            row["enterprise_id"] is None
            and row["base_image_id"] is None
            and row["name"] == image.name
            and row["reference"] == image.reference
            and row["architecture"] == image.architecture
            and row["runtime_contract_version"] == image.runtime_contract_version
            and row["podium_version"] == image.podium_version
            and row["baton_version"] == image.baton_version
            and dict(provider_versions) == image.provider_versions
        )

    @classmethod
    async def _validate_candidate(
        cls,
        registry: RegistryAdapter,
        repository: str,
        digest: str,
        requested_architecture: str,
        base: OfficialRuntimeImage,
        candidate: RegistryImageMetadata,
    ) -> None:
        if candidate.digest != digest:
            raise ArtifactError(409, "image_not_uploaded", "the manifest digest did not match")
        if candidate.os != "linux":
            raise ArtifactError(409, "image_contract_invalid", "runtime image must target Linux")
        if (
            requested_architecture != base.architecture
            or candidate.architecture != base.architecture
        ):
            raise ArtifactError(
                409, "image_architecture_mismatch", "runtime image architecture does not match"
            )
        base_layer_count = len(base.layer_digests)
        if (
            candidate.layer_digests[:base_layer_count] != base.layer_digests
            or candidate.rootfs_diff_ids[:base_layer_count] != base.rootfs_diff_ids
            or len(candidate.layer_digests) != len(candidate.rootfs_diff_ids)
            or len(candidate.layer_digests) < base_layer_count
        ):
            raise ArtifactError(
                409, "image_base_mismatch", "runtime image does not retain the official base layers"
            )
        if (
            candidate.entrypoint != base.entrypoint
            or candidate.user != base.user
            or cls._has_reserved_env_change(base.env, candidate.env)
            or cls._has_authentication_secret_env(candidate.env)
            or cls._has_forbidden_volume(candidate.volumes)
        ):
            raise ArtifactError(
                409,
                "image_contract_invalid",
                "runtime image configuration changes protected values",
            )
        for layer_digest in candidate.layer_digests[base_layer_count:]:
            entries = await registry.layer_entries(repository, layer_digest)
            if any(cls._entry_changes_protected_path(entry) for entry in entries):
                raise ArtifactError(
                    409,
                    "image_contract_invalid",
                    "runtime image layer changes protected content",
                )

    @staticmethod
    def _has_reserved_env_change(base: dict[str, str], candidate: dict[str, str]) -> bool:
        names = set(base) | set(candidate)
        for name in names:
            if (
                name in _CONTROLLED_ENV_NAMES or name.startswith(_RESERVED_ENV_PREFIXES)
            ) and candidate.get(name) != base.get(name):
                return True
        return False

    @staticmethod
    def _has_authentication_secret_env(candidate: dict[str, str]) -> bool:
        for name in candidate:
            normalized = name.upper()
            if normalized in _CREDENTIAL_ENV_NAMES or _CREDENTIAL_ENV_NAME_PATTERN.search(
                normalized
            ):
                return True
        return False

    @staticmethod
    def _has_forbidden_volume(volumes: frozenset[str]) -> bool:
        for raw in volumes:
            path = PurePosixPath(raw)
            if not path.is_absolute() or ".." in path.parts:
                return True
            for protected in _FORBIDDEN_VOLUMES:
                if path == protected or protected in path.parents or path in protected.parents:
                    return True
        return False

    @classmethod
    def _entry_changes_protected_path(cls, entry: RegistryLayerEntry) -> bool:
        path = cls._archive_path(entry.path)
        if path is None:
            return True
        if path[: len(_PROTECTED_ROOT)] == _PROTECTED_ROOT:
            return True
        if path == ("opt",) and entry.kind != "directory":
            return True
        target = cls._whiteout_target(path)
        if target is not None and (
            target[: len(_PROTECTED_ROOT)] == _PROTECTED_ROOT
            or _PROTECTED_ROOT[: len(target)] == target
        ):
            return True
        if entry.kind in {"hardlink", "symlink"}:
            link_target = cls._link_path(path, entry.kind, entry.link_target)
            if link_target is None:
                return True
            if link_target[: len(_PROTECTED_ROOT)] == _PROTECTED_ROOT:
                return True
        return False

    @staticmethod
    def _archive_path(value: str) -> tuple[str, ...] | None:
        if not value or value.startswith("/"):
            return None
        parts = tuple(part for part in PurePosixPath(value).parts if part not in {"", "."})
        if not parts or ".." in parts:
            return None
        return parts

    @staticmethod
    def _whiteout_target(path: tuple[str, ...]) -> tuple[str, ...] | None:
        name = path[-1]
        if name == ".wh..wh..opq":
            return path[:-1]
        if name.startswith(".wh."):
            return (*path[:-1], name.removeprefix(".wh."))
        return None

    @classmethod
    def _link_path(
        cls, path: tuple[str, ...], kind: str, link_target: str | None
    ) -> tuple[str, ...] | None:
        if link_target is None:
            return None
        if kind == "hardlink":
            return cls._archive_path(link_target.removeprefix("/"))
        if link_target.startswith("/"):
            return cls._archive_path(link_target.removeprefix("/"))
        combined = PurePosixPath(*path[:-1], link_target)
        parts: list[str] = []
        for part in combined.parts:
            if part in {"", "."}:
                continue
            if part == "..":
                if not parts:
                    return None
                parts.pop()
            else:
                parts.append(part)
        return tuple(parts) if parts else None

    @staticmethod
    def _validate_registry_url(value: str) -> None:
        parts = urlsplit(value)
        if (
            parts.scheme != "https"
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or parts.query
            or parts.fragment
        ):
            raise ArtifactError(503, "image_upload_unavailable", "registry URL is invalid")

    @staticmethod
    def _image_reference(registry_url: str, repository: str, digest: str) -> str:
        parts = urlsplit(registry_url)
        prefix = f"{parts.netloc}{parts.path.rstrip('/')}"
        return f"{prefix}/{repository}@{digest}"
