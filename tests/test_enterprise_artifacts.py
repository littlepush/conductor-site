from __future__ import annotations

import dataclasses
import uuid
from datetime import datetime

import pytest
import pytest_asyncio
from aiohttp.test_utils import TestClient, TestServer
from tests.helpers import cookie_headers, cookie_origin_headers, register_user

from conductor_service.config import EnterpriseRuntimeConfig, OfficialRuntimeImage
from conductor_service.enterprise_artifacts import (
    EnterpriseArtifacts,
    RegistryCredentials,
    RegistryImageMetadata,
    RegistryLayerEntry,
    VolumeObservation,
    enterprise_namespace,
)
from conductor_service.keys import KEY_CONFIG, KEY_DB
from conductor_service.server import create_app

PREFIX = "/api/conductor/enterprise/v1"
BASE_IMAGE_ID = "30df2ab8-3c7b-4018-95cf-fd4d1222c87f"
BASE_LAYER = "sha256:" + "a" * 64
BASE_DIFF_ID = "sha256:" + "b" * 64
CANDIDATE_DIGEST = "sha256:" + "c" * 64
ADDED_LAYER = "sha256:" + "d" * 64
ADDED_DIFF_ID = "sha256:" + "e" * 64


def _official_image() -> OfficialRuntimeImage:
    return OfficialRuntimeImage(
        id=BASE_IMAGE_ID,
        name="Official amd64",
        reference="registry.example.test/official/runtime@sha256:" + "f" * 64,
        architecture="amd64",
        runtime_contract_version=1,
        podium_version="0.9.7",
        baton_version="0.9.7",
        provider_versions={"codex": "1.2.3", "opencode": "2.1.2"},
        layer_digests=(BASE_LAYER,),
        rootfs_diff_ids=(BASE_DIFF_ID,),
        entrypoint=("/opt/conductor/bin/runtime-start",),
        user="10001:10001",
        env={"PATH": "/opt/conductor/providers:/usr/bin", "PODIUM_MANAGED_MODE": "1"},
        volumes=frozenset(),
    )


def _runtime_config() -> EnterpriseRuntimeConfig:
    return EnterpriseRuntimeConfig(
        default_image_id=BASE_IMAGE_ID,
        namespace_prefix="conductor-enterprise",
        storage_class="rwx-test",
        storage_size_gib=20,
        cpu_request_millicores=500,
        cpu_limit_millicores=1000,
        memory_request_mib=512,
        memory_limit_mib=1024,
        official_images=(_official_image(),),
    )


class MemoryArtifactDriver:
    def __init__(self) -> None:
        self.volumes: dict[tuple[str, str], VolumeObservation] = {}
        self.inspections: list[tuple[str, str]] = []

    async def close(self) -> None:
        return None

    async def inspect_volume(self, namespace: str, claim_name: str) -> VolumeObservation | None:
        self.inspections.append((namespace, claim_name))
        return self.volumes.get((namespace, claim_name))

    async def ensure_storage(self, _declaration):
        raise AssertionError("resource checks are not started in these tests")

    async def ensure_runtime(self, _declaration, _replicas):
        raise AssertionError("resource checks are not started in these tests")

    async def set_admission(self, _declaration, _instances, _state, _operation_id):
        raise AssertionError("resource checks are not started in these tests")


class MemoryRegistry:
    def __init__(self) -> None:
        self.images: dict[tuple[str, str], RegistryImageMetadata] = {}
        self.entries: dict[tuple[str, str], tuple[RegistryLayerEntry, ...]] = {}
        self.upload_calls: list[tuple[str, datetime]] = []
        self.pull_calls: list[str] = []

    async def close(self) -> None:
        return None

    async def issue_upload_credentials(
        self, repository: str, expires_at: datetime
    ) -> RegistryCredentials:
        self.upload_calls.append((repository, expires_at))
        return RegistryCredentials("https://registry.example.test", "upload-user", "upload-pass")

    async def inspect_image(self, repository: str, digest: str) -> RegistryImageMetadata | None:
        return self.images.get((repository, digest))

    async def layer_entries(
        self, repository: str, layer_digest: str
    ) -> tuple[RegistryLayerEntry, ...]:
        return self.entries.get((repository, layer_digest), ())

    async def issue_pull_credentials(self, repository: str) -> RegistryCredentials:
        self.pull_calls.append(repository)
        return RegistryCredentials("https://registry.example.test", "pull-user", "pull-pass")


def _candidate(**changes) -> RegistryImageMetadata:
    values = {
        "digest": CANDIDATE_DIGEST,
        "os": "linux",
        "architecture": "amd64",
        "layer_digests": (BASE_LAYER, ADDED_LAYER),
        "rootfs_diff_ids": (BASE_DIFF_ID, ADDED_DIFF_ID),
        "entrypoint": ("/opt/conductor/bin/runtime-start",),
        "user": "10001:10001",
        "env": {
            "PATH": "/opt/conductor/providers:/usr/bin",
            "PODIUM_MANAGED_MODE": "1",
            "BUSINESS_TOOL": "enabled",
        },
        "volumes": frozenset(),
    }
    values.update(changes)
    return RegistryImageMetadata(**values)


@pytest_asyncio.fixture
async def artifact_client(service_config):
    registry = MemoryRegistry()
    driver = MemoryArtifactDriver()
    config = dataclasses.replace(service_config, enterprise_runtime=_runtime_config())
    async with TestClient(
        TestServer(
            create_app(
                config,
                start_enterprise_scheduler=False,
                runtime_resource_driver=driver,
                registry_adapter=registry,
            )
        )
    ) as client:
        yield client, registry, driver


async def _enterprise(client: TestClient) -> tuple[str, str]:
    status, user, cookie = await register_user(client)
    assert status == 201 and cookie is not None
    user_id = user["user"]["id"]
    client.app[KEY_CONFIG] = dataclasses.replace(
        client.app[KEY_CONFIG], enterprise_provisioner_user_ids=frozenset({user_id})
    )
    response = await client.post(
        f"{PREFIX}/enterprises",
        json={"name": "Artifacts Company", "owner_user_id": user_id},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    return (await response.json())["id"], cookie


async def _upload(client: TestClient, enterprise_id: str, cookie: str, name: str = "Tools") -> dict:
    response = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/image-uploads",
        json={"name": name},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    return await response.json()


async def _complete(
    client: TestClient,
    enterprise_id: str,
    upload_id: str,
    cookie: str,
    *,
    digest: str = CANDIDATE_DIGEST,
    architecture: str = "amd64",
):
    return await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/image-uploads/{upload_id}/complete",
        json={
            "digest": digest,
            "architecture": architecture,
            "base_image_id": BASE_IMAGE_ID,
        },
        headers=cookie_origin_headers(cookie),
    )


@pytest.mark.asyncio
async def test_upload_is_unavailable_without_verified_registry(service_config) -> None:
    driver = MemoryArtifactDriver()
    config = dataclasses.replace(service_config, enterprise_runtime=_runtime_config())
    async with TestClient(
        TestServer(
            create_app(
                config,
                start_enterprise_scheduler=False,
                runtime_resource_driver=driver,
            )
        )
    ) as client:
        enterprise_id, cookie = await _enterprise(client)
        response = await client.post(
            f"{PREFIX}/enterprises/{enterprise_id}/image-uploads",
            json={"name": "Tools"},
            headers=cookie_origin_headers(cookie),
        )
        assert response.status == 503
        assert (await response.json())["error"]["code"] == "image_upload_unavailable"

        images = await client.get(
            f"{PREFIX}/enterprises/{enterprise_id}/images",
            headers=cookie_headers(cookie),
        )
        assert images.status == 200
        assert (await images.json())["items"][0]["id"] == BASE_IMAGE_ID

        cluster = await client.post(
            f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster",
            json={},
            headers=cookie_origin_headers(cookie),
        )
        assert cluster.status == 201
        assert (await cluster.json())["image_id"] == BASE_IMAGE_ID


@pytest.mark.asyncio
async def test_upload_completion_inherits_versions_and_is_immutable(artifact_client) -> None:
    client, registry, _driver = artifact_client
    enterprise_id, cookie = await _enterprise(client)
    created = await _upload(client, enterprise_id, cookie)
    upload = created["upload"]
    assert created["repository"] == f"enterprise/{enterprise_id}/{upload['id']}"
    assert created["username"] == "upload-user"
    assert created["password"] == "upload-pass"
    assert registry.upload_calls[0][0] == created["repository"]

    fetched = await client.get(
        f"{PREFIX}/enterprises/{enterprise_id}/image-uploads/{upload['id']}",
        headers=cookie_headers(cookie),
    )
    assert set(await fetched.json()) == {
        "id",
        "enterprise_id",
        "name",
        "repository",
        "state",
        "expires_at",
        "image_id",
        "created_at",
    }

    registry.images[(created["repository"], CANDIDATE_DIGEST)] = _candidate()
    registry.entries[(created["repository"], ADDED_LAYER)] = (
        RegistryLayerEntry("usr/local/bin/company-tool", "file"),
    )
    rejected_fields = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/image-uploads/{upload['id']}/complete",
        json={
            "digest": CANDIDATE_DIGEST,
            "architecture": "amd64",
            "base_image_id": BASE_IMAGE_ID,
            "podium_version": "caller-value",
        },
        headers=cookie_origin_headers(cookie),
    )
    assert rejected_fields.status == 400

    response = await _complete(client, enterprise_id, upload["id"], cookie)
    assert response.status == 201, await response.text()
    image = await response.json()
    assert image["podium_version"] == "0.9.7"
    assert image["baton_version"] == "0.9.7"
    assert image["provider_versions"] == {"codex": "1.2.3", "opencode": "2.1.2"}
    assert image["reference"] == (
        f"registry.example.test/enterprise/{enterprise_id}/{upload['id']}@{CANDIDATE_DIGEST}"
    )
    assert registry.pull_calls == [created["repository"]]

    repeated = await _complete(client, enterprise_id, upload["id"], cookie)
    assert repeated.status == 200
    assert (await repeated.json())["id"] == image["id"]
    conflict = await _complete(
        client,
        enterprise_id,
        upload["id"],
        cookie,
        digest="sha256:" + "1" * 64,
    )
    assert conflict.status == 409
    assert (await conflict.json())["error"]["code"] == "upload_conflict"

    official = await client.patch(
        f"{PREFIX}/enterprises/{enterprise_id}/images/{BASE_IMAGE_ID}",
        json={"enabled": False},
        headers=cookie_origin_headers(cookie),
    )
    assert official.status == 409
    disabled = await client.patch(
        f"{PREFIX}/enterprises/{enterprise_id}/images/{image['id']}",
        json={"enabled": False},
        headers=cookie_origin_headers(cookie),
    )
    assert disabled.status == 200
    assert (await disabled.json())["enabled"] is False


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("metadata", "entries", "expected_code"),
    [
        (
            _candidate(layer_digests=("sha256:" + "1" * 64, ADDED_LAYER)),
            (),
            "image_base_mismatch",
        ),
        (_candidate(architecture="arm64"), (), "image_architecture_mismatch"),
        (
            _candidate(),
            (RegistryLayerEntry("opt/conductor/podium/podium", "file"),),
            "image_contract_invalid",
        ),
        (
            _candidate(),
            (RegistryLayerEntry("opt/.wh.conductor", "file"),),
            "image_contract_invalid",
        ),
        (
            _candidate(),
            (
                RegistryLayerEntry(
                    "usr/local/bin/podium", "hardlink", "opt/conductor/podium/podium"
                ),
            ),
            "image_contract_invalid",
        ),
        (
            _candidate(),
            (RegistryLayerEntry("../../opt/conductor", "file"),),
            "image_contract_invalid",
        ),
        (
            _candidate(env={"PATH": "/usr/bin", "PODIUM_MANAGED_MODE": "1"}),
            (),
            "image_contract_invalid",
        ),
        (
            _candidate(
                env={
                    **_candidate().env,
                    "OPENAI_API_KEY": "must-not-be-stored-in-an-image",
                }
            ),
            (),
            "image_contract_invalid",
        ),
        (_candidate(user="0:0"), (), "image_contract_invalid"),
        (_candidate(volumes=frozenset({"/data"})), (), "image_contract_invalid"),
    ],
)
async def test_invalid_image_contract_is_rejected(
    artifact_client, metadata, entries, expected_code: str
) -> None:
    client, registry, _driver = artifact_client
    enterprise_id, cookie = await _enterprise(client)
    created = await _upload(client, enterprise_id, cookie)
    repository = created["repository"]
    upload_id = created["upload"]["id"]
    registry.images[(repository, CANDIDATE_DIGEST)] = metadata
    registry.entries[(repository, ADDED_LAYER)] = entries

    response = await _complete(client, enterprise_id, upload_id, cookie)

    assert response.status == 409
    assert (await response.json())["error"]["code"] == expected_code


@pytest.mark.parametrize(
    "claim_name",
    ["a.-b", "a-.b", "a..b", "-a", "a-", ".a", "a.", "A", "a_b"],
)
def test_volume_claim_name_rejects_invalid_dns_labels(claim_name: str) -> None:
    assert EnterpriseArtifacts.valid_claim_name(claim_name) is False


@pytest.mark.parametrize("claim_name", ["a", "shared-data", "team.shared-data"])
def test_volume_claim_name_accepts_dns_subdomains(claim_name: str) -> None:
    assert EnterpriseArtifacts.valid_claim_name(claim_name) is True


@pytest.mark.parametrize("name", ["GITHUB_PAT", "GH_PAT", "github_pat"])
def test_image_environment_rejects_personal_access_token_names(name: str) -> None:
    assert EnterpriseArtifacts._has_authentication_secret_env({name: "secret"}) is True


@pytest.mark.parametrize("name", ["PATH", "BUSINESS_PATH", "COMPATIBILITY_MODE"])
def test_image_environment_allows_noncredential_names(name: str) -> None:
    assert EnterpriseArtifacts._has_authentication_secret_env({name: "value"}) is False


@pytest.mark.asyncio
async def test_digest_cannot_be_completed_from_another_upload_repository(artifact_client) -> None:
    client, registry, _driver = artifact_client
    enterprise_id, cookie = await _enterprise(client)
    first = await _upload(client, enterprise_id, cookie, "First")
    second = await _upload(client, enterprise_id, cookie, "Second")
    registry.images[(first["repository"], CANDIDATE_DIGEST)] = _candidate()

    response = await _complete(client, enterprise_id, second["upload"]["id"], cookie)

    assert response.status == 409
    assert (await response.json())["error"]["code"] == "image_not_uploaded"


@pytest.mark.asyncio
async def test_expired_upload_cannot_be_completed(artifact_client) -> None:
    client, registry, _driver = artifact_client
    enterprise_id, cookie = await _enterprise(client)
    created = await _upload(client, enterprise_id, cookie)
    registry.images[(created["repository"], CANDIDATE_DIGEST)] = _candidate()
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_image_uploads SET expires_at = '2000-01-01T00:00:00Z' WHERE id = $1",
        uuid.UUID(created["upload"]["id"]),
    )

    response = await _complete(client, enterprise_id, created["upload"]["id"], cookie)

    assert response.status == 409
    assert (await response.json())["error"]["code"] == "upload_expired"


@pytest.mark.asyncio
async def test_volume_registration_requires_bound_filesystem_rwx(artifact_client) -> None:
    client, _registry, driver = artifact_client
    enterprise_id, cookie = await _enterprise(client)
    namespace = enterprise_namespace(_runtime_config(), enterprise_id)
    path = f"{PREFIX}/enterprises/{enterprise_id}/volumes"

    missing = await client.post(
        path,
        json={"name": "Missing", "claim_name": "missing"},
        headers=cookie_origin_headers(cookie),
    )
    assert missing.status == 404

    incompatible = {
        "rwo": VolumeObservation(True, "Filesystem", ("ReadWriteOnce",)),
        "readonly": VolumeObservation(True, "Filesystem", ("ReadOnlyMany",)),
        "block": VolumeObservation(True, "Block", ("ReadWriteMany",)),
        "pending": VolumeObservation(False, "Filesystem", ("ReadWriteMany",)),
    }
    for claim_name, observation in incompatible.items():
        driver.volumes[(namespace, claim_name)] = observation
        response = await client.post(
            path,
            json={"name": claim_name, "claim_name": claim_name},
            headers=cookie_origin_headers(cookie),
        )
        assert response.status == 409
        assert (await response.json())["error"]["code"] == "volume_access_incompatible"

    driver.volumes[(namespace, "shared-data")] = VolumeObservation(
        True, "Filesystem", ("ReadWriteMany",)
    )
    created = await client.post(
        path,
        json={"name": "Shared Data", "claim_name": "shared-data"},
        headers=cookie_origin_headers(cookie),
    )
    assert created.status == 201, await created.text()
    volume = await created.json()
    assert volume["access_mode"] == "ReadWriteMany"
    assert driver.inspections[-1] == (namespace, "shared-data")

    listed = await client.get(path, headers=cookie_headers(cookie))
    assert listed.status == 200
    assert (await listed.json())["items"][0]["id"] == volume["id"]
    disabled = await client.patch(
        f"{path}/{volume['id']}",
        json={"enabled": False},
        headers=cookie_origin_headers(cookie),
    )
    assert disabled.status == 200
    assert (await disabled.json())["enabled"] is False
