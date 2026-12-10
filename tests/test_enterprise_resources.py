from __future__ import annotations

import dataclasses
import json
import uuid
from datetime import UTC, datetime, timedelta

import pytest
import pytest_asyncio
from aiohttp.test_utils import TestClient, TestServer

from conductor_service.config import Config, EnterpriseRuntimeConfig
from conductor_service.enterprise_resources import (
    RuntimeClusterDeclaration,
    RuntimeInstanceObservation,
    RuntimeInstanceTarget,
    RuntimeResourceObservation,
    StorageObservation,
)
from conductor_service.keys import KEY_DB, KEY_ENTERPRISE_DELIVERY, KEY_ENTERPRISE_RESOURCES
from conductor_service.kubernetes_runtime import KubernetesRuntimeResourceDriver
from conductor_service.server import create_app
from helpers import cookie_origin_headers, register_user

PREFIX = "/api/conductor/enterprise/v1"


class MemoryRuntimeDriver:
    def __init__(self) -> None:
        self.storage_verified = True
        self.claim_uid = "claim-uid-1"
        self.storage_calls: list[RuntimeClusterDeclaration] = []
        self.runtime_targets: list[int] = []
        self.boot_generation = 0
        self.boot_overrides: dict[int, int] = {}
        self.confirmed_stopped: dict[int, str] = {}
        self.admission_calls: list[tuple[tuple[int, ...], str, str]] = []
        self.admission_boots: list[tuple[str | None, ...]] = []
        self.deleted_ordinals: list[int] = []

    async def close(self) -> None:
        return None

    async def ensure_storage(self, declaration: RuntimeClusterDeclaration) -> StorageObservation:
        self.storage_calls.append(declaration)
        return StorageObservation(
            self.storage_verified, self.claim_uid if self.storage_verified else None
        )

    async def ensure_runtime(
        self, declaration: RuntimeClusterDeclaration, replicas: int
    ) -> RuntimeResourceObservation:
        assert self.storage_calls and self.storage_verified
        self.runtime_targets.append(replicas)
        return RuntimeResourceObservation(
            actual_replicas=replicas,
            instances=tuple(
                RuntimeInstanceObservation(
                    ordinal=ordinal,
                    boot_id=str(
                        uuid.uuid5(
                            uuid.NAMESPACE_URL,
                            f"{declaration.cluster_id}:{ordinal}:"
                            f"{self.boot_generation + self.boot_overrides.get(ordinal, 0)}",
                        )
                    ),
                    pod_uid=f"pod-{ordinal}",
                    ready=True,
                    live_baton_processes=0,
                    spawn_reservations=0,
                    waiting_jobs=0,
                    admitted_turns=0,
                    confirmed_stopped_boot_id=self.confirmed_stopped.get(ordinal),
                )
                for ordinal in range(replicas)
            ),
        )

    async def set_admission(
        self,
        declaration: RuntimeClusterDeclaration,
        instances: tuple[RuntimeInstanceTarget, ...],
        state: str,
        scale_operation_id: str,
    ) -> None:
        self.admission_calls.append(
            (tuple(instance.ordinal for instance in instances), state, scale_operation_id)
        )
        self.admission_boots.append(tuple(instance.boot_id for instance in instances))

    async def delete_instance(
        self, declaration: RuntimeClusterDeclaration, target: RuntimeInstanceTarget
    ) -> None:
        old_boot = str(
            uuid.uuid5(
                uuid.NAMESPACE_URL,
                f"{declaration.cluster_id}:{target.ordinal}:"
                f"{self.boot_generation + self.boot_overrides.get(target.ordinal, 0)}",
            )
        )
        self.confirmed_stopped[target.ordinal] = old_boot
        self.boot_overrides[target.ordinal] = self.boot_overrides.get(target.ordinal, 0) + 1
        self.deleted_ordinals.append(target.ordinal)


@pytest_asyncio.fixture
async def runtime_client(service_config: Config):
    image_id = uuid.uuid4()
    runtime_config = EnterpriseRuntimeConfig(
        default_image_id=str(image_id),
        namespace_prefix="conductor-enterprise",
        storage_class="rwx-test",
        storage_size_gib=20,
        cpu_request_millicores=500,
        cpu_limit_millicores=1000,
        memory_request_mib=512,
        memory_limit_mib=1024,
    )
    driver = MemoryRuntimeDriver()
    config = dataclasses.replace(service_config, enterprise_runtime=runtime_config)
    async with TestClient(
        TestServer(
            create_app(
                config,
                start_enterprise_scheduler=False,
                runtime_resource_driver=driver,
            )
        )
    ) as client:
        now = datetime.now(UTC)
        await client.app[KEY_DB].pool.execute(
            "INSERT INTO enterprise_images("
            " id, enterprise_id, base_image_id, name, reference, architecture,"
            " runtime_contract_version, podium_version, baton_version, provider_versions,"
            " enabled, created_at)"
            " VALUES ($1, NULL, NULL, 'Official', $2, 'amd64', 1, '1.0', '1.0', $3, true, $4)",
            image_id,
            f"registry.example.test/runtime@sha256:{image_id.hex}",
            json.dumps({"codex": "1.0", "opencode": "1.0"}),
            now,
        )
        await client.app[KEY_DB].pool.execute(
            "INSERT INTO site_config(key, value, updated_at)"
            " VALUES ('default_runtime_image_id', $1::jsonb, $2)",
            json.dumps({"image_id": str(image_id)}),
            now,
        )
        yield client, driver


async def _enterprise(client: TestClient) -> tuple[str, str]:
    status, user, cookie = await register_user(client)
    assert status == 201 and cookie is not None
    user_id = user["user"]["id"]
    enterprise_id = uuid.uuid4()
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprises(id, name, owner_user_id, created_at) VALUES ($1, $2, $3, $4)",
        enterprise_id,
        "Runtime Company",
        user_id,
        datetime.now(UTC),
    )
    return str(enterprise_id), cookie


async def _create_cluster(
    client: TestClient, enterprise_id: str, cookie: str, replicas: int = 5
) -> dict:
    response = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster",
        json={"replicas": replicas},
        headers=cookie_origin_headers(cookie),
    )
    assert response.status == 201, await response.text()
    return await response.json()


@pytest.mark.asyncio
async def test_runtime_configuration_installs_in_cluster_driver(service_config: Config) -> None:
    runtime_config = EnterpriseRuntimeConfig(
        default_image_id=str(uuid.uuid4()),
        namespace_prefix="conductor-enterprise",
        storage_class="rwx-test",
        storage_size_gib=20,
        cpu_request_millicores=500,
        cpu_limit_millicores=1000,
        memory_request_mib=512,
        memory_limit_mib=1024,
    )
    config = dataclasses.replace(service_config, enterprise_runtime=runtime_config)
    async with TestClient(
        TestServer(create_app(config, start_enterprise_scheduler=False))
    ) as client:
        resources = client.app[KEY_ENTERPRISE_RESOURCES]
        assert isinstance(resources.driver, KubernetesRuntimeResourceDriver)
        delivery = client.app[KEY_ENTERPRISE_DELIVERY]
        assert delivery._resolve_instance == resources.driver.resolve_managed_instance


@pytest.mark.asyncio
async def test_default_rwx_storage_is_verified_before_runtime_creation(runtime_client) -> None:
    client, driver = runtime_client
    enterprise_id, cookie = await _enterprise(client)
    cluster = await _create_cluster(client, enterprise_id, cookie)
    assert cluster["state_storage"] == {
        "mode": "enterprise_shared",
        "persistent": True,
        "claim_name": f"conductor-state-{cluster['id'].replace('-', '')}",
        "claim_uid": None,
        "storage_class": "rwx-test",
        "size_gib": 20,
        "access_mode": "ReadWriteMany",
        "retention": "Retain",
    }
    pending_scale = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster/scale",
        json={"replicas": 5},
        headers={**cookie_origin_headers(cookie), "Idempotency-Key": "initial-five"},
    )
    assert pending_scale.status == 202
    pending_operation = await pending_scale.json()

    resources = client.app[KEY_ENTERPRISE_RESOURCES]
    driver.storage_verified = False
    await resources.run_once(datetime.now(UTC))
    assert driver.runtime_targets == []

    driver.storage_verified = True
    await resources.run_once(datetime.now(UTC))
    assert driver.runtime_targets == [5]
    operation = await resources.get_scale_operation(enterprise_id, pending_operation["id"])
    assert operation["state"] == "completed"
    response = await client.get(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster",
        headers={"Cookie": f"conductor_session={cookie}"},
    )
    body = await response.json()
    assert body["state"] == "ready"
    assert body["state_storage"]["claim_uid"] == "claim-uid-1"


@pytest.mark.asyncio
async def test_scale_5_to_8_to_3_releases_idle_owner_and_increments_epoch(runtime_client) -> None:
    client, driver = runtime_client
    enterprise_id, cookie = await _enterprise(client)
    cluster = await _create_cluster(client, enterprise_id, cookie)
    resources = client.app[KEY_ENTERPRISE_RESOURCES]
    await resources.run_once(datetime.now(UTC))

    response = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster/scale",
        json={"replicas": 8},
        headers={**cookie_origin_headers(cookie), "Idempotency-Key": "up-to-eight"},
    )
    assert response.status == 202
    await resources.run_once(datetime.now(UTC))
    operation = await response.json()
    stored = await resources.get_scale_operation(enterprise_id, operation["id"])
    assert stored["state"] == "completed"

    instance = await client.app[KEY_DB].pool.fetchrow(
        "SELECT id, boot_id FROM enterprise_runtime_instances"
        " WHERE enterprise_id = $1 AND ordinal = 7",
        uuid.UUID(enterprise_id),
    )
    endpoint_id = uuid.uuid4()
    session_id = uuid.uuid4()
    generation = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_llm_endpoints("
        " enterprise_id, id, name, provider, auth_mode, protocol, base_url, models,"
        " encrypted_api_key, revision, enabled, created_at, updated_at)"
        " VALUES ($1, $2, 'Endpoint', 'codex', 'token', 'openai_responses',"
        " 'https://llm.example.test/v1', ARRAY['model-a'], $3, 1, true, $4, $4)",
        uuid.UUID(enterprise_id),
        endpoint_id,
        b"encrypted",
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_agent_sessions("
        " enterprise_id, id, cluster_id, home_instance_id, owner_instance_id, owner_boot_id,"
        " owner_epoch, checkpoint_generation, checkpoint_manifest_sha256, provider, model,"
        " endpoint_id, endpoint_revision, endpoint_snapshot, encrypted_api_key, workspace,"
        " created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, $4, $5, 4, $6, $7, 'codex', 'model-a', $8, 1, $9, $10,"
        " $11, $12, $12)",
        uuid.UUID(enterprise_id),
        session_id,
        uuid.UUID(cluster["id"]),
        instance["id"],
        instance["boot_id"],
        generation,
        "a" * 64,
        endpoint_id,
        json.dumps({"endpoint_id": str(endpoint_id)}),
        b"encrypted",
        json.dumps({"kind": "private"}),
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_agent_tasks("
        " enterprise_id, id, session_id, session_seq, created_by_kind, created_by_id,"
        " request_body, request_hash, state, ever_spawned, processes_reaped, deadline_at,"
        " created_at, updated_at)"
        " VALUES ($1, $2, $3, 1, 'user', 'test', $4, $5, 'completed', true, true, $6, $7, $7)",
        uuid.UUID(enterprise_id),
        uuid.uuid4(),
        session_id,
        json.dumps({"text": "done"}),
        b"x" * 32,
        now + timedelta(hours=1),
        now,
    )

    response = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster/scale",
        json={"replicas": 3},
        headers={**cookie_origin_headers(cookie), "Idempotency-Key": "down-to-three"},
    )
    assert response.status == 202
    down = await response.json()
    await resources.run_once(datetime.now(UTC))
    stored = await resources.get_scale_operation(enterprise_id, down["id"])
    assert stored["state"] == "completed"
    session = await client.app[KEY_DB].pool.fetchrow(
        "SELECT owner_instance_id, owner_boot_id, home_instance_id, owner_epoch"
        " FROM enterprise_agent_sessions WHERE id = $1",
        session_id,
    )
    assert session["owner_instance_id"] is None
    assert session["owner_boot_id"] is None
    assert session["home_instance_id"] is None
    assert session["owner_epoch"] == 5
    assert driver.runtime_targets[-2:] == [8, 3]


@pytest.mark.asyncio
async def test_active_task_blocks_drain_and_scale_requests_are_idempotent(runtime_client) -> None:
    client, driver = runtime_client
    enterprise_id, cookie = await _enterprise(client)
    cluster = await _create_cluster(client, enterprise_id, cookie)
    resources = client.app[KEY_ENTERPRISE_RESOURCES]
    await resources.run_once(datetime.now(UTC))
    instance = await client.app[KEY_DB].pool.fetchrow(
        "SELECT id, boot_id FROM enterprise_runtime_instances"
        " WHERE enterprise_id = $1 AND ordinal = 4",
        uuid.UUID(enterprise_id),
    )
    endpoint_id = uuid.uuid4()
    session_id = uuid.uuid4()
    task_id = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_llm_endpoints("
        " enterprise_id, id, name, provider, auth_mode, protocol, base_url, models,"
        " encrypted_api_key, revision, enabled, created_at, updated_at)"
        " VALUES ($1, $2, 'Endpoint', 'codex', 'token', 'openai_responses',"
        " 'https://llm.example.test/v1', ARRAY['model-a'], $3, 1, true, $4, $4)",
        uuid.UUID(enterprise_id),
        endpoint_id,
        b"encrypted",
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_agent_sessions("
        " enterprise_id, id, cluster_id, home_instance_id, owner_instance_id, owner_boot_id,"
        " owner_epoch, provider, model, endpoint_id, endpoint_revision, endpoint_snapshot,"
        " encrypted_api_key, workspace, created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, $4, $5, 1, 'codex', 'model-a', $6, 1, $7, $8, $9,"
        " $10, $10)",
        uuid.UUID(enterprise_id),
        session_id,
        uuid.UUID(cluster["id"]),
        instance["id"],
        instance["boot_id"],
        endpoint_id,
        json.dumps({"endpoint_id": str(endpoint_id)}),
        b"encrypted",
        json.dumps({"kind": "private"}),
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_agent_tasks("
        " enterprise_id, id, session_id, session_seq, created_by_kind, created_by_id,"
        " request_body, request_hash, state, instance_id, owner_epoch, admitted,"
        " accepted_boot_id, ever_spawned, processes_reaped, deadline_at, created_at, updated_at)"
        " VALUES ($1, $2, $3, 1, 'user', 'test', $4, $5, 'waiting_input', $6, 1, true, $7,"
        " true, false, $8, $9, $9)",
        uuid.UUID(enterprise_id),
        task_id,
        session_id,
        json.dumps({"text": "wait"}),
        b"x" * 32,
        instance["id"],
        instance["boot_id"],
        now + timedelta(hours=1),
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_agent_sessions SET active_task_id = $3"
        " WHERE enterprise_id = $1 AND id = $2",
        uuid.UUID(enterprise_id),
        session_id,
        task_id,
    )

    headers = {**cookie_origin_headers(cookie), "Idempotency-Key": "blocked-downscale"}
    response = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster/scale",
        json={"replicas": 3},
        headers=headers,
    )
    assert response.status == 202
    operation = await response.json()
    replay = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster/scale",
        json={"replicas": 3},
        headers=headers,
    )
    assert replay.status == 202
    assert (await replay.json())["id"] == operation["id"]
    conflict = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster/scale",
        json={"replicas": 2},
        headers=headers,
    )
    assert conflict.status == 409
    assert (await conflict.json())["error"]["code"] == "idempotency_conflict"

    await resources.run_once(datetime.now(UTC))
    stored = await resources.get_scale_operation(enterprise_id, operation["id"])
    assert stored["state"] == "draining"
    assert stored["blocked_sessions"] == 1
    assert stored["active_tasks"] == 1
    assert driver.admission_calls == [((3, 4), "draining", operation["id"])]


@pytest.mark.asyncio
async def test_drain_observes_restarted_containers_before_admission(runtime_client) -> None:
    client, driver = runtime_client
    enterprise_id, cookie = await _enterprise(client)
    cluster = await _create_cluster(client, enterprise_id, cookie, replicas=5)
    resources = client.app[KEY_ENTERPRISE_RESOURCES]
    await resources.run_once(datetime.now(UTC))
    instances = await client.app[KEY_DB].pool.fetch(
        "SELECT ordinal, boot_id FROM enterprise_runtime_instances"
        " WHERE enterprise_id = $1 AND cluster_id = $2 ORDER BY ordinal",
        uuid.UUID(enterprise_id),
        uuid.UUID(cluster["id"]),
    )
    driver.confirmed_stopped = {row["ordinal"]: str(row["boot_id"]) for row in instances}
    driver.boot_generation = 1

    response = await client.post(
        f"{PREFIX}/enterprises/{enterprise_id}/runtime-cluster/scale",
        json={"replicas": 3},
        headers={**cookie_origin_headers(cookie), "Idempotency-Key": "restart-downscale"},
    )
    assert response.status == 202
    operation = await response.json()

    await resources.run_once(datetime.now(UTC))

    expected_boots = tuple(
        str(uuid.uuid5(uuid.NAMESPACE_URL, f"{cluster['id']}:{ordinal}:1")) for ordinal in (3, 4)
    )
    assert driver.runtime_targets[-2:] == [5, 3]
    assert driver.admission_calls == [((3, 4), "draining", operation["id"])]
    assert driver.admission_boots == [expected_boots]
    stored = await resources.get_scale_operation(enterprise_id, operation["id"])
    assert stored["state"] == "completed"


@pytest.mark.asyncio
async def test_persisted_boot_stop_releases_idle_owner_after_restart(runtime_client) -> None:
    client, driver = runtime_client
    enterprise_id, cookie = await _enterprise(client)
    cluster = await _create_cluster(client, enterprise_id, cookie, replicas=1)
    resources = client.app[KEY_ENTERPRISE_RESOURCES]
    await resources.run_once(datetime.now(UTC))
    instance = await client.app[KEY_DB].pool.fetchrow(
        "SELECT id, boot_id FROM enterprise_runtime_instances WHERE enterprise_id = $1",
        uuid.UUID(enterprise_id),
    )
    endpoint_id = uuid.uuid4()
    session_id = uuid.uuid4()
    now = datetime.now(UTC)
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_llm_endpoints("
        " enterprise_id, id, name, provider, auth_mode, protocol, base_url, models,"
        " encrypted_api_key, revision, enabled, created_at, updated_at)"
        " VALUES ($1, $2, 'Endpoint', 'codex', 'token', 'openai_responses',"
        " 'https://llm.example.test/v1', ARRAY['model-a'], $3, 1, true, $4, $4)",
        uuid.UUID(enterprise_id),
        endpoint_id,
        b"encrypted",
        now,
    )
    await client.app[KEY_DB].pool.execute(
        "INSERT INTO enterprise_agent_sessions("
        " enterprise_id, id, cluster_id, home_instance_id, owner_instance_id, owner_boot_id,"
        " owner_epoch, provider, model, endpoint_id, endpoint_revision, endpoint_snapshot,"
        " encrypted_api_key, workspace, created_at, updated_at)"
        " VALUES ($1, $2, $3, $4, $4, $5, 2, 'codex', 'model-a', $6, 1, $7, $8, $9, $10, $10)",
        uuid.UUID(enterprise_id),
        session_id,
        uuid.UUID(cluster["id"]),
        instance["id"],
        instance["boot_id"],
        endpoint_id,
        json.dumps({"endpoint_id": str(endpoint_id)}),
        b"encrypted",
        json.dumps({"kind": "private"}),
        now,
    )

    new_boot_id = uuid.uuid5(uuid.NAMESPACE_URL, f"{cluster['id']}:0:1")
    await client.app[KEY_DB].pool.execute(
        "UPDATE enterprise_runtime_instances"
        " SET boot_id = $3, confirmed_stopped_boot_id = $4, confirmed_stopped_at = $5"
        " WHERE enterprise_id = $1 AND id = $2",
        uuid.UUID(enterprise_id),
        instance["id"],
        new_boot_id,
        instance["boot_id"],
        now,
    )
    driver.boot_generation = 1
    await resources.run_once(datetime.now(UTC))

    session = await client.app[KEY_DB].pool.fetchrow(
        "SELECT owner_instance_id, owner_boot_id, owner_epoch"
        " FROM enterprise_agent_sessions WHERE id = $1",
        session_id,
    )
    assert session["owner_instance_id"] is None
    assert session["owner_boot_id"] is None
    assert session["owner_epoch"] == 3
