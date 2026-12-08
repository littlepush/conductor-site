from __future__ import annotations

import base64
import dataclasses
import json
from pathlib import Path

import pytest

from conductor_service.config import EnterpriseRuntimeConfig
from conductor_service.enterprise_artifacts import RegistryCredentials
from conductor_service.enterprise_resources import (
    ResourceReconcileError,
    RuntimeClusterDeclaration,
    RuntimeInstanceTarget,
)
from conductor_service.kubernetes_runtime import KubernetesRuntimeResourceDriver


def _declaration() -> RuntimeClusterDeclaration:
    return RuntimeClusterDeclaration(
        enterprise_id="ce92a299-9fb2-4ad0-a3ec-011ae85459ae",
        cluster_id="bb28b9bb-9732-4e0b-a4b3-a55ca2f5d709",
        namespace="conductor-enterprise-bb28b9bb97324e0ba4b3",
        image_reference="registry.example.test/runtime@sha256:" + "a" * 64,
        private_image=False,
        claim_name="conductor-state-bb28b9bb97324e0ba4b3a55ca2f5d709",
        storage_class="rwx-storage",
        storage_size_gib=20,
        max_baton_processes=10,
        cpu_request_millicores=500,
        cpu_limit_millicores=1000,
        memory_request_mib=512,
        memory_limit_mib=1024,
        create_claim=True,
        instances=(
            RuntimeInstanceTarget("3b929ccb-f6f5-4be7-9f2c-ea64ed3a625a", 0, None),
            RuntimeInstanceTarget(
                "85fb83fe-a9d1-471e-841a-291ffb1980e8",
                1,
                "a90b1c4c-fcad-403e-8103-d239f00e5e33",
            ),
        ),
    )


def _driver() -> KubernetesRuntimeResourceDriver:
    return KubernetesRuntimeResourceDriver(
        "postgresql://runtime@database.example.test/podium",
        api_url="https://kubernetes.example.test",
        token_path=Path("/not-used/token"),
        ca_path=Path("/not-used/ca"),
        site_namespace_path=Path("/not-used/namespace"),
    )


def _runtime_config() -> EnterpriseRuntimeConfig:
    return EnterpriseRuntimeConfig(
        default_image_id="fc6edba7-409a-4c8d-bd7a-62143ba07ce4",
        namespace_prefix="conductor-enterprise",
        storage_class="rwx-storage",
        storage_size_gib=20,
        cpu_request_millicores=500,
        cpu_limit_millicores=1000,
        memory_request_mib=512,
        memory_limit_mib=1024,
    )


class PullRegistry:
    async def issue_pull_credentials(self, repository: str) -> RegistryCredentials:
        assert repository == "runtime"
        return RegistryCredentials("https://registry.example.test", "pull-user", "pull-pass")


@pytest.mark.asyncio
async def test_managed_instance_resolves_to_stable_pod_address(monkeypatch) -> None:
    driver = KubernetesRuntimeResourceDriver(
        "postgresql://runtime@database.example.test/podium",
        api_url="https://kubernetes.example.test",
        token_path=Path("/not-used/token"),
        ca_path=Path("/not-used/ca"),
        site_namespace_path=Path("/not-used/namespace"),
        runtime_config=_runtime_config(),
    )
    instance_id = "3b929ccb-f6f5-4be7-9f2c-ea64ed3a625a"

    async def get(path: str) -> dict[str, object] | None:
        if path.endswith("/configmaps/podium-instances"):
            return {"data": {"0": instance_id}}
        if path.endswith("/secrets/podium-runtime"):
            return {"data": {"managed-token": base64.b64encode(b"managed-token").decode()}}
        return None

    monkeypatch.setattr(driver, "_get", get)
    connection = await driver.resolve_managed_instance(
        "ce92a299-9fb2-4ad0-a3ec-011ae85459ae", instance_id
    )

    assert connection is not None
    assert connection.base_url == (
        "http://podium-0.podium.conductor-enterprise-ce92a2999fb24ad0a3ec.svc:4099"
    )
    assert connection.token == "managed-token"


@pytest.mark.asyncio
async def test_private_image_pull_secret_is_repository_scoped(monkeypatch) -> None:
    driver = KubernetesRuntimeResourceDriver(
        "postgresql://runtime@database.example.test/podium",
        api_url="https://kubernetes.example.test",
        token_path=Path("/not-used/token"),
        ca_path=Path("/not-used/ca"),
        site_namespace_path=Path("/not-used/namespace"),
        registry_adapter=PullRegistry(),
    )
    declarations: list[dict] = []

    async def capture(_collection_path: str, _object_path: str, manifest: dict):
        declarations.append(manifest)
        return manifest

    monkeypatch.setattr(driver, "_ensure_object", capture)
    name = await driver._ensure_registry_secret(
        dataclasses.replace(_declaration(), private_image=True)
    )

    assert name == "podium-registry"
    secret = declarations[0]
    assert secret["type"] == "kubernetes.io/dockerconfigjson"
    config = json.loads(base64.b64decode(secret["data"][".dockerconfigjson"]))
    assert config["auths"]["https://registry.example.test"]["username"] == "pull-user"
    assert "pull-pass" not in repr(driver)


@pytest.mark.asyncio
async def test_registered_volume_inspection_reads_claim_state(monkeypatch) -> None:
    driver = _driver()

    async def get_claim(_path: str):
        return {
            "spec": {"accessModes": ["ReadWriteMany"], "volumeMode": "Filesystem"},
            "status": {"phase": "Bound"},
        }

    monkeypatch.setattr(driver, "_get", get_claim)
    observation = await driver.inspect_volume("enterprise", "shared-data")

    assert observation is not None
    assert observation.bound is True
    assert observation.access_modes == ("ReadWriteMany",)


def test_storage_resources_require_rwx_and_fsync_rename_check() -> None:
    driver = _driver()
    declaration = _declaration()

    pvc = driver._pvc_manifest(declaration)
    assert pvc["spec"]["accessModes"] == ["ReadWriteMany"]
    assert pvc["spec"]["storageClassName"] == "rwx-storage"
    assert pvc["spec"]["resources"]["requests"]["storage"] == "20Gi"

    probe = driver._storage_probe_manifest(declaration, "storage-check")
    container = probe["spec"]["containers"][0]
    assert container["command"][0] == "python3"
    script = container["command"][2]
    assert "os.fsync" in script
    assert "os.replace" in script
    assert probe["spec"]["automountServiceAccountToken"] is False
    assert probe["metadata"]["labels"]["app.kubernetes.io/component"] == "storage-check"
    assert probe["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"] == (
        declaration.claim_name
    )


def test_bound_volume_must_use_retain_and_reference_expected_claim() -> None:
    pvc = {"metadata": {"uid": "claim-uid"}}
    persistent_volume = {
        "spec": {
            "persistentVolumeReclaimPolicy": "Retain",
            "claimRef": {"uid": "claim-uid"},
        }
    }
    KubernetesRuntimeResourceDriver._validate_persistent_volume(pvc, persistent_volume)

    persistent_volume["spec"]["persistentVolumeReclaimPolicy"] = "Delete"
    with pytest.raises(ResourceReconcileError, match="Retain"):
        KubernetesRuntimeResourceDriver._validate_persistent_volume(pvc, persistent_volume)


def test_stateful_set_generates_each_container_boot_and_protects_resources() -> None:
    driver = _driver()
    declaration = _declaration()

    stateful_set = driver._stateful_set_manifest(declaration, 2)
    spec = stateful_set["spec"]
    pod_spec = spec["template"]["spec"]
    container = pod_spec["containers"][0]
    environment = {item["name"]: item for item in container["env"]}

    assert spec["replicas"] == 2
    assert spec["serviceName"] == "podium"
    assert pod_spec["automountServiceAccountToken"] is False
    assert container["command"][-1].endswith("exec /opt/conductor/bin/runtime-start")
    assert "PODIUM_MANAGED_BOOT_ID" not in environment
    assert "uuid.uuid4" in container["command"][-1]
    assert "/usr/bin/python3" not in container["command"][-1]
    assert "export PODIUM_MANAGED_BOOT_ID=${boot_id}" in container["command"][-1]
    assert environment["PODIUM_MANAGED_DATABASE_URL"]["valueFrom"]["secretKeyRef"] == {
        "name": "podium-runtime",
        "key": "database-url",
    }
    assert container["resources"] == {
        "requests": {"cpu": "500m", "memory": "512Mi"},
        "limits": {"cpu": "1000m", "memory": "1024Mi"},
    }
    assert {mount["mountPath"] for mount in container["volumeMounts"]} == {
        "/data",
        "/run/conductor",
        "/etc/conductor-instances",
    }

    with_pull_secret = driver._stateful_set_manifest(declaration, 2, "podium-registry")
    assert with_pull_secret["spec"]["template"]["spec"]["imagePullSecrets"] == [
        {"name": "podium-registry"}
    ]
    service = driver._service_manifest(declaration)
    assert service["spec"]["selector"]["app.kubernetes.io/component"] == "runtime"
    boot_info = pod_spec["containers"][1]
    assert boot_info["command"][0] == "python3"
    assert boot_info["ports"] == [{"name": "boot-info", "containerPort": 4100}]
    compile(boot_info["command"][2], "boot-info", "exec")


@pytest.mark.asyncio
async def test_container_restart_confirms_old_boot_and_reports_new_boot(monkeypatch) -> None:
    driver = _driver()
    old_boot = "a90b1c4c-fcad-403e-8103-d239f00e5e33"
    new_boot = "190bbf4d-2b61-4218-9d72-da5d89dc3cc1"
    pod_uid = "3bc6359d-c001-4865-bbb9-e80a59935844"
    target = RuntimeInstanceTarget(
        "85fb83fe-a9d1-471e-841a-291ffb1980e8",
        1,
        old_boot,
        pod_uid,
    )
    declaration = dataclasses.replace(_declaration(), instances=(target,))
    pod = {
        "metadata": {
            "name": "podium-1",
            "uid": pod_uid,
            "finalizers": ["conductor.pushlab.dev/runtime-stop-confirmation"],
        },
        "status": {
            "conditions": [{"type": "Ready", "status": "True"}],
            "containerStatuses": [{"name": "podium", "state": {"running": {}}}],
        },
    }

    async def boot_id(_declaration: RuntimeClusterDeclaration, _ordinal: int) -> str:
        return new_boot

    async def no_change(*_args) -> None:
        return None

    async def runtime(*_args, **_kwargs) -> dict[str, object]:
        return {
            "instance_id": target.instance_id,
            "ready": True,
            "live_baton_processes": 0,
            "spawn_reservations": 0,
            "waiting_jobs": 0,
            "admitted_turns": 0,
        }

    monkeypatch.setattr(driver, "_boot_id", boot_id)
    monkeypatch.setattr(driver, "_ensure_stop_confirmation_finalizer", no_change)
    monkeypatch.setattr(driver, "_podium_request", runtime)

    observed = await driver._observe_instance(
        declaration, target, {"podium-1": pod}, "runtime-token"
    )

    assert observed.ready is True
    assert observed.boot_id == new_boot
    assert observed.pod_uid == pod_uid
    assert observed.confirmed_stopped_boot_id == old_boot


@pytest.mark.asyncio
async def test_terminated_deleting_pod_confirms_stop_before_finalizer_removal(monkeypatch) -> None:
    driver = _driver()
    target = RuntimeInstanceTarget(
        "85fb83fe-a9d1-471e-841a-291ffb1980e8",
        1,
        "a90b1c4c-fcad-403e-8103-d239f00e5e33",
        "3bc6359d-c001-4865-bbb9-e80a59935844",
    )
    declaration = dataclasses.replace(_declaration(), instances=(target,))
    pod = {
        "metadata": {
            "name": "podium-1",
            "uid": target.pod_uid,
            "deletionTimestamp": "2026-12-08T12:00:00Z",
            "finalizers": ["conductor.pushlab.dev/runtime-stop-confirmation"],
        },
        "status": {
            "containerStatuses": [{"name": "podium", "state": {"terminated": {"exitCode": 0}}}]
        },
    }
    patches: list[tuple[str, dict[str, object]]] = []

    async def patch(path: str, body: dict[str, object]) -> dict[str, object]:
        patches.append((path, body))
        return body

    monkeypatch.setattr(driver, "_patch", patch)

    observed = await driver._observe_instance(
        declaration, target, {"podium-1": pod}, "runtime-token"
    )

    assert patches == [
        (
            "/api/v1/namespaces/conductor-enterprise-bb28b9bb97324e0ba4b3/"
            "configmaps/podium-stop-confirmations",
            {"data": {"1": target.boot_id}},
        ),
        (
            "/api/v1/namespaces/conductor-enterprise-bb28b9bb97324e0ba4b3/pods/podium-1",
            {"metadata": {"finalizers": []}},
        ),
    ]
    assert observed.ready is False
    assert observed.confirmed_stopped_boot_id == target.boot_id


@pytest.mark.asyncio
async def test_stored_stop_confirmation_is_reported_after_old_pod_disappears(monkeypatch) -> None:
    driver = _driver()
    target = RuntimeInstanceTarget(
        "85fb83fe-a9d1-471e-841a-291ffb1980e8",
        1,
        "a90b1c4c-fcad-403e-8103-d239f00e5e33",
        "3bc6359d-c001-4865-bbb9-e80a59935844",
    )
    declaration = dataclasses.replace(_declaration(), instances=(target,))

    async def get(_path: str) -> dict[str, object]:
        return {"data": {"1": target.boot_id}}

    monkeypatch.setattr(driver, "_get", get)

    confirmations = await driver._stop_confirmations(declaration)
    observed = await driver._observe_instance(
        declaration,
        target,
        {},
        "runtime-token",
        confirmations.get(target.ordinal),
    )

    assert confirmations == {1: target.boot_id}
    assert observed.ready is False
    assert observed.boot_id is None
    assert observed.confirmed_stopped_boot_id == target.boot_id


@pytest.mark.asyncio
async def test_drain_admission_notifies_only_instances_with_a_boot(monkeypatch) -> None:
    driver = _driver()
    declaration = _declaration()
    calls: list[tuple[int, str | None, str, dict[str, object] | None]] = []

    async def runtime_token(_declaration: RuntimeClusterDeclaration) -> str:
        return "runtime-token"

    async def request(
        method: str,
        _declaration: RuntimeClusterDeclaration,
        ordinal: int,
        token: str,
        boot_id: str | None,
        path: str,
        body: dict[str, object] | None,
    ) -> dict[str, object]:
        assert method == "PUT"
        assert token == "runtime-token"
        assert path == "/api/managed/v1/admission"
        calls.append((ordinal, boot_id, path, body))
        return {"state": "draining"}

    monkeypatch.setattr(driver, "_runtime_token", runtime_token)
    monkeypatch.setattr(driver, "_podium_request", request)

    await driver.set_admission(
        declaration,
        declaration.instances,
        "draining",
        "83816131-7045-4e11-8a11-2c6c367f7732",
    )

    assert calls == [
        (
            1,
            "a90b1c4c-fcad-403e-8103-d239f00e5e33",
            "/api/managed/v1/admission",
            {
                "state": "draining",
                "scale_operation_id": "83816131-7045-4e11-8a11-2c6c367f7732",
            },
        )
    ]
