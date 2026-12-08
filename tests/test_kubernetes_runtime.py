from __future__ import annotations

from pathlib import Path

import pytest

from conductor_service.enterprise_resources import (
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


def test_storage_resources_require_rwx_and_fsync_rename_check() -> None:
    driver = _driver()
    declaration = _declaration()

    pvc = driver._pvc_manifest(declaration)
    assert pvc["spec"]["accessModes"] == ["ReadWriteMany"]
    assert pvc["spec"]["storageClassName"] == "rwx-storage"
    assert pvc["spec"]["resources"]["requests"]["storage"] == "20Gi"

    probe = driver._storage_probe_manifest(declaration, "storage-check")
    container = probe["spec"]["containers"][0]
    script = container["command"][2]
    assert "os.fsync" in script
    assert "os.replace" in script
    assert probe["spec"]["automountServiceAccountToken"] is False
    assert probe["metadata"]["labels"]["app.kubernetes.io/component"] == "storage-check"
    assert probe["spec"]["volumes"][0]["persistentVolumeClaim"]["claimName"] == (
        declaration.claim_name
    )


def test_stateful_set_uses_fixed_instances_pod_uid_boot_and_protected_resources() -> None:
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
    assert environment["PODIUM_MANAGED_BOOT_ID"]["valueFrom"]["fieldRef"]["fieldPath"] == (
        "metadata.uid"
    )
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
    service = driver._service_manifest(declaration)
    assert service["spec"]["selector"]["app.kubernetes.io/component"] == "runtime"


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
