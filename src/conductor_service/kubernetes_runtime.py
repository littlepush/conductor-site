"""Kubernetes resources for enterprise Podium runtime clusters."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import ssl
import uuid
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import aiohttp

from conductor_service.config import EnterpriseRuntimeConfig
from conductor_service.enterprise_artifacts import (
    RegistryAdapter,
    RegistryCredentials,
    VolumeObservation,
    enterprise_namespace,
)
from conductor_service.enterprise_delivery import ManagedInstanceConnection
from conductor_service.enterprise_resources import (
    ResourceReconcileError,
    RuntimeClusterDeclaration,
    RuntimeInstanceObservation,
    RuntimeInstanceTarget,
    RuntimeResourceObservation,
    StorageObservation,
)

_SERVICE_ACCOUNT_TOKEN = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
_SERVICE_ACCOUNT_CA = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
_SERVICE_ACCOUNT_NAMESPACE = Path("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
_FIELD_MANAGER = "conductor-site"
_RUNTIME_PORT = 4099
_BOOT_INFO_PORT = 4100
_STOP_CONFIRMATION_FINALIZER = "conductor.pushlab.dev/runtime-stop-confirmation"
_STOP_CONFIRMATIONS_CONFIG_MAP = "podium-stop-confirmations"


class KubernetesRuntimeResourceDriver:
    """Create deterministic Kubernetes resources through the in-cluster API."""

    def __init__(
        self,
        database_url: str,
        *,
        api_url: str | None = None,
        token_path: Path = _SERVICE_ACCOUNT_TOKEN,
        ca_path: Path = _SERVICE_ACCOUNT_CA,
        site_namespace_path: Path = _SERVICE_ACCOUNT_NAMESPACE,
        session: aiohttp.ClientSession | None = None,
        registry_adapter: RegistryAdapter | None = None,
        runtime_config: EnterpriseRuntimeConfig | None = None,
    ) -> None:
        self._database_url = database_url
        self._api_url = api_url or self._default_api_url()
        self._token_path = token_path
        self._ca_path = ca_path
        self._site_namespace_path = site_namespace_path
        self._session = session
        self._owns_session = session is None
        self._registry_adapter = registry_adapter
        self._runtime_config = runtime_config

    async def close(self) -> None:
        if self._owns_session and self._session is not None:
            await self._session.close()
            self._session = None

    async def resolve_managed_instance(
        self, enterprise_id: str, instance_id: str
    ) -> ManagedInstanceConnection | None:
        """Resolve one managed instance through its Kubernetes ConfigMap and Secret."""

        if self._runtime_config is None:
            return None
        try:
            canonical_enterprise_id = str(uuid.UUID(enterprise_id))
            canonical_instance_id = str(uuid.UUID(instance_id))
        except (ValueError, TypeError):
            return None
        namespace = enterprise_namespace(self._runtime_config, canonical_enterprise_id)
        mapping = await self._get(f"/api/v1/namespaces/{namespace}/configmaps/podium-instances")
        if mapping is None:
            return None
        data = mapping.get("data")
        if not isinstance(data, dict):
            raise ResourceReconcileError(
                "invalid_resource_spec",
                "the instance ConfigMap has no valid data",
                permanent=True,
            )
        ordinal = next(
            (
                int(key)
                for key, value in data.items()
                if isinstance(key, str)
                and key.isdigit()
                and 0 <= int(key) < 100
                and value == canonical_instance_id
            ),
            None,
        )
        if ordinal is None:
            return None
        token = await self._runtime_token_for_namespace(namespace)
        return ManagedInstanceConnection(
            base_url=f"http://{self._pod_name(ordinal)}.podium.{namespace}.svc:{_RUNTIME_PORT}",
            token=token,
        )

    async def ensure_storage(self, declaration: RuntimeClusterDeclaration) -> StorageObservation:
        await self._ensure_namespace(declaration)
        pvc = await self._get(self._pvc_path(declaration))
        if pvc is None:
            if not declaration.create_claim:
                raise ResourceReconcileError(
                    "state_storage_incompatible",
                    "the configured state claim does not exist",
                    permanent=True,
                )
            pvc = await self._create(
                f"/api/v1/namespaces/{declaration.namespace}/persistentvolumeclaims",
                self._pvc_manifest(declaration),
            )
        self._validate_pvc(declaration, pvc)
        claim_uid = self._metadata(pvc).get("uid")
        if not isinstance(claim_uid, str) or not claim_uid:
            return StorageObservation(False)
        if self._status(pvc).get("phase") != "Bound":
            return StorageObservation(False, claim_uid)
        volume_name = pvc.get("spec", {}).get("volumeName")
        if not isinstance(volume_name, str) or not volume_name:
            return StorageObservation(False, claim_uid)
        persistent_volume = await self._get(f"/api/v1/persistentvolumes/{volume_name}")
        if persistent_volume is None:
            return StorageObservation(False, claim_uid)
        self._validate_persistent_volume(pvc, persistent_volume)

        probe_name = self._probe_name(declaration)
        probe_path = f"/api/v1/namespaces/{declaration.namespace}/pods/{probe_name}"
        probe = await self._get(probe_path)
        if probe is None:
            await self._create(
                f"/api/v1/namespaces/{declaration.namespace}/pods",
                self._storage_probe_manifest(declaration, probe_name),
            )
            return StorageObservation(False, claim_uid)
        phase = self._status(probe).get("phase")
        if phase == "Succeeded":
            return StorageObservation(True, claim_uid)
        if phase == "Failed":
            raise ResourceReconcileError(
                "state_storage_incompatible",
                "the state claim failed the fsync and atomic rename check",
                permanent=True,
            )
        return StorageObservation(False, claim_uid)

    async def ensure_runtime(
        self, declaration: RuntimeClusterDeclaration, replicas: int
    ) -> RuntimeResourceObservation:
        token = await self._ensure_runtime_resources(declaration, replicas)
        stop_confirmations = await self._stop_confirmations(declaration)
        query = urlencode({"labelSelector": self._cluster_label(declaration)})
        pod_list = await self._request(
            "GET", f"/api/v1/namespaces/{declaration.namespace}/pods?{query}"
        )
        items = pod_list.get("items")
        if not isinstance(items, list):
            raise ResourceReconcileError(
                "resource_temporarily_unavailable", "Kubernetes returned an invalid Pod list"
            )
        by_name = {
            str(self._metadata(item).get("name")): item for item in items if isinstance(item, dict)
        }
        observations = await asyncio.gather(
            *(
                self._observe_instance(
                    declaration,
                    target,
                    by_name,
                    token,
                    stop_confirmations.get(target.ordinal),
                )
                for target in declaration.instances
            )
        )
        actual_replicas = sum(
            1
            for name in by_name
            if name.startswith("podium-") and name.removeprefix("podium-").isdigit()
        )
        return RuntimeResourceObservation(actual_replicas, tuple(observations))

    async def delete_instance(
        self, declaration: RuntimeClusterDeclaration, target: RuntimeInstanceTarget
    ) -> None:
        """Delete one Pod so the StatefulSet recreates it from the current template."""
        await self._request(
            "DELETE", self._pod_path(declaration, target.ordinal), allow_not_found=True
        )

    async def inspect_volume(self, namespace: str, claim_name: str) -> VolumeObservation | None:
        pvc = await self._get(f"/api/v1/namespaces/{namespace}/persistentvolumeclaims/{claim_name}")
        if pvc is None:
            return None
        spec = pvc.get("spec")
        status = pvc.get("status")
        if not isinstance(spec, dict) or not isinstance(status, dict):
            raise ResourceReconcileError(
                "invalid_resource_spec",
                "the persistent volume claim has no valid specification",
                permanent=True,
            )
        modes = spec.get("accessModes")
        if not isinstance(modes, list) or any(not isinstance(mode, str) for mode in modes):
            raise ResourceReconcileError(
                "invalid_resource_spec",
                "the persistent volume claim has invalid access modes",
                permanent=True,
            )
        volume_mode = spec.get("volumeMode", "Filesystem")
        return VolumeObservation(
            bound=status.get("phase") == "Bound",
            volume_mode=str(volume_mode),
            access_modes=tuple(modes),
        )

    async def set_admission(
        self,
        declaration: RuntimeClusterDeclaration,
        instances: tuple[RuntimeInstanceTarget, ...],
        state: str,
        scale_operation_id: str,
    ) -> None:
        if state not in {"active", "draining"}:
            raise ValueError("admission state must be active or draining")
        token = await self._runtime_token(declaration)
        await asyncio.gather(
            *(
                self._set_instance_admission(declaration, target, token, state, scale_operation_id)
                for target in instances
                if target.boot_id is not None
            )
        )

    async def _set_instance_admission(
        self,
        declaration: RuntimeClusterDeclaration,
        target: RuntimeInstanceTarget,
        token: str,
        state: str,
        scale_operation_id: str,
    ) -> None:
        await self._podium_request(
            "PUT",
            declaration,
            target.ordinal,
            token,
            target.boot_id,
            "/api/managed/v1/admission",
            {"state": state, "scale_operation_id": scale_operation_id},
        )

    async def _ensure_runtime_resources(
        self, declaration: RuntimeClusterDeclaration, replicas: int
    ) -> str:
        labels = self._labels(declaration)
        await self._ensure_object(
            f"/api/v1/namespaces/{declaration.namespace}/serviceaccounts",
            f"/api/v1/namespaces/{declaration.namespace}/serviceaccounts/podium-runtime",
            {
                "apiVersion": "v1",
                "kind": "ServiceAccount",
                "metadata": {"name": "podium-runtime", "labels": labels},
                "automountServiceAccountToken": False,
            },
        )
        token = await self._ensure_runtime_secret(declaration)
        await self._ensure_object(
            f"/api/v1/namespaces/{declaration.namespace}/configmaps",
            f"/api/v1/namespaces/{declaration.namespace}/configmaps/podium-instances",
            {
                "apiVersion": "v1",
                "kind": "ConfigMap",
                "metadata": {"name": "podium-instances", "labels": labels},
                "data": {
                    str(target.ordinal): target.instance_id for target in declaration.instances
                },
            },
        )
        await self._ensure_stop_confirmations_config_map(declaration)
        await self._ensure_object(
            f"/api/v1/namespaces/{declaration.namespace}/services",
            f"/api/v1/namespaces/{declaration.namespace}/services/podium",
            self._service_manifest(declaration),
        )
        await self._ensure_object(
            f"/apis/networking.k8s.io/v1/namespaces/{declaration.namespace}/networkpolicies",
            f"/apis/networking.k8s.io/v1/namespaces/{declaration.namespace}"
            "/networkpolicies/podium-site-only",
            self._network_policy_manifest(declaration),
        )
        pull_secret_name = await self._ensure_registry_secret(declaration)
        await self._ensure_object(
            f"/apis/apps/v1/namespaces/{declaration.namespace}/statefulsets",
            f"/apis/apps/v1/namespaces/{declaration.namespace}/statefulsets/podium",
            self._stateful_set_manifest(declaration, replicas, pull_secret_name),
        )
        return token

    async def _ensure_registry_secret(self, declaration: RuntimeClusterDeclaration) -> str | None:
        if self._registry_adapter is None:
            if declaration.private_image:
                raise ResourceReconcileError(
                    "image_pull_unavailable",
                    "repository-scoped image pull credentials are unavailable",
                    permanent=True,
                )
            return None
        image_name = declaration.image_reference.partition("@")[0]
        registry_host, separator, repository = image_name.partition("/")
        if not separator or not repository:
            raise ResourceReconcileError(
                "image_contract_invalid", "runtime image reference is invalid", permanent=True
            )
        credentials = await self._registry_adapter.issue_pull_credentials(repository)
        self._validate_pull_credentials(registry_host, credentials)
        docker_config = {
            "auths": {
                credentials.registry_url: {
                    "username": credentials.username,
                    "password": credentials.password,
                    "auth": self._b64(f"{credentials.username}:{credentials.password}"),
                }
            }
        }
        name = "podium-registry"
        await self._ensure_object(
            f"/api/v1/namespaces/{declaration.namespace}/secrets",
            f"/api/v1/namespaces/{declaration.namespace}/secrets/{name}",
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": name, "labels": self._labels(declaration)},
                "type": "kubernetes.io/dockerconfigjson",
                "data": {
                    ".dockerconfigjson": self._b64(
                        json.dumps(docker_config, sort_keys=True, separators=(",", ":"))
                    )
                },
            },
        )
        return name

    async def _ensure_runtime_secret(self, declaration: RuntimeClusterDeclaration) -> str:
        path = f"/api/v1/namespaces/{declaration.namespace}/secrets/podium-runtime"
        current = await self._get(path)
        if current is None:
            token = secrets.token_urlsafe(48)
            await self._create(
                f"/api/v1/namespaces/{declaration.namespace}/secrets",
                {
                    "apiVersion": "v1",
                    "kind": "Secret",
                    "metadata": {"name": "podium-runtime", "labels": self._labels(declaration)},
                    "type": "Opaque",
                    "data": {
                        "managed-token": self._b64(token),
                        "database-url": self._b64(self._database_url),
                    },
                },
            )
            return token
        data = current.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("managed-token"), str):
            raise ResourceReconcileError(
                "invalid_resource_spec", "the runtime Secret has no managed token", permanent=True
            )
        token = self._decode_secret(data["managed-token"])
        await self._patch(
            path,
            {
                "metadata": {"labels": self._labels(declaration)},
                "data": {"database-url": self._b64(self._database_url)},
            },
        )
        return token

    async def _runtime_token(self, declaration: RuntimeClusterDeclaration) -> str:
        return await self._runtime_token_for_namespace(declaration.namespace)

    async def _runtime_token_for_namespace(self, namespace: str) -> str:
        secret = await self._get(f"/api/v1/namespaces/{namespace}/secrets/podium-runtime")
        if secret is None:
            raise ResourceReconcileError(
                "resource_temporarily_unavailable", "the runtime Secret does not exist"
            )
        data = secret.get("data")
        if not isinstance(data, dict) or not isinstance(data.get("managed-token"), str):
            raise ResourceReconcileError(
                "invalid_resource_spec", "the runtime Secret has no managed token", permanent=True
            )
        return self._decode_secret(data["managed-token"])

    async def _observe_instance(
        self,
        declaration: RuntimeClusterDeclaration,
        target: RuntimeInstanceTarget,
        pods: dict[str, dict[str, object]],
        token: str,
        durable_stopped_boot_id: str | None = None,
    ) -> RuntimeInstanceObservation:
        confirmed_stopped_boot_id = (
            target.boot_id
            if target.boot_id is not None and durable_stopped_boot_id == target.boot_id
            else None
        )
        pod = pods.get(self._pod_name(target.ordinal))
        if pod is None:
            return RuntimeInstanceObservation(
                target.ordinal,
                None,
                None,
                False,
                confirmed_stopped_boot_id=confirmed_stopped_boot_id,
            )
        metadata = self._metadata(pod)
        pod_uid = metadata.get("uid")
        pod_uid = str(pod_uid) if isinstance(pod_uid, str) else None
        if metadata.get("deletionTimestamp") is not None and self._podium_terminated(pod):
            if target.boot_id is not None:
                await self._record_stop_confirmation(declaration, target.ordinal, target.boot_id)
                confirmed_stopped_boot_id = target.boot_id
            await self._remove_stop_confirmation_finalizer(declaration, target.ordinal, pod)
            return RuntimeInstanceObservation(
                target.ordinal,
                target.boot_id,
                pod_uid,
                False,
                "runtime_not_ready",
                confirmed_stopped_boot_id=confirmed_stopped_boot_id,
            )
        await self._ensure_stop_confirmation_finalizer(declaration, target.ordinal, pod)
        boot_id = await self._boot_id(declaration, target.ordinal)
        if (
            target.boot_id is not None
            and boot_id is not None
            and boot_id != target.boot_id
            and target.pod_uid == pod_uid
        ):
            confirmed_stopped_boot_id = target.boot_id
        if not boot_id or not self._pod_ready(pod):
            return RuntimeInstanceObservation(
                target.ordinal,
                boot_id,
                pod_uid,
                False,
                self._pod_failure_code(pod),
                confirmed_stopped_boot_id=confirmed_stopped_boot_id,
            )
        try:
            runtime = await self._podium_request(
                "GET",
                declaration,
                target.ordinal,
                token,
                boot_id,
                "/api/managed/v1/runtime",
                None,
            )
        except ResourceReconcileError as exc:
            if exc.permanent:
                raise
            return RuntimeInstanceObservation(
                target.ordinal,
                boot_id,
                pod_uid,
                False,
                "runtime_unreachable",
                confirmed_stopped_boot_id=confirmed_stopped_boot_id,
            )
        if runtime.get("instance_id") != target.instance_id:
            return RuntimeInstanceObservation(
                target.ordinal,
                boot_id,
                pod_uid,
                False,
                "state_identity_mismatch",
                confirmed_stopped_boot_id=confirmed_stopped_boot_id,
            )
        return RuntimeInstanceObservation(
            ordinal=target.ordinal,
            boot_id=boot_id,
            pod_uid=pod_uid,
            ready=runtime.get("ready") is True,
            failure_code=self._optional_text(runtime.get("failure_code")),
            live_baton_processes=self._optional_count(runtime.get("live_baton_processes")),
            spawn_reservations=self._optional_count(runtime.get("spawn_reservations")),
            waiting_jobs=self._optional_count(runtime.get("waiting_jobs")),
            admitted_turns=self._optional_count(runtime.get("admitted_turns")),
            confirmed_stopped_boot_id=confirmed_stopped_boot_id,
        )

    async def _boot_id(self, declaration: RuntimeClusterDeclaration, ordinal: int) -> str | None:
        session = await self._http_session()
        url = (
            f"http://{self._pod_name(ordinal)}.podium.{declaration.namespace}.svc:"
            f"{_BOOT_INFO_PORT}/"
        )
        try:
            async with session.get(url) as response:
                if response.status != 200:
                    await response.read()
                    return None
                payload = await response.json(content_type=None)
        except (aiohttp.ClientError, TimeoutError, json.JSONDecodeError):
            return None
        value = payload.get("boot_id") if isinstance(payload, dict) else None
        try:
            return str(uuid.UUID(value)) if isinstance(value, str) else None
        except ValueError:
            return None

    async def _ensure_stop_confirmations_config_map(
        self, declaration: RuntimeClusterDeclaration
    ) -> None:
        path = self._stop_confirmations_path(declaration)
        current = await self._get(path)
        if current is None:
            await self._create(
                f"/api/v1/namespaces/{declaration.namespace}/configmaps",
                {
                    "apiVersion": "v1",
                    "kind": "ConfigMap",
                    "metadata": {
                        "name": _STOP_CONFIRMATIONS_CONFIG_MAP,
                        "labels": self._labels(declaration),
                    },
                    "data": {},
                },
            )
            return
        await self._patch(path, {"metadata": {"labels": self._labels(declaration)}})

    async def _stop_confirmations(self, declaration: RuntimeClusterDeclaration) -> dict[int, str]:
        config_map = await self._get(self._stop_confirmations_path(declaration))
        if config_map is None:
            return {}
        data = config_map.get("data")
        if not isinstance(data, dict):
            return {}
        confirmations: dict[int, str] = {}
        for target in declaration.instances:
            value = data.get(str(target.ordinal))
            if not isinstance(value, str):
                continue
            try:
                confirmations[target.ordinal] = str(uuid.UUID(value))
            except ValueError:
                continue
        return confirmations

    async def _record_stop_confirmation(
        self, declaration: RuntimeClusterDeclaration, ordinal: int, boot_id: str
    ) -> None:
        await self._patch(
            self._stop_confirmations_path(declaration),
            {"data": {str(ordinal): boot_id}},
        )

    async def _ensure_stop_confirmation_finalizer(
        self,
        declaration: RuntimeClusterDeclaration,
        ordinal: int,
        pod: dict[str, object],
    ) -> None:
        metadata = self._metadata(pod)
        finalizers = metadata.get("finalizers")
        existing = list(finalizers) if isinstance(finalizers, list) else []
        if _STOP_CONFIRMATION_FINALIZER in existing:
            return
        await self._patch(
            self._pod_path(declaration, ordinal),
            {"metadata": {"finalizers": [*existing, _STOP_CONFIRMATION_FINALIZER]}},
        )

    async def _remove_stop_confirmation_finalizer(
        self,
        declaration: RuntimeClusterDeclaration,
        ordinal: int,
        pod: dict[str, object],
    ) -> None:
        metadata = self._metadata(pod)
        finalizers = metadata.get("finalizers")
        existing = list(finalizers) if isinstance(finalizers, list) else []
        if _STOP_CONFIRMATION_FINALIZER not in existing:
            return
        await self._patch(
            self._pod_path(declaration, ordinal),
            {
                "metadata": {
                    "finalizers": [
                        value for value in existing if value != _STOP_CONFIRMATION_FINALIZER
                    ]
                }
            },
        )

    async def _podium_request(
        self,
        method: str,
        declaration: RuntimeClusterDeclaration,
        ordinal: int,
        token: str,
        boot_id: str | None,
        path: str,
        body: dict[str, object] | None,
    ) -> dict[str, object]:
        session = await self._http_session()
        headers = {"Authorization": f"Bearer {token}"}
        if boot_id is not None:
            headers["X-Podium-Boot-ID"] = boot_id
        url = (
            f"http://{self._pod_name(ordinal)}.podium.{declaration.namespace}.svc:"
            f"{_RUNTIME_PORT}{path}"
        )
        try:
            async with session.request(method, url, headers=headers, json=body) as response:
                payload = await response.json(content_type=None)
                if not isinstance(payload, dict):
                    raise ResourceReconcileError(
                        "resource_temporarily_unavailable", "Podium returned an invalid response"
                    )
                if response.status < 200 or response.status >= 300:
                    error = payload.get("error")
                    code = error.get("code") if isinstance(error, dict) else "runtime_unreachable"
                    message = (
                        error.get("message") if isinstance(error, dict) else "Podium request failed"
                    )
                    raise ResourceReconcileError(str(code), str(message))
                return payload
        except ResourceReconcileError:
            raise
        except (aiohttp.ClientError, TimeoutError, json.JSONDecodeError) as exc:
            raise ResourceReconcileError(
                "resource_temporarily_unavailable", "Podium is temporarily unreachable"
            ) from exc

    async def _ensure_namespace(self, declaration: RuntimeClusterDeclaration) -> None:
        path = f"/api/v1/namespaces/{declaration.namespace}"
        namespace = await self._get(path)
        if namespace is None:
            await self._create(
                "/api/v1/namespaces",
                {
                    "apiVersion": "v1",
                    "kind": "Namespace",
                    "metadata": {
                        "name": declaration.namespace,
                        "labels": self._labels(declaration),
                    },
                },
            )
        else:
            await self._patch(path, {"metadata": {"labels": self._labels(declaration)}})

    async def _ensure_object(
        self, collection_path: str, object_path: str, manifest: dict[str, object]
    ) -> dict[str, object]:
        current = await self._get(object_path)
        if current is None:
            return await self._create(collection_path, manifest)
        patch = {key: value for key, value in manifest.items() if key not in {"apiVersion", "kind"}}
        return await self._patch(object_path, patch)

    async def _get(self, path: str) -> dict[str, object] | None:
        return await self._request("GET", path, allow_not_found=True)

    async def _create(self, path: str, body: dict[str, object]) -> dict[str, object]:
        return await self._request("POST", path, body=body)

    async def _patch(self, path: str, body: dict[str, object]) -> dict[str, object]:
        return await self._request(
            "PATCH", path, body=body, content_type="application/merge-patch+json"
        )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        body: dict[str, object] | None = None,
        content_type: str = "application/json",
        allow_not_found: bool = False,
    ) -> dict[str, object] | None:
        session = await self._http_session()
        try:
            token = self._token_path.read_text(encoding="utf-8").strip()
        except OSError as exc:
            raise ResourceReconcileError(
                "resource_access_denied", "Kubernetes service account token is unavailable"
            ) from exc
        headers = {"Authorization": f"Bearer {token}", "Content-Type": content_type}
        try:
            async with session.request(
                method, f"{self._api_url}{path}", headers=headers, json=body
            ) as response:
                if allow_not_found and response.status == 404:
                    await response.read()
                    return None
                try:
                    payload = await response.json(content_type=None)
                except (aiohttp.ContentTypeError, json.JSONDecodeError) as exc:
                    raise ResourceReconcileError(
                        "resource_temporarily_unavailable",
                        "Kubernetes returned an invalid response",
                    ) from exc
                if response.status < 200 or response.status >= 300:
                    message = payload.get("message") if isinstance(payload, dict) else None
                    if response.status in {401, 403}:
                        raise ResourceReconcileError(
                            "resource_access_denied",
                            str(message or "Kubernetes denied the resource request"),
                            permanent=True,
                        )
                    if 400 <= response.status < 500:
                        raise ResourceReconcileError(
                            "invalid_resource_spec",
                            str(message or "Kubernetes rejected the resource declaration"),
                            permanent=True,
                        )
                    raise ResourceReconcileError(
                        "resource_temporarily_unavailable",
                        str(message or "Kubernetes is temporarily unavailable"),
                    )
                if not isinstance(payload, dict):
                    raise ResourceReconcileError(
                        "resource_temporarily_unavailable", "Kubernetes returned an invalid object"
                    )
                return payload
        except ResourceReconcileError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            raise ResourceReconcileError(
                "resource_temporarily_unavailable", "Kubernetes is temporarily unavailable"
            ) from exc

    async def _http_session(self) -> aiohttp.ClientSession:
        if self._session is None:
            context = ssl.create_default_context(
                cafile=str(self._ca_path) if self._ca_path.exists() else None
            )
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=10, connect=2),
                connector=aiohttp.TCPConnector(ssl=context),
            )
        return self._session

    def _pvc_manifest(self, declaration: RuntimeClusterDeclaration) -> dict[str, object]:
        return {
            "apiVersion": "v1",
            "kind": "PersistentVolumeClaim",
            "metadata": {"name": declaration.claim_name, "labels": self._labels(declaration)},
            "spec": {
                "accessModes": ["ReadWriteMany"],
                "storageClassName": declaration.storage_class,
                "resources": {"requests": {"storage": f"{declaration.storage_size_gib}Gi"}},
            },
        }

    def _storage_probe_manifest(
        self, declaration: RuntimeClusterDeclaration, name: str
    ) -> dict[str, object]:
        script = (
            "import os,pathlib;"
            "p=pathlib.Path('/data/.conductor-storage-check');p.mkdir(exist_ok=True);"
            "a=p/'value.tmp';b=p/'value';"
            "f=a.open('wb');f.write(b'ok');f.flush();os.fsync(f.fileno());f.close();"
            "os.replace(a,b);d=os.open(p,os.O_RDONLY);os.fsync(d);os.close(d);b.unlink();p.rmdir()"
        )
        return {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {
                "name": name,
                "labels": {
                    **self._labels(declaration),
                    "app.kubernetes.io/component": "storage-check",
                },
            },
            "spec": {
                "restartPolicy": "Never",
                "automountServiceAccountToken": False,
                "securityContext": {"runAsUser": 10001, "runAsGroup": 10001, "fsGroup": 10001},
                "containers": [
                    {
                        "name": "storage-check",
                        "image": declaration.image_reference,
                        "command": ["python3", "-c", script],
                        "volumeMounts": [{"name": "state", "mountPath": "/data"}],
                    }
                ],
                "volumes": [
                    {
                        "name": "state",
                        "persistentVolumeClaim": {"claimName": declaration.claim_name},
                    }
                ],
            },
        }

    def _service_manifest(self, declaration: RuntimeClusterDeclaration) -> dict[str, object]:
        labels = self._labels(declaration)
        return {
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"name": "podium", "labels": labels},
            "spec": {
                "clusterIP": "None",
                "publishNotReadyAddresses": True,
                "selector": self._pod_labels(declaration),
                "ports": [
                    {"name": "http", "port": _RUNTIME_PORT, "targetPort": "http"},
                    {
                        "name": "boot-info",
                        "port": _BOOT_INFO_PORT,
                        "targetPort": "boot-info",
                    },
                ],
            },
        }

    def _network_policy_manifest(self, declaration: RuntimeClusterDeclaration) -> dict[str, object]:
        try:
            site_namespace = self._site_namespace_path.read_text(encoding="utf-8").strip()
        except OSError:
            site_namespace = "default"
        return {
            "apiVersion": "networking.k8s.io/v1",
            "kind": "NetworkPolicy",
            "metadata": {"name": "podium-site-only", "labels": self._labels(declaration)},
            "spec": {
                "podSelector": {"matchLabels": self._pod_labels(declaration)},
                "policyTypes": ["Ingress"],
                "ingress": [
                    {
                        "from": [
                            {
                                "namespaceSelector": {
                                    "matchLabels": {"kubernetes.io/metadata.name": site_namespace}
                                }
                            }
                        ],
                        "ports": [
                            {"protocol": "TCP", "port": _RUNTIME_PORT},
                            {"protocol": "TCP", "port": _BOOT_INFO_PORT},
                        ],
                    }
                ],
            },
        }

    def _stateful_set_manifest(
        self,
        declaration: RuntimeClusterDeclaration,
        replicas: int,
        pull_secret_name: str | None = None,
    ) -> dict[str, object]:
        labels = self._labels(declaration)
        pod_labels = self._pod_labels(declaration)
        wrapper = (
            "ordinal=${HOSTNAME##*-};"
            "boot_id=$(python3 -c 'import uuid;print(uuid.uuid4())');"
            "printf '%s\\n' \"${boot_id}\" > /run/conductor/boot-id.tmp;"
            "mv /run/conductor/boot-id.tmp /run/conductor/boot-id;"
            "export PODIUM_MANAGED_INSTANCE_ID=$(cat /etc/conductor-instances/${ordinal});"
            "export PODIUM_MANAGED_BOOT_ID=${boot_id};"
            "exec /opt/conductor/bin/runtime-start"
        )
        boot_info_script = f"""
import http.server
import json
from pathlib import Path

boot_file = Path("/run/conductor/boot-id")

class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        try:
            payload = json.dumps({{"boot_id": boot_file.read_text().strip()}}).encode()
            status = 200
        except OSError:
            payload = b"{{}}"
            status = 503
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *_args):
        return

http.server.ThreadingHTTPServer(("0.0.0.0", {_BOOT_INFO_PORT}), Handler).serve_forever()
""".strip()

        def secret_env(name: str, key: str) -> dict[str, object]:
            return {
                "name": name,
                "valueFrom": {"secretKeyRef": {"name": "podium-runtime", "key": key}},
            }

        pod_spec: dict[str, object] = {
            "serviceAccountName": "podium-runtime",
            "automountServiceAccountToken": False,
            "securityContext": {
                "runAsUser": 10001,
                "runAsGroup": 10001,
                "fsGroup": 10001,
            },
            "containers": [
                {
                    "name": "podium",
                    "image": declaration.image_reference,
                    "command": ["/bin/sh", "-ceu", wrapper],
                    "ports": [{"name": "http", "containerPort": _RUNTIME_PORT}],
                    "env": [
                        secret_env("PODIUM_MANAGED_DATABASE_URL", "database-url"),
                        secret_env("PODIUM_MANAGED_TOKEN", "managed-token"),
                        {
                            "name": "PODIUM_MANAGED_ENTERPRISE_ID",
                            "value": declaration.enterprise_id,
                        },
                        {
                            "name": "PODIUM_MAX_BATON_PROCESSES",
                            "value": str(declaration.max_baton_processes),
                        },
                    ],
                    "resources": {
                        "requests": {
                            "cpu": f"{declaration.cpu_request_millicores}m",
                            "memory": f"{declaration.memory_request_mib}Mi",
                        },
                        "limits": {
                            "cpu": f"{declaration.cpu_limit_millicores}m",
                            "memory": f"{declaration.memory_limit_mib}Mi",
                        },
                    },
                    "readinessProbe": {
                        "tcpSocket": {"port": "http"},
                        "initialDelaySeconds": 2,
                        "periodSeconds": 2,
                    },
                    "volumeMounts": [
                        {"name": "state", "mountPath": "/data"},
                        {"name": "runtime", "mountPath": "/run/conductor"},
                        {
                            "name": "instances",
                            "mountPath": "/etc/conductor-instances",
                            "readOnly": True,
                        },
                    ],
                },
                {
                    "name": "boot-info",
                    "image": declaration.image_reference,
                    "command": ["python3", "-c", boot_info_script],
                    "ports": [{"name": "boot-info", "containerPort": _BOOT_INFO_PORT}],
                    "resources": {
                        "requests": {"cpu": "5m", "memory": "16Mi"},
                        "limits": {"cpu": "50m", "memory": "64Mi"},
                    },
                    "volumeMounts": [
                        {
                            "name": "runtime",
                            "mountPath": "/run/conductor",
                            "readOnly": True,
                        }
                    ],
                },
            ],
            "volumes": [
                {
                    "name": "state",
                    "persistentVolumeClaim": {"claimName": declaration.claim_name},
                },
                {"name": "runtime", "emptyDir": {}},
                {"name": "instances", "configMap": {"name": "podium-instances"}},
            ],
        }
        if pull_secret_name is not None:
            pod_spec["imagePullSecrets"] = [{"name": pull_secret_name}]
        return {
            "apiVersion": "apps/v1",
            "kind": "StatefulSet",
            "metadata": {"name": "podium", "labels": labels},
            "spec": {
                "serviceName": "podium",
                "replicas": replicas,
                "podManagementPolicy": "Parallel",
                "updateStrategy": {"type": "OnDelete"},
                "selector": {"matchLabels": pod_labels},
                "template": {
                    "metadata": {
                        "labels": pod_labels,
                        "finalizers": [_STOP_CONFIRMATION_FINALIZER],
                    },
                    "spec": pod_spec,
                },
            },
        }

    @staticmethod
    def _validate_pull_credentials(registry_host: str, credentials: RegistryCredentials) -> None:
        parts = urlsplit(credentials.registry_url)
        if (
            parts.scheme != "https"
            or parts.hostname is None
            or parts.netloc != registry_host
            or parts.username is not None
            or parts.password is not None
            or not credentials.username
            or not credentials.password
        ):
            raise ResourceReconcileError(
                "image_pull_unavailable",
                "registry pull credentials do not match the runtime image",
                permanent=True,
            )

    def _validate_pvc(self, declaration: RuntimeClusterDeclaration, pvc: dict[str, object]) -> None:
        spec = pvc.get("spec")
        if not isinstance(spec, dict):
            raise ResourceReconcileError(
                "state_storage_incompatible", "the state claim has no specification", permanent=True
            )
        access_modes = spec.get("accessModes")
        storage_class = spec.get("storageClassName")
        if not isinstance(access_modes, list) or "ReadWriteMany" not in access_modes:
            raise ResourceReconcileError(
                "state_storage_incompatible", "the state claim is not RWX", permanent=True
            )
        if declaration.create_claim and storage_class != declaration.storage_class:
            raise ResourceReconcileError(
                "state_storage_incompatible",
                "the state claim uses another storage class",
                permanent=True,
            )

    @staticmethod
    def _validate_persistent_volume(
        pvc: dict[str, object], persistent_volume: dict[str, object]
    ) -> None:
        spec = persistent_volume.get("spec")
        if not isinstance(spec, dict) or spec.get("persistentVolumeReclaimPolicy") != "Retain":
            raise ResourceReconcileError(
                "state_storage_incompatible",
                "the state persistent volume does not use the Retain policy",
                permanent=True,
            )
        claim_reference = spec.get("claimRef")
        claim_uid = KubernetesRuntimeResourceDriver._metadata(pvc).get("uid")
        if (
            not isinstance(claim_reference, dict)
            or not isinstance(claim_uid, str)
            or claim_reference.get("uid") != claim_uid
        ):
            raise ResourceReconcileError(
                "state_storage_incompatible",
                "the persistent volume is not bound to the expected state claim",
                permanent=True,
            )

    @staticmethod
    def _pod_ready(pod: dict[str, object]) -> bool:
        conditions = KubernetesRuntimeResourceDriver._status(pod).get("conditions")
        return bool(
            isinstance(conditions, list)
            and any(
                isinstance(item, dict)
                and item.get("type") == "Ready"
                and item.get("status") == "True"
                for item in conditions
            )
        )

    @staticmethod
    def _podium_terminated(pod: dict[str, object]) -> bool:
        statuses = KubernetesRuntimeResourceDriver._status(pod).get("containerStatuses")
        if not isinstance(statuses, list):
            return False
        return any(
            isinstance(item, dict)
            and item.get("name") == "podium"
            and isinstance(item.get("state"), dict)
            and isinstance(item["state"].get("terminated"), dict)
            for item in statuses
        )

    @staticmethod
    def _pod_failure_code(pod: dict[str, object]) -> str | None:
        phase = KubernetesRuntimeResourceDriver._status(pod).get("phase")
        return "runtime_not_ready" if phase in {"Running", "Pending"} else "image_incompatible"

    @staticmethod
    def _optional_count(value: object) -> int | None:
        return (
            value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else None
        )

    @staticmethod
    def _optional_text(value: object) -> str | None:
        return value if isinstance(value, str) and value else None

    @staticmethod
    def _metadata(value: dict[str, object]) -> dict[str, object]:
        metadata = value.get("metadata")
        return metadata if isinstance(metadata, dict) else {}

    @staticmethod
    def _status(value: dict[str, object]) -> dict[str, object]:
        status = value.get("status")
        return status if isinstance(status, dict) else {}

    @staticmethod
    def _b64(value: str) -> str:
        return base64.b64encode(value.encode("utf-8")).decode("ascii")

    @staticmethod
    def _decode_secret(value: str) -> str:
        try:
            return base64.b64decode(value, validate=True).decode("utf-8")
        except (ValueError, UnicodeDecodeError) as exc:
            raise ResourceReconcileError(
                "invalid_resource_spec", "the runtime Secret token is invalid", permanent=True
            ) from exc

    @staticmethod
    def _default_api_url() -> str:
        host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
        port = os.environ.get("KUBERNETES_SERVICE_PORT_HTTPS", "443")
        return f"https://{host}:{port}"

    @staticmethod
    def _labels(declaration: RuntimeClusterDeclaration) -> dict[str, str]:
        return {
            "app.kubernetes.io/name": "podium",
            "app.kubernetes.io/managed-by": _FIELD_MANAGER,
            "conductor.pushlab.dev/cluster-id": declaration.cluster_id,
        }

    @staticmethod
    def _cluster_label(declaration: RuntimeClusterDeclaration) -> str:
        return (
            f"conductor.pushlab.dev/cluster-id={declaration.cluster_id},"
            "app.kubernetes.io/component=runtime"
        )

    @staticmethod
    def _pod_labels(declaration: RuntimeClusterDeclaration) -> dict[str, str]:
        return {
            **KubernetesRuntimeResourceDriver._labels(declaration),
            "app.kubernetes.io/component": "runtime",
        }

    @staticmethod
    def _pod_name(ordinal: int) -> str:
        return f"podium-{ordinal}"

    @staticmethod
    def _probe_name(declaration: RuntimeClusterDeclaration) -> str:
        return f"storage-check-{declaration.cluster_id.replace('-', '')[:12]}"

    @staticmethod
    def _pvc_path(declaration: RuntimeClusterDeclaration) -> str:
        return (
            f"/api/v1/namespaces/{declaration.namespace}"
            f"/persistentvolumeclaims/{declaration.claim_name}"
        )

    @staticmethod
    def _pod_path(declaration: RuntimeClusterDeclaration, ordinal: int) -> str:
        return (
            f"/api/v1/namespaces/{declaration.namespace}/pods/"
            f"{KubernetesRuntimeResourceDriver._pod_name(ordinal)}"
        )

    @staticmethod
    def _stop_confirmations_path(declaration: RuntimeClusterDeclaration) -> str:
        return (
            f"/api/v1/namespaces/{declaration.namespace}/configmaps/"
            f"{_STOP_CONFIRMATIONS_CONFIG_MAP}"
        )
