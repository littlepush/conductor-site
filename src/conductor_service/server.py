"""Assemble and run the aiohttp application.

The persistence context connects to PostgreSQL and initializes or verifies
schema version 4 before the listener opens. The request middlewares preserve
the documented JSON error, proxy path, and browser Origin behavior.

Usage examples:
    app = create_app(load_config())
    await serve(load_config())
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import suppress

from aiohttp import web

from conductor_service.access import (
    KEY_CLIENT_FLOWS,
    KEY_DEVICE_LOCKS,
    ClientFlowRegistry,
    DeviceLocks,
)
from conductor_service.api import register_api_routes
from conductor_service.config import Config, same_origin
from conductor_service.db import Database
from conductor_service.enterprise_artifacts import EnterpriseArtifacts, RegistryAdapter
from conductor_service.enterprise_delivery import (
    EnterpriseDelivery,
    ManagedInstanceConnection,
    ManagedInstanceResolver,
    ManagedPodiumClient,
)
from conductor_service.enterprise_resources import EnterpriseResources, RuntimeResourceDriver
from conductor_service.enterprise_scheduler import EnterpriseScheduler
from conductor_service.enterprise_security import EndpointCipher
from conductor_service.enterprise_store import EnterpriseStore
from conductor_service.enterprise_tasks import EnterpriseTasks
from conductor_service.errors import error_code_for_status, error_response
from conductor_service.keys import (
    KEY_CONFIG,
    KEY_DB,
    KEY_ENTERPRISE_ARTIFACTS,
    KEY_ENTERPRISE_DELIVERY,
    KEY_ENTERPRISE_RESOURCES,
    KEY_ENTERPRISE_SCHEDULER,
    KEY_ENTERPRISE_STORE,
    KEY_ENTERPRISE_TASKS,
    KEY_PRESENCE,
    KEY_RATE_LIMITER,
    KEY_STORE,
)
from conductor_service.kubernetes_runtime import KubernetesRuntimeResourceDriver
from conductor_service.presence import ServicePresence
from conductor_service.proxy import register_proxy_routes
from conductor_service.proxy.protocol import raw_path_problem
from conductor_service.proxy.tunnel import KEY_TUNNELS
from conductor_service.ratelimit import RateLimiter
from conductor_service.site_pages import register_site_routes
from conductor_service.store import Store

logger = logging.getLogger(__name__)

_API_SCOPE = "/api/conductor/"
_ENTERPRISE_API_SCOPE = "/api/conductor/enterprise/v1/"
_SERVICE_PREFIX = "/p/"
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "DELETE", "PATCH"})
_KEY_START_ENTERPRISE_SCHEDULER = web.AppKey("start_enterprise_scheduler", bool)
_KEY_MANAGED_INSTANCE_RESOLVER = web.AppKey(
    "managed_instance_resolver", ManagedInstanceResolver | None
)
_KEY_RUNTIME_RESOURCE_DRIVER = web.AppKey("runtime_resource_driver", RuntimeResourceDriver | None)
_KEY_REGISTRY_ADAPTER = web.AppKey("registry_adapter", RegistryAdapter | None)


@web.middleware
async def error_shape_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Render every error in the uniform JSON response shape."""
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        if exc.status < 400:
            raise
        response = error_response(
            exc.status, error_code_for_status(exc.status), exc.reason or "request failed"
        )
    except asyncio.CancelledError:
        raise
    except Exception:
        logger.exception(
            "unhandled error while serving %s %s",
            request.method,
            redact_path_for_logs(request.path),
        )
        response = error_response(500, "internal_error", "internal server error")
    if request.path.startswith(_ENTERPRISE_API_SCOPE):
        response.headers["Cache-Control"] = "no-store"
    return response


def redact_path_for_logs(path: str) -> str:
    """Remove query strings and device confirmation codes from a request path."""
    path = path.split("?", 1)[0]
    prefix = f"{_API_SCOPE}device-codes/"
    if path.startswith(prefix) and len(path) > len(prefix):
        return f"{prefix}{{redacted}}"
    return path


@web.middleware
async def proxy_path_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Reject proxied targets containing ambiguous or unsafe path forms."""
    if request.path.startswith(_SERVICE_PREFIX):
        problem = raw_path_problem(request.raw_path)
        if problem is not None:
            return error_response(400, "bad_request", f"malformed request path: {problem}")
    return await handler(request)


@web.middleware
async def browser_origin_middleware(request: web.Request, handler) -> web.StreamResponse:
    """Reject state-changing cookie requests that do not come from this site."""
    if (
        request.method in _STATE_CHANGING_METHODS
        and (request.path.startswith(_API_SCOPE) or request.path.startswith(_SERVICE_PREFIX))
        and request.headers.get("Cookie")
    ):
        origin = request.headers.get("Origin")
        if origin is None or not same_origin(origin, request.app[KEY_CONFIG].public_url):
            return error_response(
                403,
                "forbidden",
                "browser requests that change data must come from the conductor site",
            )
    return await handler(request)


async def _persistence(app: web.Application) -> AsyncIterator[None]:
    """Connect PostgreSQL, initialize storage objects, and close the pool at shutdown."""
    database = Database(app[KEY_CONFIG].database_url)
    await database.connect()
    try:
        await database.init_schema()
    except BaseException:
        await database.close()
        raise
    app[KEY_DB] = database
    store = Store(database)
    app[KEY_STORE] = store
    endpoint_encryption = app[KEY_CONFIG].endpoint_encryption
    endpoint_cipher = EndpointCipher(endpoint_encryption) if endpoint_encryption else None
    app[KEY_ENTERPRISE_STORE] = EnterpriseStore(database, endpoint_cipher)
    enterprise_scheduler = EnterpriseScheduler(database)
    app[KEY_ENTERPRISE_SCHEDULER] = enterprise_scheduler
    managed_client = ManagedPodiumClient()
    configured_resolver = app[_KEY_MANAGED_INSTANCE_RESOLVER]
    runtime_config = app[KEY_CONFIG].enterprise_runtime
    resource_driver = app[_KEY_RUNTIME_RESOURCE_DRIVER]
    if runtime_config is not None and resource_driver is None:
        default_driver = KubernetesRuntimeResourceDriver(
            app[KEY_CONFIG].database_url,
            registry_adapter=app[_KEY_REGISTRY_ADAPTER],
            runtime_config=runtime_config,
        )
        resource_driver = default_driver
        configured_resolver = configured_resolver or default_driver.resolve_managed_instance

    async def unavailable_resolver(
        _enterprise_id: str, _instance_id: str
    ) -> ManagedInstanceConnection | None:
        return None

    resolver = configured_resolver or unavailable_resolver
    enterprise_delivery = EnterpriseDelivery(
        database,
        app[KEY_ENTERPRISE_STORE],
        enterprise_scheduler,
        managed_client,
        resolver,
    )
    app[KEY_ENTERPRISE_DELIVERY] = enterprise_delivery
    app[KEY_ENTERPRISE_TASKS] = EnterpriseTasks(
        database,
        app[KEY_ENTERPRISE_STORE],
        enterprise_scheduler,
        enterprise_delivery,
        app[KEY_CONFIG].enterprise_max_queued_tasks,
    )
    enterprise_resources = None
    enterprise_artifacts = None
    if runtime_config is not None:
        assert resource_driver is not None
        enterprise_resources = EnterpriseResources(
            database, enterprise_scheduler, runtime_config, resource_driver
        )
        app[KEY_ENTERPRISE_RESOURCES] = enterprise_resources
        enterprise_artifacts = EnterpriseArtifacts(
            database,
            runtime_config,
            app[_KEY_REGISTRY_ADAPTER],
            resource_driver,
        )
        await enterprise_artifacts.initialize()
        app[KEY_ENTERPRISE_ARTIFACTS] = enterprise_artifacts
    app[KEY_RATE_LIMITER] = RateLimiter(store)
    scheduler_task = None
    delivery_task = None
    resources_task = None
    if app[_KEY_START_ENTERPRISE_SCHEDULER]:
        scheduler_task = asyncio.create_task(
            enterprise_scheduler.run(), name="enterprise-task-scheduler"
        )
        if configured_resolver is not None:
            delivery_task = asyncio.create_task(
                enterprise_delivery.run(), name="enterprise-task-delivery"
            )
        if enterprise_resources is not None:
            resources_task = asyncio.create_task(
                enterprise_resources.run(), name="enterprise-runtime-resources"
            )
    try:
        yield
    finally:
        if scheduler_task is not None:
            scheduler_task.cancel()
            with suppress(asyncio.CancelledError):
                await scheduler_task
        if delivery_task is not None:
            delivery_task.cancel()
            with suppress(asyncio.CancelledError):
                await delivery_task
        if resources_task is not None:
            resources_task.cancel()
            with suppress(asyncio.CancelledError):
                await resources_task
        if enterprise_resources is not None:
            await enterprise_resources.close()
        if enterprise_artifacts is not None:
            await enterprise_artifacts.close()
        await managed_client.close()
        await app[KEY_CLIENT_FLOWS].close()
        await database.close()


def create_app(
    config: Config,
    presence: ServicePresence | None = None,
    *,
    start_enterprise_scheduler: bool = True,
    resolve_managed_instance: ManagedInstanceResolver | None = None,
    runtime_resource_driver: RuntimeResourceDriver | None = None,
    registry_adapter: RegistryAdapter | None = None,
) -> web.Application:
    """Assemble the aiohttp application route table, middleware, and lifecycle."""
    app = web.Application(
        middlewares=[
            error_shape_middleware,
            proxy_path_middleware,
            browser_origin_middleware,
        ]
    )
    app[KEY_CONFIG] = config
    app[_KEY_START_ENTERPRISE_SCHEDULER] = start_enterprise_scheduler
    app[_KEY_MANAGED_INSTANCE_RESOLVER] = resolve_managed_instance
    app[_KEY_RUNTIME_RESOURCE_DRIVER] = runtime_resource_driver
    app[_KEY_REGISTRY_ADAPTER] = registry_adapter
    app[KEY_PRESENCE] = presence if presence is not None else ServicePresence()
    app[KEY_TUNNELS] = {}
    app[KEY_DEVICE_LOCKS] = DeviceLocks()
    app[KEY_CLIENT_FLOWS] = ClientFlowRegistry()
    app.cleanup_ctx.append(_persistence)
    register_api_routes(app)
    register_proxy_routes(app)
    register_site_routes(app)
    return app


async def serve(
    config: Config,
    presence: ServicePresence | None = None,
    *,
    ready: asyncio.Event | None = None,
    resolve_managed_instance: ManagedInstanceResolver | None = None,
    runtime_resource_driver: RuntimeResourceDriver | None = None,
    registry_adapter: RegistryAdapter | None = None,
) -> None:
    """Run the service until cancelled and set ``ready`` after the listener opens."""
    runner = web.AppRunner(
        create_app(
            config,
            presence,
            resolve_managed_instance=resolve_managed_instance,
            runtime_resource_driver=runtime_resource_driver,
            registry_adapter=registry_adapter,
        ),
        access_log=None,
    )
    await runner.setup()
    try:
        site = web.TCPSite(runner, host=config.host, port=config.port)
        await site.start()
        address = runner.addresses[0]
        logger.info(
            "conductor service listening on %s:%s (public url %s)",
            address[0],
            address[1],
            config.public_url,
        )
    except BaseException:
        await runner.cleanup()
        raise
    if ready is not None:
        ready.set()
    try:
        await asyncio.Event().wait()
    finally:
        await runner.cleanup()
