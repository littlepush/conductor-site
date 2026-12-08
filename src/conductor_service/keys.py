"""Typed application keys (aiohttp web.AppKey) for the shared objects.

The tunnels registry key lives in the proxy package (proxy.tunnel) because
its value type is defined there; keeping it here would create an import
cycle through the proxy package.
"""

from __future__ import annotations

from aiohttp import web

from conductor_service.config import Config
from conductor_service.db import Database
from conductor_service.enterprise_artifacts import EnterpriseArtifacts
from conductor_service.enterprise_delivery import EnterpriseDelivery
from conductor_service.enterprise_resources import EnterpriseResources
from conductor_service.enterprise_scheduler import EnterpriseScheduler
from conductor_service.enterprise_store import EnterpriseStore
from conductor_service.enterprise_tasks import EnterpriseTasks
from conductor_service.presence import ServicePresence
from conductor_service.ratelimit import RateLimiter
from conductor_service.store import Store

KEY_CONFIG = web.AppKey("config", Config)
KEY_STORE = web.AppKey("store", Store)
KEY_RATE_LIMITER = web.AppKey("rate_limiter", RateLimiter)
KEY_PRESENCE = web.AppKey("presence", ServicePresence)
KEY_DB = web.AppKey("database", Database)
KEY_ENTERPRISE_STORE = web.AppKey("enterprise_store", EnterpriseStore)
KEY_ENTERPRISE_ARTIFACTS = web.AppKey("enterprise_artifacts", EnterpriseArtifacts)
KEY_ENTERPRISE_SCHEDULER = web.AppKey("enterprise_scheduler", EnterpriseScheduler)
KEY_ENTERPRISE_DELIVERY = web.AppKey("enterprise_delivery", EnterpriseDelivery)
KEY_ENTERPRISE_TASKS = web.AppKey("enterprise_tasks", EnterpriseTasks)
KEY_ENTERPRISE_RESOURCES = web.AppKey("enterprise_resources", EnterpriseResources)
