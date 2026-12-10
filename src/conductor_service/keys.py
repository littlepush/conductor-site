"""Typed application keys (aiohttp web.AppKey) for the shared objects.

The tunnels registry key lives in the proxy package (proxy.tunnel) because
its value type is defined there; keeping it here would create an import
cycle through the proxy package.
"""

from __future__ import annotations

from aiohttp import web

from conductor_service.config import Config
from conductor_service.db import Database
from conductor_service.presence import ServicePresence
from conductor_service.ratelimit import RateLimiter
from conductor_service.store import Store
from conductor_service.team_artifacts import TeamArtifacts
from conductor_service.team_delivery import TeamDelivery
from conductor_service.team_resources import TeamResources
from conductor_service.team_scheduler import TeamScheduler
from conductor_service.team_store import TeamStore
from conductor_service.team_tasks import TeamTasks

KEY_CONFIG = web.AppKey("config", Config)
KEY_STORE = web.AppKey("store", Store)
KEY_RATE_LIMITER = web.AppKey("rate_limiter", RateLimiter)
KEY_PRESENCE = web.AppKey("presence", ServicePresence)
KEY_DB = web.AppKey("database", Database)
KEY_TEAM_STORE = web.AppKey("team_store", TeamStore)
KEY_TEAM_ARTIFACTS = web.AppKey("team_artifacts", TeamArtifacts)
KEY_TEAM_SCHEDULER = web.AppKey("team_scheduler", TeamScheduler)
KEY_TEAM_DELIVERY = web.AppKey("team_delivery", TeamDelivery)
KEY_TEAM_TASKS = web.AppKey("team_tasks", TeamTasks)
KEY_TEAM_RESOURCES = web.AppKey("team_resources", TeamResources)
