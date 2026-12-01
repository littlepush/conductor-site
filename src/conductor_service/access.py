"""Runtime coordination for device mutations and active client-token flows."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime

from aiohttp import web

CloseFlow = Callable[[], Awaitable[None]]


class ClientFlowGate:
    """Serialize client-token invalidation with frames sent for one proxy flow."""

    def __init__(self) -> None:
        self._active = True
        self._state_lock = asyncio.Lock()
        self._operation_lock = asyncio.Lock()
        self._operation: asyncio.Task[object] | None = None

    async def run(self, operation: CloseFlow) -> bool:
        """Run an operation while valid; return False after invalidation."""
        async with self._operation_lock:
            async with self._state_lock:
                if not self._active:
                    return False
                task = asyncio.current_task()
                assert task is not None
                self._operation = task
            try:
                await operation()
                return True
            except asyncio.CancelledError:
                async with self._state_lock:
                    invalidated = not self._active
                if invalidated:
                    return False
                raise
            finally:
                async with self._state_lock:
                    if self._operation is task:
                        self._operation = None

    async def invalidate(self, close: CloseFlow) -> None:
        """Prevent later operations, then close the active flow exactly once."""
        async with self._state_lock:
            if not self._active:
                return
            self._active = False
            operation = self._operation
            if operation is not None:
                operation.cancel()
        await close()


class DeviceLocks:
    """Serialize reverse-token replacement, deletion, and final tunnel registration."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}

    @asynccontextmanager
    async def hold(self, device_id: str) -> AsyncIterator[None]:
        lock = self._locks.setdefault(device_id, asyncio.Lock())
        async with lock:
            yield


@dataclass
class _ActiveFlow:
    token_hash: bytes
    pat_hash: bytes
    service_id: str
    close: CloseFlow
    expiry_task: asyncio.Task[None] | None = None


class ClientFlowRegistry:
    """Track live proxy flows so credential invalidation can stop them immediately."""

    def __init__(self) -> None:
        self._next_id = 1
        self._flows: dict[int, _ActiveFlow] = {}
        self._lock = asyncio.Lock()

    async def register(
        self,
        *,
        token_hash: bytes,
        pat_hash: bytes,
        service_id: str,
        expires_at: str,
        close: CloseFlow,
    ) -> int:
        """Register one flow and arrange its close at the absolute token expiry."""
        async with self._lock:
            flow_id = self._next_id
            self._next_id += 1
            flow = _ActiveFlow(token_hash, pat_hash, service_id, close)
            self._flows[flow_id] = flow
            flow.expiry_task = asyncio.create_task(self._expire(flow_id, expires_at))
            return flow_id

    async def unregister(self, flow_id: int) -> None:
        """Forget a completed flow and cancel its expiry timer."""
        async with self._lock:
            flow = self._flows.pop(flow_id, None)
        if flow is not None and flow.expiry_task is not asyncio.current_task():
            flow.expiry_task.cancel()

    async def disconnect_pat(self, pat_hash: bytes) -> None:
        await self._disconnect(lambda flow: flow.pat_hash == pat_hash)

    async def disconnect_service(self, service_id: str) -> None:
        await self._disconnect(lambda flow: flow.service_id == service_id)

    async def disconnect_token(self, token_hash: bytes) -> None:
        await self._disconnect(lambda flow: flow.token_hash == token_hash)

    async def close(self) -> None:
        await self._disconnect(lambda _flow: True)

    async def _expire(self, flow_id: int, expires_at: str) -> None:
        deadline = datetime.fromisoformat(expires_at.replace("Z", "+00:00"))
        delay = max(0.0, (deadline - datetime.now(UTC)).total_seconds())
        await asyncio.sleep(delay)
        await self._disconnect_ids([flow_id])

    async def _disconnect(self, predicate: Callable[[_ActiveFlow], bool]) -> None:
        async with self._lock:
            flow_ids = [flow_id for flow_id, flow in self._flows.items() if predicate(flow)]
        await self._disconnect_ids(flow_ids)

    async def _disconnect_ids(self, flow_ids: list[int]) -> None:
        async with self._lock:
            flows = [self._flows.pop(flow_id) for flow_id in flow_ids if flow_id in self._flows]
        for flow in flows:
            if flow.expiry_task is not asyncio.current_task():
                flow.expiry_task.cancel()
        if flows:
            await asyncio.gather(*(flow.close() for flow in flows), return_exceptions=True)


KEY_DEVICE_LOCKS = web.AppKey("device_locks", DeviceLocks)
KEY_CLIENT_FLOWS = web.AppKey("client_flows", ClientFlowRegistry)
