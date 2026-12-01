"""MCP progress notifications and cooperative cancellation (``ToolContext.call``).

Covered on both protocol eras (``mode="auto"`` negotiates 2026-07-28, ``mode="legacy"`` runs the
``initialize`` handshake), in-process and over real streamable HTTP.
"""

from __future__ import annotations

import threading

import pytest

pytest.importorskip("mcp")

import anyio  # noqa: E402
from mcp import Client  # noqa: E402

from friTap.agent_api.adapters import mcp_server  # noqa: E402
from friTap.agent_api.context import (  # noqa: E402
    CallCancelled,
    CallControl,
    ToolContext,
)
from friTap.agent_api.registry import Registry, ToolSpec  # noqa: E402
from friTap.agent_api.schema import object_schema  # noqa: E402

WAIT_S = 5.0


def _steps(params, ctx):
    """Reports 1..3 of 3 (plus a duplicate that must be dropped) and returns."""
    for done in (1, 2, 2, 3):
        ctx.report_progress(done, 3, f"step {done}")
    return {"done": 3}


class _Blocker:
    """A slow tool that waits for cancellation and records what its worker saw."""

    def __init__(self) -> None:
        self.started = threading.Event()
        self.observed_cancel = threading.Event()

    def __call__(self, params, ctx):
        self.started.set()
        if ctx.call.wait(WAIT_S):
            self.observed_cancel.set()
            ctx.call.raise_if_cancelled()
        return {"finished": True}


def _registry(blocker: _Blocker | None = None) -> Registry:
    reg = Registry()
    reg.register(ToolSpec("steps", "Reports progress.", object_schema({}), _steps, "read"))
    reg.register(ToolSpec("block", "Blocks until cancelled.", object_schema({}),
                          blocker or _Blocker(), "read"))
    return reg


ERAS = ["auto", "legacy"]


def _run(registry: Registry, fn, mode="auto"):
    async def main():
        server = mcp_server.build_server(registry, ToolContext())
        async with Client(server, mode=mode) as client:
            return await fn(client)

    return anyio.run(main)


def _run_http(registry: Registry, fn, mode="auto"):
    """Like :func:`_run`, over real streamable HTTP (uvicorn thread, token auth)."""
    import httpx2
    from mcp.client.streamable_http import streamable_http_client

    from tests.unit.agent_api.test_mcp_adapter import TOKEN, _serve_http_in_thread

    url, stop = _serve_http_in_thread(registry, ToolContext())

    async def main():
        headers = {"Authorization": f"Bearer {TOKEN}"}
        async with httpx2.AsyncClient(headers=headers, timeout=httpx2.Timeout(30, read=60)) as http:
            async with Client(streamable_http_client(url, http_client=http), mode=mode) as client:
                return await fn(client)

    try:
        return anyio.run(main)
    finally:
        stop()


class TestCallControl:
    def test_default_context_is_a_no_op(self):
        ctx = ToolContext()
        ctx.report_progress(1, 2, "ignored")
        assert ctx.cancelled is False

    def test_progress_is_monotonic(self):
        seen = []
        call = CallControl(progress=lambda *report: seen.append(report))
        for done in (1, 1, 0.5, 2):
            call.report_progress(done, 2, None)
        assert seen == [(1, 2, None), (2, 2, None)]

    def test_cancel_stops_progress_and_raises(self):
        seen = []
        call = CallControl(progress=lambda *report: seen.append(report))
        call.cancel()
        call.report_progress(1)
        assert seen == [] and call.cancelled and call.wait(10)
        with pytest.raises(CallCancelled) as info:
            call.raise_if_cancelled()
        assert info.value.to_dict()["error_type"] == "cancelled"

    def test_contexts_with_different_calls_compare_equal(self):
        assert ToolContext(root=".") == ToolContext(root=".", call=CallControl())


def _progress_call(seen):
    async def on_progress(progress, total, message):
        seen.append((progress, total, message))

    async def call(client):
        result = await client.call_tool("steps", {}, progress_callback=on_progress)
        # Over a real transport each notification is delivered beside the response: let them land.
        with anyio.move_on_after(WAIT_S):
            while len(seen) < 3:
                await anyio.sleep(0.01)
        return result

    return call


EXPECTED_PROGRESS = [(1, 3, "step 1"), (2, 3, "step 2"), (3, 3, "step 3")]


class TestProgressNotifications:
    @pytest.mark.parametrize("mode", ERAS)
    def test_progress_arrives_in_order(self, mode):
        seen = []
        result = _run(_registry(), _progress_call(seen), mode)
        assert result.is_error is False and result.structured_content == {"done": 3}
        assert seen == EXPECTED_PROGRESS

    @pytest.mark.parametrize("mode", ERAS)
    def test_no_progress_token_sends_nothing(self, mode):
        async def call(client):
            return await client.call_tool("steps", {})

        assert _run(_registry(), call, mode).is_error is False

    @pytest.mark.parametrize("mode", ERAS)
    def test_progress_over_http(self, mode):
        seen = []
        result = _run_http(_registry(), _progress_call(seen), mode)
        assert result.structured_content == {"done": 3}
        assert seen == EXPECTED_PROGRESS


def _cancel_after_start(blocker: _Blocker):
    """Start ``block``, then abandon the call once its worker runs (the SDK client sends the cancel)."""
    async def call(client):
        async with anyio.create_task_group() as tg:
            tg.start_soon(client.call_tool, "block", {})
            await anyio.to_thread.run_sync(blocker.started.wait, WAIT_S)
            tg.cancel_scope.cancel()
        return await anyio.to_thread.run_sync(blocker.observed_cancel.wait, WAIT_S)

    return call


class TestCancellation:
    """SDK 2.x answers a cancelled request with nothing; what matters is that the worker sees it."""

    @pytest.mark.parametrize("mode", ERAS)
    def test_cancelled_call_sets_the_workers_event(self, mode):
        blocker = _Blocker()
        assert _run(_registry(blocker), _cancel_after_start(blocker), mode)
        assert blocker.observed_cancel.is_set()

    @pytest.mark.parametrize("mode", ERAS)
    def test_cancel_over_http_reaches_the_worker(self, mode):
        """Modern HTTP cancels by closing the response stream; legacy sends notifications/cancelled."""
        blocker = _Blocker()
        assert _run_http(_registry(blocker), _cancel_after_start(blocker), mode)


class TestRunInWorker:
    def test_cancelled_scope_sets_flag_without_waiting_for_the_thread(self):
        call = CallControl()
        release = threading.Event()

        async def main():
            with anyio.move_on_after(0.05):
                await mcp_server.run_in_worker(lambda: release.wait(WAIT_S), call)

        anyio.run(main)
        assert call.cancelled
        release.set()

    def test_result_passes_through(self):
        call = CallControl()

        async def main():
            return await mcp_server.run_in_worker(lambda: 42, call)

        assert anyio.run(main) == 42 and not call.cancelled
