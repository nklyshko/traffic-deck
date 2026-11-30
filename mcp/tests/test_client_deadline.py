"""A gateway that accepts a call and never answers must fail the tool call, not hang the
agent: unary calls without their own deadline get a default one."""
from __future__ import annotations

import asyncio

import grpc
import pytest

from traffic_mcp import client as client_mod
from traffic_mcp.client import GatewayClient
from traffic.v1 import viewer_pb2_grpc


class _WedgedViewer(viewer_pb2_grpc.ViewerServiceServicer):
    async def ListSessions(self, request, context):
        await asyncio.sleep(3600)  # accepted, never answered


def test_a_wedged_gateway_times_out_instead_of_hanging(monkeypatch):
    monkeypatch.setattr(client_mod, "DEFAULT_UNARY_TIMEOUT", 0.3)

    async def run():
        server = grpc.aio.server()
        viewer_pb2_grpc.add_ViewerServiceServicer_to_server(_WedgedViewer(), server)
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        c = GatewayClient(f"127.0.0.1:{port}")
        try:
            with pytest.raises(grpc.aio.AioRpcError) as err:
                await asyncio.wait_for(c.list_sessions(), timeout=10)
            assert err.value.code() == grpc.StatusCode.DEADLINE_EXCEEDED
        finally:
            await c.close()
            await server.stop(0)

    asyncio.run(run())


def test_decoder_management_round_trip():
    from traffic.v1 import control_pb2_grpc, decoder_pb2 as dp

    class Control(control_pb2_grpc.ControlServiceServicer):
        def __init__(self):
            self.requests = []

        async def ListDecoders(self, request, context):
            return dp.DecoderList(runtime_id="runtime-a", running=True)

        async def ReloadDecoders(self, request, context):
            self.requests.append(request)
            if request.runtime_id == "wrong":
                await context.abort(grpc.StatusCode.FAILED_PRECONDITION, "runtime mismatch")
            return dp.DecoderList(runtime_id="runtime-a", generation="new", status="needs sync")

    async def run():
        server = grpc.aio.server()
        control = Control()
        control_pb2_grpc.add_ControlServiceServicer_to_server(control, server)
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        c = GatewayClient(f"127.0.0.1:{port}")
        try:
            assert (await c.list_decoders()).running
            assert (await c.reload_decoders()).generation == "new"
            assert not control.requests[-1].restart
            assert not control.requests[-1].activate
            await c.reload_decoders(restart=True, runtime_id="runtime-a", activate=True)
            assert control.requests[-1] == dp.ReloadDecodersRequest(
                restart=True, runtime_id="runtime-a", activate=True)
            with pytest.raises(grpc.aio.AioRpcError) as err:
                await c.reload_decoders(runtime_id="wrong")
            assert err.value.code() == grpc.StatusCode.FAILED_PRECONDITION
        finally:
            await c.close()
            await server.stop(0)

    asyncio.run(run())
