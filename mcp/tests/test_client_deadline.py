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
            return dp.DecoderList(version="0.4.0+gaaa", running=True)

        async def ReloadDecoders(self, request, context):
            self.requests.append(request)
            if request.version == "wrong":
                await context.abort(grpc.StatusCode.FAILED_PRECONDITION, "version mismatch")
            return dp.DecoderList(version="0.4.0+gaaa", status="needs sync")

    async def run():
        server = grpc.aio.server()
        control = Control()
        control_pb2_grpc.add_ControlServiceServicer_to_server(control, server)
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        c = GatewayClient(f"127.0.0.1:{port}")
        try:
            assert (await c.list_decoders()).running
            assert (await c.reload_decoders()).status == "needs sync"
            assert not control.requests[-1].restart
            assert not control.requests[-1].activate
            await c.reload_decoders(restart=True, version="0.4.0+gaaa", activate=True)
            assert control.requests[-1] == dp.ReloadDecodersRequest(
                restart=True, version="0.4.0+gaaa", activate=True)
            with pytest.raises(grpc.aio.AioRpcError) as err:
                await c.reload_decoders(version="wrong")
            assert err.value.code() == grpc.StatusCode.FAILED_PRECONDITION
        finally:
            await c.close()
            await server.stop(0)

    asyncio.run(run())


# Keep test fixtures local to this independent uv package rather than coupling across projects.
def test_decoder_management_receives_max_sized_registry():
    from traffic.v1 import control_pb2_grpc, decoder_pb2 as dp

    prefix = b"a" * (64 << 10)
    descriptors = [
        dp.DecoderDescriptor(
            name=f"big_{i:02d}",
            transport=dp.DECODER_TRANSPORT_TCP,
            match=[dp.DecoderMatchRules(prefix=[dp.DecoderPrefix(magic=prefix)] * 3)],
        )
        for i in range(10)
    ]
    payload = dp.DecoderList(api_version=1, running=True, status="running", decoders=descriptors)
    assert (1 << 20) < payload.ByteSize() < (2 << 20)

    class Control(control_pb2_grpc.ControlServiceServicer):
        async def ListDecoders(self, request, context):
            return payload

        async def ReloadDecoders(self, request, context):
            return payload

    async def run():
        server = grpc.aio.server()
        control_pb2_grpc.add_ControlServiceServicer_to_server(Control(), server)
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        c = GatewayClient(f"127.0.0.1:{port}")
        try:
            assert len((await c.list_decoders()).decoders) == len(descriptors)
            assert len((await c.reload_decoders()).decoders) == len(descriptors)
        finally:
            await c.close()
            await server.stop(0)

    asyncio.run(run())


def test_client_receives_messages_above_4mib_default():
    from traffic.v1 import common_pb2

    body = b"x" * (5 << 20)

    class LargeViewer(viewer_pb2_grpc.ViewerServiceServicer):
        async def GetFlow(self, request, context):
            return common_pb2.Flow(
                id=request.flow_id,
                response_body=common_pb2.Body(size=len(body), inline=body),
            )

    async def run():
        server = grpc.aio.server(options=[("grpc.max_send_message_length", client_mod.MAX_GATEWAY_RESPONSE_BYTES)])
        viewer_pb2_grpc.add_ViewerServiceServicer_to_server(LargeViewer(), server)
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        c = GatewayClient(f"127.0.0.1:{port}")
        try:
            flow = await c.get_flow("s1", "f1")
            assert len(flow.response_body.inline) == len(body)
        finally:
            await c.close()
            await server.stop(0)

    asyncio.run(run())
