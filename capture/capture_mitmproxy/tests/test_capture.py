"""The addon owns one Capture stream from readiness through shutdown."""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import grpc
import pytest
from mitmproxy.test import tflow

from capture_mitmproxy import addon
from capture_sdk.proto import common_pb2 as cp
from capture_sdk.proto import ingest_pb2 as ip
from capture_sdk.proto import ingest_pb2_grpc as ig

OPENED = ip.CaptureResponse(opened=ip.SessionHandle(session_id="s"))
CLOSED = ip.CaptureResponse(closed=ip.SessionSummary(
    session=cp.Session(id="s", status=cp.SESSION_STATUS_CLOSED)))


@pytest.fixture
def master(monkeypatch):
    options = SimpleNamespace(mode=["regular"], listen_port=8080, listen_host="",
                              ssl_insecure=False, ssl_verify_upstream_trusted_ca=None)
    master = MagicMock()
    monkeypatch.setattr(addon, "ctx", SimpleNamespace(options=options, master=master))
    return master


@pytest.mark.parametrize("disconnect", [False, True])
def test_live_stream(master, monkeypatch, caplog, disconnect):
    async def run():
        received = []
        live = asyncio.Event()
        stopped = asyncio.Event()
        master.shutdown.side_effect = stopped.set

        class Gateway(ig.IngestServiceServicer):
            async def Capture(self, requests, context):
                received.append(await anext(requests))
                yield OPENED
                async for frame in requests:
                    received.append(frame)
                    if len(received) == 9:
                        live.set()
                        if disconnect:
                            await context.abort(grpc.StatusCode.INTERNAL, "disk full")
                yield CLOSED

        server = grpc.aio.server()
        ig.add_IngestServiceServicer_to_server(Gateway(), server)
        port = server.add_insecure_port("127.0.0.1:0")
        await server.start()
        p = addon.GatewayPusher()
        p.addr = f"127.0.0.1:{port}"
        try:
            async with asyncio.timeout(3):
                monkeypatch.setattr(addon, "PUSH_TIMEOUT", 0.01)
                await p.running()
                await p.running()
                assert p.session_id == "s"
                begin = received[0].begin
                assert (begin.source, begin.shape, begin.mode) == (
                    "mitmproxy", cp.SOURCE_SHAPE_FLOWS, ip.CAPTURE_MODE_UNSPECIFIED)
                await asyncio.sleep(0.02)  # Idle longer than a write timeout.
                monkeypatch.setattr(addon, "PUSH_TIMEOUT", 1)
                http = tflow.tflow(resp=True)
                ws, tcp = tflow.twebsocketflow(), tflow.ttcpflow()
                ws.request.headers[b"user-agent"] = b"\xff"
                ws.request.data.path = b"/\xff?q=\xfe"
                ws.response.headers[b"content-type"] = b"text/\xff"
                await asyncio.gather(p.request(http), p.response(http), p.response(ws),
                                     p.websocket_message(ws), p.websocket_end(ws),
                                     p.tcp_start(tcp), p.tcp_message(tcp), p.tcp_end(tcp))
                await live.wait()
                assert [r.WhichOneof("msg") for r in received] == ["begin"] + ["batch"] * 8
                batches = [r.batch for r in received[1:]]
                assert [b.flows[0].id for b in batches[:2]] == [http.id, http.id]
                for batch in (batches[2], batches[4]):
                    parent = batch.flows[0]
                    assert (parent.user_agent, parent.path, parent.query, parent.content_type) == (
                        "�", "/�", "q=�", "text/�")
                for flow, (parent, message, end) in [(ws, batches[2:5]), (tcp, batches[5:])]:
                    assert parent.flows[0].id == message.messages[0].flow_id == flow.id
                    assert end.flows[0].id == flow.id
                    assert list(end.closed_flow_ids) == [flow.id]
                if disconnect:
                    await stopped.wait()
                    assert "disk full" in caplog.text
                await asyncio.gather(p.done(), p.done())
                await p.done()
                assert master.shutdown.call_count == int(disconnect)
                assert len(received) == (9 if disconnect else 10)
                if not disconnect:
                    assert received[-1].HasField("end")
        finally:
            await server.stop(0)
            await p.done()

    asyncio.run(run())


@pytest.fixture
def stream(monkeypatch, master):
    call = MagicMock()
    call.done.return_value = False
    call.write = AsyncMock()
    call.done_writing = AsyncMock()
    channel = MagicMock(close=AsyncMock())
    stub = MagicMock()
    stub.Capture.return_value = call
    monkeypatch.setattr(addon.grpc.aio, "insecure_channel", lambda *a, **kw: channel)
    monkeypatch.setattr(ig, "IngestServiceStub", lambda ch: stub)
    yield call
    stub.Capture.assert_called_once_with()
    channel.close.assert_awaited_once_with()


@pytest.mark.parametrize("websocket", [True, False])
def test_parent_conversion_failure_stops_before_messages(stream, master, monkeypatch, caplog, websocket):
    async def run():
        p = addon.GatewayPusher()
        stream.read = AsyncMock(return_value=OPENED)
        await p.running()
        builder = "build_flow" if websocket else "build_stream_flow"
        monkeypatch.setattr(addon, builder, MagicMock(side_effect=ValueError("invalid parent")))
        try:
            if websocket:
                flow = tflow.twebsocketflow()
                await p.response(flow)
                await p.websocket_message(flow)
                await p.websocket_end(flow)
            else:
                flow = tflow.ttcpflow()
                await p.tcp_start(flow)
                await p.tcp_message(flow)
                await p.tcp_end(flow)
        finally:
            await p.done()
        assert stream.write.await_count == 1
        assert stream.write.await_args.args[0].HasField("begin")
        stream.cancel.assert_called_once_with()
        master.shutdown.assert_called_once_with()
        assert "incomplete capture" in caplog.text and "invalid parent" in caplog.text

    asyncio.run(run())


@pytest.mark.parametrize("opened", [True, False])
def test_hooks_during_handshake(stream, master, opened):
    async def run():
        p = addon.GatewayPusher()
        waiting = asyncio.Event()
        ready = asyncio.Event()
        half_closed = asyncio.Event()

        async def read():
            if not waiting.is_set():
                waiting.set()
                await ready.wait()
                return OPENED if opened else grpc.aio.EOF
            await half_closed.wait()
            return next(replies)

        replies = iter([CLOSED, grpc.aio.EOF])
        stream.read = read
        stream.done_writing.side_effect = half_closed.set
        async with asyncio.timeout(2):
            startup = asyncio.create_task(p.running())
            await waiting.wait()
            tcp = tflow.ttcpflow()
            parent = asyncio.create_task(p.tcp_start(tcp))
            await asyncio.sleep(0)
            assert stream.write.await_count == 1
            ready.set()
            await startup
            await asyncio.gather(parent, p.tcp_message(tcp), p.tcp_end(tcp))
            await p.done()
        frames = [a.args[0] for a in stream.write.await_args_list]
        if not opened:
            assert len(frames) == 1
            master.shutdown.assert_called_once_with()
            return
        assert [f.WhichOneof("msg") for f in frames] == ["begin", "batch", "batch", "batch", "end"]
        assert frames[1].batch.flows[0].id == frames[2].batch.messages[0].flow_id == tcp.id
        assert list(frames[3].batch.closed_flow_ids) == [tcp.id]
        master.shutdown.assert_not_called()

    asyncio.run(run())


@pytest.mark.parametrize("empty", [False, True])
def test_shutdown_drains_admitted_hooks_only(stream, master, empty):
    async def run():
        p = addon.GatewayPusher()
        blocked = asyncio.Event()
        release = asyncio.Event()
        half_closed = asyncio.Event()
        replies = iter([OPENED, CLOSED, grpc.aio.EOF])

        async def read():
            if p.session_id:
                await half_closed.wait()
            return next(replies)

        async def write(frame):
            if frame.HasField("batch"):
                blocked.set()
                await release.wait()

        stream.read = read
        stream.write.side_effect = write
        stream.done_writing.side_effect = half_closed.set
        async with asyncio.timeout(2):
            await p.running()
            hooks = []
            tcp = tflow.ttcpflow()
            if not empty:
                hooks = [asyncio.create_task(hook(tcp)) for hook in
                         (p.tcp_start, p.tcp_message, p.tcp_end)]
                await blocked.wait()
                assert stream.write.await_count == 2
            closing = asyncio.create_task(p.done())
            await asyncio.sleep(0)  # Let done close admission before a teardown hook.
            await p.tcp_start(tflow.ttcpflow())
            release.set()
            await asyncio.gather(*hooks, closing, p.done())
        frames = [args.args[0] for args in stream.write.await_args_list]
        assert [f.WhichOneof("msg") for f in frames] == ["begin"] + ["batch"] * len(hooks) + ["end"]
        if not empty:
            assert frames[1].batch.flows[0].id == tcp.id
            assert frames[2].batch.messages[0].flow_id == tcp.id
            assert list(frames[3].batch.closed_flow_ids) == [tcp.id]
        stream.done_writing.assert_awaited_once_with()
        master.shutdown.assert_not_called()

    asyncio.run(run())


@pytest.mark.parametrize("stage", ["opened", "write", "timeout", "writer_cancel", "waiter_cancel",
                                    "drain", "half_close", "closed", "wrong_id", "early"])
def test_terminal_failure_never_replays(stream, master, monkeypatch, caplog, capsys, stage):
    async def run():
        p = addon.GatewayPusher()
        blocking = asyncio.Event()
        writing = asyncio.Event()
        half_closed = asyncio.Event()
        stopped = asyncio.Event()
        master.shutdown.side_effect = stopped.set
        stream.cancel.side_effect = blocking.set
        monkeypatch.setattr(addon, "SHUTDOWN_TIMEOUT", 0.05)

        async def read():
            if p.session_id is None:
                return grpc.aio.EOF if stage == "opened" else OPENED
            if stage == "early":
                return CLOSED
            await half_closed.wait()
            if stage == "wrong_id":
                return ip.CaptureResponse(closed=ip.SessionSummary(session=cp.Session(id="other")))
            await blocking.wait()
            return grpc.aio.EOF

        async def write(frame):
            if frame.HasField("batch"):
                writing.set()
                await blocking.wait()
                if stage == "write":
                    raise RuntimeError("write failed")

        async def half_close():
            if stage == "half_close":
                await blocking.wait()
            half_closed.set()

        stream.read = read
        stream.write.side_effect = write
        stream.done_writing.side_effect = half_close
        async with asyncio.timeout(2):
            await p.running()
            tasks = []
            if stage == "timeout":
                monkeypatch.setattr(addon, "PUSH_TIMEOUT", 0.01)
            if stage in {"write", "timeout", "writer_cancel", "waiter_cancel", "drain"}:
                tasks = [asyncio.create_task(p.tcp_start(tflow.ttcpflow())) for _ in range(4)]
                await writing.wait()
                if stage == "write":
                    blocking.set()
                elif stage.endswith("cancel"):
                    victim = tasks[0 if stage == "writer_cancel" else 1]
                    victim.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await victim
                if stage != "drain":
                    await stopped.wait()
            elif stage == "early":
                await stopped.wait()
            await asyncio.gather(p.done(), p.done())
            await asyncio.gather(*tasks, return_exceptions=True)
            await p.running()
            await p.tcp_start(tflow.ttcpflow())
            await p.done()
        assert p.session_id == (None if stage == "opened" else "s")
        assert ("SESSION s" in capsys.readouterr().out) == (stage != "opened")
        master.shutdown.assert_called_once_with()
        stream.cancel.assert_called_once_with()
        assert "incomplete capture" in caplog.text
        frames = [args.args[0].WhichOneof("msg") for args in stream.write.await_args_list]
        if tasks:
            assert frames == ["begin", "batch"]
        elif stage in {"opened", "early"}:
            assert frames == ["begin"]
        else:
            assert frames == ["begin", "end"]
            stream.done_writing.assert_awaited_once_with()
        assert not (asyncio.all_tasks() - {asyncio.current_task()})

    asyncio.run(run())
