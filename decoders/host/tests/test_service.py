from concurrent.futures import ThreadPoolExecutor
from queue import Queue
import threading
import time

import grpc
import pytest

from traffic.v1 import decoder_pb2 as pb, decoder_pb2_grpc as rpc
from trafficdeck_decoder_sdk import Decoder, MatchRules, Message, Transport
from trafficdeck_decoders.discovery import Registry
from trafficdeck_decoders.host import GRPC_OPTIONS, bind_address, create_server
from trafficdeck_decoders.service import DecoderService, conn_from_proto


class Echo(Decoder):
    name = "echo"
    transports = (Transport.TCP, Transport.WS)
    match_rules = (MatchRules(host=["example.com"], needs_rpc=True),)
    ws_frames = ("binary", "text")

    def match(self, conn):
        if conn.path == "raise":
            raise ValueError("match failed")
        return conn.first_client_bytes == b"yes"

    def new_session(self, conn):
        if conn.path == "raise":
            raise ValueError("open failed")
        return self

    def feed(self, chunk):
        if chunk.data == b"raise":
            raise ValueError("feed failed")
        if chunk.data == b"invalid":
            return ["bad output"]
        if not chunk.data:
            return []
        return [Message(chunk.from_client, chunk.data, "text/plain", chunk.ts_unix_micros, {"test": "value"})]


class ClosingEcho(Echo):
    def __init__(self):
        self.closed = Queue()

    def new_session(self, conn):
        decoder = self

        class Session(Echo):
            def close(self):
                decoder.closed.put(conn.path)
                if conn.path == "close-error":
                    raise ValueError("close failed")

        return Session()


@pytest.fixture
def grpc_host(tmp_path):
    host = DecoderService(Registry(tmp_path, builtins=[ClosingEcho], entry_points=lambda: []), max_sessions=2)
    server, port = create_server(host, "127.0.0.1:0")
    server.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{port}", options=(
        ("grpc.max_receive_message_length", 16 << 20),
    ))
    try:
        yield host, rpc.DecoderServiceStub(channel)
    finally:
        channel.close()
        server.stop(0).wait()


def test_explicit_close_releases_session_once_over_grpc(grpc_host):
    host, stub = grpc_host
    responses = list(stub.Decode(iter([
        opened("a", path="a"), opened("b", path="b"), close("a", 1),
        chunk("b", 1, b"ok"), close("b", 2), close("a", 2),
    ]), timeout=10))
    assert not any(response.error for response in responses[:5])
    assert responses[3].messages[0].payload == b"ok"
    assert responses[5].error == "ValueError: connection is not open"
    closed = host.registry.decoders["echo"].decoder.closed
    assert [closed.get_nowait(), closed.get_nowait()] == ["a", "b"]
    assert closed.empty()


def service(tmp_path, **kwargs):
    return DecoderService(Registry(tmp_path, builtins=[Echo], entry_points=lambda: []), **kwargs)


def opened(conn_id, **kwargs):
    return pb.DecodeRequest(open=pb.DecoderOpen(conn_id=conn_id, decoder="echo", conn=pb.DecoderConnMeta(**kwargs)))


def chunk(conn_id, seq, data=b"", **kwargs):
    return pb.DecodeRequest(chunk=pb.DecoderChunk(conn_id=conn_id, seq=seq, data=data, **kwargs))


def close(conn_id, seq):
    return pb.DecodeRequest(close=pb.DecoderClose(conn_id=conn_id, seq=seq))


@pytest.mark.parametrize(("bad", "error"), [
    (close("a", 1), "ValueError: close failed"),
    (chunk("a", 1, b"raise"), "ValueError: feed failed"),
    (chunk("a", 1, b"invalid"), "ValueError: feed must return list[Message]"),
    (chunk("a", 2), "ValueError: connection sequence is not consecutive"),
    (opened("a"), "ValueError: connection is already open"),
    (chunk("a", 1, b"bad", ws_frame="binary"), "ValueError: TCP chunk must not specify a WebSocket frame kind"),
])
def test_connection_failure_releases_once_despite_close_error_over_grpc(grpc_host, bad, error):
    host, stub = grpc_host
    responses = list(stub.Decode(iter([
        opened("a", path="close-error"), opened("b", path="b"), bad,
        chunk("b", 1, b"ok"), chunk("a", 2), close("b", 2),
    ]), timeout=10))
    assert responses[2].error == error
    assert not responses[2].messages
    assert responses[3].messages[0].payload == b"ok"
    assert responses[4].error == "ValueError: connection is not open"
    assert not responses[5].error
    closed = host.registry.decoders["echo"].decoder.closed
    assert [closed.get_nowait(), closed.get_nowait()] == ["close-error", "b"]
    assert closed.empty()


@pytest.mark.parametrize("cancel", [False, True], ids=["eof", "cancel"])
def test_stream_teardown_releases_all_sessions_despite_close_error_over_grpc(grpc_host, cancel):
    host, stub = grpc_host
    requests = Queue()

    def iterator():
        while (request := requests.get()) is not None:
            yield request

    responses = stub.Decode(iterator(), timeout=10)
    try:
        requests.put(opened("a", path="close-error"))
        requests.put(opened("b", path="b"))
        assert not next(responses).error
        assert not next(responses).error
        if cancel:
            responses.cancel()
        requests.put(None)
        if cancel:
            with pytest.raises(grpc.RpcError):
                next(responses)
        else:
            assert list(responses) == []
        closed = host.registry.decoders["echo"].decoder.closed
        assert [closed.get(timeout=2), closed.get(timeout=2)] == ["close-error", "b"]
        assert closed.empty()
        reopened = list(stub.Decode(iter([
            opened("c", path="c"), opened("d", path="d"), close("c", 1), close("d", 1),
        ]), timeout=10))
        assert not any(response.error for response in reopened)
        assert [closed.get_nowait(), closed.get_nowait()] == ["c", "d"]
        assert closed.empty()
    finally:
        responses.cancel()
        requests.put(None)


@pytest.mark.parametrize("output", ["payload", "batch", "fields", "envelope"])
def test_oversized_output_is_connection_scoped_over_grpc(grpc_host, output):
    host, stub = grpc_host
    decoder = host.registry.decoders["echo"].decoder
    original_new_session = decoder.new_session

    def new_session(conn):
        session = original_new_session(conn)
        if conn.path == "large":
            def feed(chunk):
                if output == "batch":
                    return [Message(True, b"x" * (1 << 20)) for _ in range(17)]
                if output == "fields":
                    return [Message(True, b"", fields={"field": "x" * (17 << 20)})]
                if output == "envelope":
                    return [Message(True, b"x" * ((16 << 20) - 512))]
                return [Message(True, b"x" * (17 << 20))]
            session.feed = feed
        return session

    decoder.new_session = new_session
    conn_id = "a" * 1024 if output == "envelope" else "a"
    responses = list(stub.Decode(iter([
        opened(conn_id, path="large"), opened("b", path="b"),
        chunk(conn_id, 1, b"expand"), chunk("b", 1, b"ok"), close("b", 2),
    ]), timeout=10))
    assert responses[2].error == "ValueError: decoder response exceeds 16 MiB"
    assert not responses[2].messages
    assert responses[3].messages[0].payload == b"ok"
    assert not responses[4].error
    assert [decoder.closed.get_nowait(), decoder.closed.get_nowait()] == ["large", "b"]


def test_multiplex_ack_and_conversion(tmp_path):
    host = service(tmp_path)
    responses = list(host.Decode(iter([opened("a"), opened("b"), chunk("a", 1),
        chunk("b", 1, b"hello", from_client=True, ts_unix_micros=42), close("a", 2), close("b", 2)]), None))
    assert [(r.conn_id, r.seq) for r in responses] == [("a", 0), ("b", 0), ("a", 1), ("b", 1), ("a", 2), ("b", 2)]
    assert not any(r.error for r in responses)
    assert not responses[2].messages
    msg = responses[3].messages[0]
    assert msg.payload == b"hello" and msg.from_client and msg.ts_unix_micros == 42
    assert dict(msg.fields) == {"test": "value"}
    assert host._active_sessions == 0
    meta = conn_from_proto(pb.DecoderConnMeta(transport=1, names=[pb.DecoderName(name="example.com", source="sni")],
        server_ip="127.0.0.1", server_port=443, client_addr="client", path="/ws", first_client_bytes=b"yes"))
    assert meta.names[0].source == "sni" and meta.transport == Transport.WS


@pytest.mark.parametrize("bad", [chunk("a", 1, b"raise"), chunk("a", 1, b"invalid"), chunk("a", 2),
    opened("a"), chunk("a", 1, b"bad", ws_frame="binary")])
def test_errors_are_connection_scoped(tmp_path, bad):
    host = service(tmp_path)
    responses = list(host.Decode(iter([opened("a"), opened("b"), bad, chunk("b", 1, b"ok"), chunk("a", 2)]), None))
    assert responses[2].error
    assert responses[3].messages[0].payload == b"ok"
    assert responses[4].error == "ValueError: connection is not open"
    assert host._active_sessions == 0


def test_open_failures_missing_op_ws_and_unknown(tmp_path):
    host = service(tmp_path)
    requests = [pb.DecodeRequest(), opened("bad", path="raise"), opened("ws", transport=1),
                chunk("ws", 1, b"ok", ws_frame="text"), chunk("ws", 2, b"no kind"),
                pb.DecodeRequest(open=pb.DecoderOpen(conn_id="unknown", decoder="unknown")),
                close("absent", 1)]
    responses = list(host.Decode(iter(requests), None))
    assert [bool(r.error) for r in responses] == [True, True, False, False, True, True, True]


def test_session_limit_cleanup_and_stream_id_isolation(tmp_path):
    host = service(tmp_path, max_sessions=1)
    stream = host.Decode(iter([opened("same"), chunk("same", 1, b"x")]), None)
    assert not next(stream).error
    other = host.Decode(iter([opened("same")]), None)
    assert "limit" in next(other).error
    other.close()
    stream.close()
    assert host._active_sessions == 0
    assert not list(host.Decode(iter([opened("same")]), None))[0].error


def test_output_size_bound(tmp_path, monkeypatch):
    import trafficdeck_decoders.service as module
    monkeypatch.setattr(module, "MAX_MESSAGE_BYTES", 256)
    host = service(tmp_path)
    host.registry.decoders["echo"].decoder.feed = lambda chunk: [Message(True, b"x" * 256)]
    responses = list(host.Decode(iter([opened("a"), chunk("a", 1, b"small")]), None))
    assert "exceeds" in responses[1].error and not responses[1].messages


def test_match_list_reload_rpc(tmp_path):
    host = service(tmp_path, runtime_id="runtime", generation="generation")
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert listed.api_version == 1 and listed.runtime_id == "runtime" and listed.running
    assert listed.decoders[0].match[0].needs_rpc
    result = host.Match(pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(first_client_bytes=b"yes")), None)
    assert result.matches and not result.error
    result = host.Match(pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(path="raise")), None)
    assert result.error and not result.matches
    assert host.Match(pb.DecoderMatchRequest(decoder="missing"), None).error
    assert not host.Reload(pb.DecoderEmpty(), None).stale


def test_real_grpc_stream_unary_concurrency(tmp_path):
    host = service(tmp_path)
    server, port = create_server(host, "127.0.0.1:0")
    server.start()
    channel = grpc.insecure_channel(f"127.0.0.1:{port}", options=GRPC_OPTIONS)
    stub = rpc.DecoderServiceStub(channel)
    requests = Queue()
    def iterator():
        while (item := requests.get()) is not None:
            yield item
    try:
        responses = stub.Decode(iterator(), timeout=10)
        requests.put(opened("a"))
        assert next(responses).seq == 0
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(lambda _: stub.ListDecoders(pb.DecoderEmpty(), timeout=2), range(16)))
        assert all(r.api_version == 1 for r in results)
        requests.put(chunk("a", 1, b"payload", from_client=True, ts_unix_micros=123))
        result = next(responses)
        assert result.conn_id == "a" and result.messages[0].ts_unix_micros == 123
        requests.put(close("a", 2))
        assert next(responses).seq == 2
        requests.put(None)
        assert list(responses) == []
        assert stub.Match(pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(first_client_bytes=b"yes"))).matches
    finally:
        requests.put(None)
        channel.close()
        server.stop(0).wait()


def test_restart_reclaims_stale_socket_but_not_regular_files(tmp_path):
    import socket
    path = tmp_path / "stale.sock"
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
        stale.bind(str(path))
    server, _ = create_server(service(tmp_path), str(path))
    server.stop(0).wait()
    regular = tmp_path / "regular"
    regular.write_text("keep")
    with pytest.raises(ValueError):
        create_server(service(tmp_path), str(regular))
    assert regular.read_text() == "keep"
    symlink = tmp_path / "link"
    symlink.symlink_to(regular)
    with pytest.raises(ValueError):
        create_server(service(tmp_path), str(symlink))
    assert symlink.is_symlink()


def test_unix_socket_permissions_and_nonlocal_rejected(tmp_path):
    for address in ["0.0.0.0:123", "8.8.8.8:123", "[::]:123", "127.0.0.1:65536", "unix:relative"]:
        with pytest.raises(ValueError):
            bind_address(address)
    assert bind_address("[::1]:0")[0] == "[::1]:0"
    path = tmp_path / "run" / "host.sock"
    server, _ = create_server(service(tmp_path), str(path))
    try:
        assert path.stat().st_mode & 0o777 == 0o600
        with pytest.raises(ValueError):
            create_server(service(tmp_path), str(path))
    finally:
        server.stop(0).wait()
