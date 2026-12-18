import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
from queue import Queue
import threading
import time
from unittest.mock import Mock

import grpc
import pytest

from traffic.v1 import decoder_pb2 as pb, decoder_pb2_grpc as rpc
from trafficdeck_decoder_sdk import (
    MAX_DESCRIPTOR_BYTES, MAX_PEEK_BYTES, Decoder, MatchMode, MatchRules, Message, Prefix, Session,
    Transport, validate_decoder,
)
from trafficdeck_decoders.discovery import Diagnostic, MAX_LIST_BYTES, Registry, safe_text
from trafficdeck_decoders.host import GRPC_OPTIONS, bind_address, create_server
from trafficdeck_decoders.service import DecoderService, HOST_RPC_API_VERSION, MAX_MESSAGE_BYTES, conn_from_proto


class EchoSession(Session):
    def __init__(self, conn):
        self.conn = conn

    def feed(self, chunk):
        if chunk.data == b"raise":
            raise ValueError("feed failed")
        if chunk.data == b"invalid":
            return ["bad output"]
        if not chunk.data:
            return []
        return [Message(chunk.from_client, chunk.data, "text/plain", chunk.ts_unix_micros, {"test": "value"})]


class Echo(Decoder):
    name = "echo"
    transport = Transport.TCP
    match_rules = (MatchRules(host=["example.com"], needs_rpc=True),)

    def match(self, conn):
        if conn.path == "raise":
            raise ValueError("match failed")
        return conn.first_client_bytes == b"yes"

    def new_session(self, conn):
        if conn.path == "raise":
            raise ValueError("open failed")
        return EchoSession(conn)


class WSEcho(Echo):
    transport = Transport.WS
    ws_frames = ("binary", "text")


class ClosingEcho(Echo):
    def __init__(self):
        self.closed = Queue()

    def new_session(self, conn):
        decoder = self

        class Session(EchoSession):
            def close(self):
                decoder.closed.put(conn.path)
                if conn.path == "close-error":
                    raise ValueError("close failed")

        return Session(conn)


@contextmanager
def _running_stub(host, options=None):
    with _short_sock_dir() as sock_dir:
        addr = f"unix:{Path(sock_dir) / 'h.sock'}"
        server, _ = create_server(host, addr)
        server.start()
        channel = grpc.insecure_channel(addr, options=options)
        try:
            yield rpc.DecoderServiceStub(channel)
        finally:
            channel.close()
            server.stop(0).wait()


@pytest.fixture
def grpc_host(tmp_path):
    host = DecoderService(Registry(tmp_path, builtins=[ClosingEcho], entry_points=lambda: []), max_sessions=2)
    with _running_stub(host, options=(("grpc.max_receive_message_length", 16 << 20),)) as stub:
        yield host, stub


def test_explicit_close_releases_session_once_over_grpc(grpc_host):
    host, stub = grpc_host
    responses = list(stub.Decode(iter([
        opened("a", path="a"), opened("b", path="b"), close("a", 1),
        chunk("b", 1, b"ok"), close("b", 2), close("a", 2),
    ]), timeout=10))
    assert not any(response.error for response in responses[:5])
    assert responses[3].messages[0].payload == b"ok"
    assert responses[5].error == "ValueError: connection is not open"
    closed = host.registry.decoders[("echo", Transport.TCP)].decoder.closed
    assert [closed.get_nowait(), closed.get_nowait()] == ["a", "b"]
    assert closed.empty()


def service(tmp_path, **kwargs):
    return DecoderService(Registry(tmp_path, builtins=[Echo, WSEcho], entry_points=lambda: []), **kwargs)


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
def test_connection_failure_releases_once_despite_close_error_over_grpc(grpc_host, caplog, bad, error):
    host, stub = grpc_host
    with caplog.at_level("WARNING", logger="trafficdeck_decoders.service"):
        responses = list(stub.Decode(iter([
            opened("a", path="close-error"), opened("b", path="b"), bad,
            chunk("b", 1, b"ok"), chunk("a", 2), close("b", 2),
        ]), timeout=10))
    assert responses[2].error == error
    assert not responses[2].messages
    assert responses[3].messages[0].payload == b"ok"
    assert responses[4].error == "ValueError: connection is not open"
    assert not responses[5].error
    assert any("conn_id=a" in r.message and error in r.message for r in caplog.records)
    closed = host.registry.decoders[("echo", Transport.TCP)].decoder.closed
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
        closed = host.registry.decoders[("echo", Transport.TCP)].decoder.closed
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


@pytest.mark.parametrize("output", ["payload", "raw", "batch", "fields", "envelope"])
def test_oversized_output_is_connection_scoped_over_grpc(grpc_host, output):
    host, stub = grpc_host
    decoder = host.registry.decoders[("echo", Transport.TCP)].decoder
    original_new_session = decoder.new_session

    def new_session(conn):
        session = original_new_session(conn)
        if conn.path == "large":
            def feed(chunk):
                if output == "batch":
                    return [Message(True, b"x" * (1 << 20)) for _ in range(17)]
                if output == "fields":
                    return [Message(True, b"", fields={"field": "x" * (17 << 20)})]
                if output == "raw":
                    return [Message(True, b"ok", raw=b"x" * (17 << 20))]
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
    assert msg.raw == b""


def test_optional_raw_bytes_round_trip(tmp_path):
    host = service(tmp_path)
    decoder = host.registry.decoders[("echo", Transport.TCP)].decoder
    def new_session(conn):
        session = EchoSession(conn)
        session.feed = lambda c: [
            Message(c.from_client, b'{"ok":true}', "application/json", c.ts_unix_micros, raw=b"\x01\x02raw"),
            Message(c.from_client, b"plain", "text/plain", c.ts_unix_micros),
        ]
        return session
    decoder.new_session = new_session

    responses = list(host.Decode(iter([opened("a"), chunk("a", 1, b"wire"), close("a", 2)]), None))
    assert not responses[1].error
    assert [m.raw for m in responses[1].messages] == [b"\x01\x02raw", b""]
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
    decoder = host.registry.decoders[("echo", Transport.TCP)].decoder
    def new_session(conn):
        session = EchoSession(conn)
        session.feed = lambda chunk: [Message(True, b"x" * 256)]
        return session
    decoder.new_session = new_session
    responses = list(host.Decode(iter([opened("a"), chunk("a", 1, b"small")]), None))
    assert "exceeds" in responses[1].error and not responses[1].messages


def test_many_small_messages_within_exact_wire_limit_succeed(tmp_path, monkeypatch):
    import trafficdeck_decoders.service as module
    # 16 messages of 10 bytes serialize well below 256 bytes, while the old +64
    # per-message heuristic would estimate 16 * 74 = 1184 bytes and reject them.
    batch = [Message(True, b"0123456789") for _ in range(16)]
    probe = pb.DecodeResponse(conn_id="a", seq=1)
    for m in batch:
        probe.messages.add(
            from_client=m.from_client,
            payload=m.payload,
            content_type=m.content_type,
            ts_unix_micros=m.ts_unix_micros,
            fields=m.fields,
        )
    exact_size = probe.ByteSize()
    assert exact_size < len(batch) * (10 + 64)

    monkeypatch.setattr(module, "MAX_MESSAGE_BYTES", exact_size)
    host = service(tmp_path)
    decoder = host.registry.decoders[("echo", Transport.TCP)].decoder
    def new_session(conn):
        session = EchoSession(conn)
        session.feed = lambda chunk: batch
        return session
    decoder.new_session = new_session

    ok = list(host.Decode(iter([opened("a"), chunk("a", 1, b"go")]), None))
    assert not ok[1].error
    assert len(ok[1].messages) == len(batch)
    assert ok[1].ByteSize() == exact_size

    monkeypatch.setattr(module, "MAX_MESSAGE_BYTES", exact_size - 1)
    too_big = list(host.Decode(iter([opened("b"), chunk("b", 1, b"go")]), None))
    assert "exceeds" in too_big[1].error and not too_big[1].messages


def test_match_and_open_select_exact_transport_and_keep_sessions_independent(tmp_path):
    class TaggedSession(EchoSession):
        def __init__(self, conn, registration):
            super().__init__(conn)
            self.registration = registration

        def feed(self, chunk):
            return [Message(chunk.from_client, f"{self.registration.name}/{self.conn.transport.name}:".encode() + chunk.data)]

    class TCP(Echo):
        def match(self, conn):
            return conn.transport == Transport.TCP and conn.first_client_bytes == b"tcp"

        def new_session(self, conn):
            return TaggedSession(conn, self.transport)

    class WS(WSEcho):
        def match(self, conn):
            return conn.transport == Transport.WS and conn.first_client_bytes == b"ws"

        def new_session(self, conn):
            return TaggedSession(conn, self.transport)

    host = DecoderService(Registry(tmp_path, builtins=[WS, TCP], entry_points=lambda: []))
    for transport, yes, no in [(pb.DECODER_TRANSPORT_UNSPECIFIED, b"tcp", b"ws"),
                               (pb.DECODER_TRANSPORT_TCP, b"tcp", b"ws"),
                               (pb.DECODER_TRANSPORT_WS, b"ws", b"tcp")]:
        result = host.Match(pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(
            transport=transport, first_client_bytes=yes)), None)
        assert result.matches and not result.error
        result = host.Match(pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(
            transport=transport, first_client_bytes=no)), None)
        assert not result.matches and not result.error
    responses = list(host.Decode(iter([
        opened("tcp"), opened("ws", transport=1), chunk("tcp", 1, b"one"),
        chunk("ws", 1, b"two", ws_frame="binary"), chunk("tcp", 2, b"three"),
        close("tcp", 3), close("ws", 2),
    ]), None))
    assert not any(r.error for r in responses)
    assert [r.messages[0].payload for r in responses if r.messages] == [
        b"TCP/TCP:one", b"WS/WS:two", b"TCP/TCP:three"]


@pytest.mark.parametrize("registration", [Echo, WSEcho])
def test_match_and_open_reject_wrong_transport_and_missing_metadata(tmp_path, registration):
    host = DecoderService(Registry(tmp_path, builtins=[registration], entry_points=lambda: []))
    wrong_transport = 1 if registration.transport == Transport.TCP else 0
    requests = [
        pb.DecoderMatchRequest(decoder="echo"),
        pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(transport=wrong_transport)),
        pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(transport=99)),
    ]
    for request in requests:
        result = host.Match(request, None)
        assert result.error and not result.matches
    assert "conn metadata" in host.Match(requests[0], None).error
    responses = list(host.Decode(iter([
        pb.DecodeRequest(open=pb.DecoderOpen(conn_id="absent", decoder="echo")),
        opened("wrong", transport=wrong_transport), opened("invalid", transport=99),
        opened("valid", transport=registration.transport),
    ]), None))
    assert "conn metadata" in responses[0].error
    assert responses[1].error and responses[2].error
    assert not responses[3].error


def test_ws_effective_default_is_binary_without_tcp_frames(tmp_path):
    class BinaryWS(Echo):
        transport = Transport.WS

    host = DecoderService(Registry(tmp_path, builtins=[BinaryWS, Echo], entry_points=lambda: []))
    tcp, ws = host.ListDecoders(pb.DecoderEmpty(), None).decoders
    assert list(tcp.ws_frames) == [] and list(ws.ws_frames) == ["binary"]
    assert tuple(host.registry.decoders[("echo", Transport.WS)].decoder.ws_frames) == ()
    responses = list(host.Decode(iter([
        opened("tcp"), opened("ws", transport=1), chunk("ws", 1, b"ok", ws_frame="binary"),
        chunk("ws", 2, b"no", ws_frame="text"), chunk("tcp", 1, b"still ok"),
        opened("ws2", transport=1), chunk("ws2", 1, b"no kind"),
    ]), None))
    assert [bool(r.error) for r in responses] == [False, False, False, True, False, False, True]
    assert responses[2].messages[0].payload == b"ok"
    assert responses[4].messages[0].payload == b"still ok"


def test_reload_protobuf_stale_preserves_both_transport_identities(tmp_path):
    host = service(tmp_path)
    directory = tmp_path / "decoders"
    directory.mkdir()
    path = directory / "overrides.py"
    path.write_text('''from trafficdeck_decoder_sdk import Decoder, Transport
class TCP(Decoder):
    name = "echo"
    transport = Transport.TCP
    match_rules = ()
    def new_session(self, conn): return None
class WS(TCP):
    transport = Transport.WS
DECODERS = [WS, TCP]
''')
    result = host.Reload(pb.DecoderEmpty(), None)
    assert [(r.name, r.transport) for r in result.stale] == [("echo", 0), ("echo", 1)]
    assert [(d.name, d.transport) for d in result.list.decoders] == [("echo", 0), ("echo", 1)]
    assert all(d.source.startswith("builtin:") for d in result.list.decoders)


def test_list_diagnostics_include_optional_transport_only_when_known(tmp_path):
    class BadTCP(Echo):
        ws_frames = ("binary",)

    class BadWS(WSEcho):
        ws_frames = ("invalid",)

    directory = tmp_path / "decoders"
    directory.mkdir()
    (directory / "bad.py").write_text("raise ImportError('missing dependency')")
    host = DecoderService(Registry(tmp_path, builtins=[BadTCP, BadWS], entry_points=lambda: []))
    result = host.ListDecoders(pb.DecoderEmpty(), None)
    assert not result.decoders and result.status == "degraded"
    assert [(d.name, d.HasField("transport")) for d in result.diagnostics] == [
        ("echo", True), ("echo", True), ("", False)]
    assert [d.transport for d in result.diagnostics[:2]] == [0, 1]


def test_list_preserves_registration_transport_and_rule_combine(tmp_path):
    class AllWS(WSEcho):
        match_rules = (MatchRules(host=["example.com", "other.com"], path_prefix=["/ws"],
                                 port=[443], needs_rpc=True, combine=MatchMode.ALL),)

    host = DecoderService(Registry(tmp_path, builtins=[AllWS, Echo], entry_points=lambda: []))
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert [(d.name, d.transport) for d in listed.decoders] == [("echo", 0), ("echo", 1)]
    tcp, ws = listed.decoders
    assert list(tcp.ws_frames) == []
    # Default ANY stays omitted for v1 gateways.
    assert tcp.match[0].combine == pb.DECODER_MATCH_MODE_UNSPECIFIED
    assert list(ws.ws_frames) == ["binary", "text"]
    rule = ws.match[0]
    assert rule.combine == pb.DECODER_MATCH_MODE_ALL
    assert list(rule.host) == ["example.com", "other.com"]
    assert list(rule.path_prefix) == ["/ws"] and list(rule.port) == [443] and rule.needs_rpc


def test_match_list_reload_rpc(tmp_path):
    host = service(tmp_path, version="0.4.0+g1234567890ab")
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert listed.api_version == HOST_RPC_API_VERSION and listed.version == "0.4.0+g1234567890ab" and listed.running
    assert listed.decoders[0].match[0].needs_rpc
    result = host.Match(pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(first_client_bytes=b"yes")), None)
    assert result.matches and not result.error
    result = host.Match(pb.DecoderMatchRequest(decoder="echo", conn=pb.DecoderConnMeta(path="raise")), None)
    assert result.error and not result.matches
    assert host.Match(pb.DecoderMatchRequest(decoder="missing"), None).error
    assert not host.Reload(pb.DecoderEmpty(), None).stale


def test_real_grpc_stream_unary_concurrency(tmp_path):
    host = service(tmp_path)
    requests = Queue()
    def iterator():
        while (item := requests.get()) is not None:
            yield item
    with _running_stub(host, options=GRPC_OPTIONS) as stub:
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


def _short_sock_dir():
    from pathlib import Path
    import tempfile
    base = "/tmp" if Path("/tmp").is_dir() else None
    return tempfile.TemporaryDirectory(prefix="td-", dir=base)


def test_restart_reclaims_stale_socket_but_not_regular_files(tmp_path):
    from pathlib import Path
    import socket
    with _short_sock_dir() as sock_dir:
        sock_root = Path(sock_dir)
        path = sock_root / "s.sock"
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stale:
            stale.bind(str(path))
        server, _ = create_server(service(tmp_path), str(path))
        server.stop(0).wait()
        regular = sock_root / "regular"
        regular.write_text("keep")
        with pytest.raises(ValueError):
            create_server(service(tmp_path), str(regular))
        assert regular.read_text() == "keep"
        symlink = sock_root / "link"
        symlink.symlink_to(regular)
        with pytest.raises(ValueError):
            create_server(service(tmp_path), str(symlink))
        assert symlink.is_symlink()


def test_unix_socket_permissions_and_nonlocal_rejected(tmp_path):
    for address in ["0.0.0.0:123", "8.8.8.8:123", "[::]:123", "127.0.0.1:0", "[::1]:0", "localhost:123", "unix:relative"]:
        with pytest.raises(ValueError):
            bind_address(address)
    with _short_sock_dir() as sock_dir:
        path = Path(sock_dir) / "r" / "h.sock"
        server, _ = create_server(service(tmp_path), str(path))
        try:
            assert path.stat().st_mode & 0o777 == 0o600
            with pytest.raises(ValueError):
                create_server(service(tmp_path), str(path))
        finally:
            server.stop(0).wait()


def test_broken_str_and_surrogate_exceptions_stay_connection_scoped_over_grpc(tmp_path):
    class BrokenStrError(Exception):
        def __str__(self):
            raise RuntimeError("boom in __str__")

    class WeirdErrorSession(Session):
        def feed(self, chunk):
            if chunk.data == b"broken-str":
                raise BrokenStrError()
            if chunk.data == b"surrogate":
                raise ValueError("bad \ud800 byte")
            return [Message(chunk.from_client, chunk.data, "text/plain", chunk.ts_unix_micros, {})]

    class WeirdErrorDecoder(Decoder):
        name = "echo"
        transport = Transport.TCP
        match_rules = (MatchRules(host=["example.com"]),)

        def new_session(self, conn):
            return WeirdErrorSession()

    host = DecoderService(Registry(tmp_path, builtins=[WeirdErrorDecoder], entry_points=lambda: []), max_sessions=4)
    with _running_stub(host, options=GRPC_OPTIONS) as stub:
        responses = list(stub.Decode(iter([
            opened("peer"),
            opened("bad1"),
            opened("bad2"),
            chunk("bad1", 1, b"broken-str"),
            chunk("bad2", 1, b"surrogate"),
            chunk("peer", 1, b"still-alive"),
            close("peer", 2),
        ]), timeout=10))
        assert [r.conn_id for r in responses] == ["peer", "bad1", "bad2", "bad1", "bad2", "peer", "peer"]
        assert responses[3].error == "BrokenStrError: BrokenStrError"
        assert responses[4].error == "ValueError: bad ? byte"
        assert not responses[5].error and responses[5].messages[0].payload == b"still-alive"
        assert not responses[6].error


def test_malformed_diagnostic_identity_does_not_hide_healthy_decoders(tmp_path):
    class SurrogateNameDecoder(Decoder):
        name = "bad\ud800name"
        transport = Transport.TCP
        match_rules = (MatchRules(host=["example.com"]),)

        def new_session(self, conn):
            return EchoSession(conn)

    host = DecoderService(Registry(tmp_path, builtins=[Echo, SurrogateNameDecoder], entry_points=lambda: []))
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert listed.SerializeToString()
    assert [d.name for d in listed.decoders] == ["echo"]
    assert len(listed.diagnostics) == 1
    assert listed.diagnostics[0].name == "bad?name"
    assert listed.diagnostics[0].source.startswith("builtin:")
    assert listed.diagnostics[0].error

    reloaded = host.Reload(pb.DecoderEmpty(), None)
    assert reloaded.SerializeToString()
    assert [d.name for d in reloaded.list.decoders] == ["echo"]
    assert [d.name for d in reloaded.list.diagnostics] == ["bad?name"]


def test_decoder_cancelled_error_is_isolated_across_callbacks_and_teardown(tmp_path):
    closed = []

    class CancelSession(Session):
        def __init__(self, conn):
            self.conn = conn

        def feed(self, chunk):
            if chunk.data == b"cancel":
                raise asyncio.CancelledError("feed cancelled")
            if chunk.data == b"cancel-str":
                class CancelStrError(Exception):
                    def __str__(self):
                        raise asyncio.CancelledError("str cancelled")
                raise CancelStrError()
            if chunk.data == b"sysexit":
                raise SystemExit(1)
            return [Message(chunk.from_client, chunk.data, "text/plain", chunk.ts_unix_micros, {})]

        def close(self):
            closed.append(self.conn.path)
            if self.conn.path in ("cancel-close", "cancel-feed-and-close"):
                raise asyncio.CancelledError("close cancelled")

    class CancelDecoder(Decoder):
        name = "echo"
        transport = Transport.TCP
        match_rules = (MatchRules(host=["example.com"], needs_rpc=True),)

        def match(self, conn):
            if conn.path == "cancel-match":
                raise asyncio.CancelledError("match cancelled")
            return True

        def new_session(self, conn):
            if conn.path == "cancel-open":
                raise asyncio.CancelledError("open cancelled")
            return CancelSession(conn)

    host = DecoderService(Registry(tmp_path, builtins=[CancelDecoder], entry_points=lambda: []), max_sessions=4)

    match_resp = host.Match(pb.DecoderMatchRequest(
        decoder="echo", conn=pb.DecoderConnMeta(path="cancel-match"),
    ), None)
    assert not match_resp.matches
    assert match_resp.error == "CancelledError: match cancelled"

    responses = list(host.Decode(iter([
        opened("peer", path="peer"),
        opened("bad-open", path="cancel-open"),
        opened("bad-feed", path="cancel-feed-and-close"),
        chunk("bad-feed", 1, b"cancel"),
        opened("bad-str", path="peer"),
        chunk("bad-str", 1, b"cancel-str"),
        chunk("peer", 1, b"still-alive"),
        close("peer", 2),
    ]), None))
    assert not responses[0].error
    assert responses[1].error == "CancelledError: open cancelled"
    assert not responses[2].error
    assert responses[3].error == "CancelledError: feed cancelled"
    assert not responses[4].error
    assert responses[5].error == "CancelStrError: CancelStrError"
    assert not responses[6].error and responses[6].messages[0].payload == b"still-alive"
    assert not responses[7].error
    assert host._active_sessions == 0

    closed.clear()
    stream = host.Decode(iter([
        opened("first", path="cancel-close"),
        opened("second", path="peer-teardown"),
    ]), None)
    assert not next(stream).error
    assert not next(stream).error
    assert host._active_sessions == 2
    stream.close()
    assert closed == ["cancel-close", "peer-teardown"]
    assert host._active_sessions == 0

    with pytest.raises(SystemExit):
        list(host.Decode(iter([
            opened("fatal", path="fatal"),
            chunk("fatal", 1, b"sysexit"),
        ]), None))
    assert host._active_sessions == 0


def test_malformed_nested_match_rules_do_not_break_listing_healthy_decoders(tmp_path):
    class BypassRule(MatchRules):
        def __post_init__(self):
            pass

    class BadPortDecoder(Echo):
        name = "bad_port"
        match_rules = [BypassRule(port=(-1,))]

    class BadHostDecoder(Echo):
        name = "bad_host"
        match_rules = [BypassRule(host=("\ud800",))]

    host = DecoderService(Registry(
        tmp_path,
        builtins=[BadPortDecoder, BadHostDecoder, Echo],
        entry_points=lambda: [],
    ))
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert listed.status == "degraded"
    assert [(d.name, d.transport) for d in listed.decoders] == [("echo", 0)]
    diag_names = {d.name for d in listed.diagnostics}
    assert diag_names == {"bad_port", "bad_host"}
    assert all(d.error for d in listed.diagnostics)


def test_spoofed_enum_values_do_not_break_listing_healthy_decoders_over_grpc(tmp_path):
    class BypassRule(MatchRules):
        def __post_init__(self):
            pass

    class BadCombineDecoder(Echo):
        name = "bad_combine"
        match_rules = [BypassRule(combine=Mock(spec=MatchMode))]

    class BadTransportDecoder(Echo):
        name = "bad_transport"
        transport = Mock(spec=Transport)

    host = DecoderService(Registry(
        tmp_path,
        builtins=[BadCombineDecoder, BadTransportDecoder, Echo],
        entry_points=lambda: [],
    ))
    with _running_stub(host) as stub:
        listed = stub.ListDecoders(pb.DecoderEmpty(), timeout=10)

    assert listed.status == "degraded"
    assert [(d.name, d.transport) for d in listed.decoders] == [("echo", 0)]
    diagnostics = {d.name: d for d in listed.diagnostics}
    assert set(diagnostics) == {"bad_combine", "bad_transport"}
    assert "combine must be a MatchMode" in diagnostics["bad_combine"].error
    assert diagnostics["bad_combine"].HasField("transport")
    assert diagnostics["bad_combine"].transport == 0
    assert "transport must be a Transport" in diagnostics["bad_transport"].error
    assert not diagnostics["bad_transport"].HasField("transport")


def test_oversized_descriptor_is_rejected_without_breaking_list_rpc(tmp_path):
    class HugePrefixDecoder(Echo):
        name = "huge_prefixes"
        match_rules = (MatchRules(prefix=tuple(Prefix(b"a" * MAX_PEEK_BYTES) for _ in range(256))),)

    host = DecoderService(Registry(
        tmp_path,
        builtins=[HugePrefixDecoder, Echo],
        entry_points=lambda: [],
    ))
    with _running_stub(host, options=GRPC_OPTIONS) as stub:
        listed = stub.ListDecoders(pb.DecoderEmpty(), timeout=10)

    assert listed.status == "degraded"
    assert listed.ByteSize() <= MAX_MESSAGE_BYTES
    assert [(d.name, d.transport) for d in listed.decoders] == [("echo", 0)]
    assert len(listed.diagnostics) == 1
    assert listed.diagnostics[0].name == "huge_prefixes"
    assert "descriptor exceeds" in listed.diagnostics[0].error


def test_host_enforces_exact_proto_descriptor_budget_including_source(tmp_path):
    # Passes SDK size check (which excludes source), but host source provenance pushes it over 256 KiB.
    padding = MAX_DESCRIPTOR_BYTES - (3 * MAX_PEEK_BYTES) - 48
    prefixes = (
        Prefix(b"a" * MAX_PEEK_BYTES),
        Prefix(b"b" * MAX_PEEK_BYTES),
        Prefix(b"c" * MAX_PEEK_BYTES),
        Prefix(b"d" * padding),
    )

    class NearLimitDecoder(Echo):
        name = "near_limit"
        match_rules = (MatchRules(prefix=prefixes),)

    validate_decoder(NearLimitDecoder())
    host = DecoderService(Registry(
        tmp_path,
        builtins=[NearLimitDecoder, Echo],
        entry_points=lambda: [],
    ))
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert listed.status == "degraded"
    assert [(d.name, d.transport) for d in listed.decoders] == [("echo", 0)]
    assert any(d.name == "near_limit" and "descriptor exceeds" in d.error for d in listed.diagnostics)


def test_aggregate_list_budget_rejects_overflowing_decoders_over_grpc(tmp_path):
    # 12 individually valid ~250 KiB decoders would exceed the 2 MiB listing budget (~3 MiB).
    chunk_prefixes = (
        Prefix(b"1" * MAX_PEEK_BYTES),
        Prefix(b"2" * MAX_PEEK_BYTES),
        Prefix(b"3" * MAX_PEEK_BYTES),
        Prefix(b"4" * (58 << 10)),
    )
    large_decoders = [
        type(f"Big{i}", (Echo,), {"name": f"big_{i:02d}", "match_rules": (MatchRules(prefix=chunk_prefixes),)})
        for i in range(12)
    ]
    host = DecoderService(Registry(
        tmp_path,
        builtins=[Echo, *large_decoders],
        entry_points=lambda: [],
    ))
    # Use default gRPC channel limits (4 MiB) to confirm clients without custom receive limits
    # receive the full supported registry.
    with _running_stub(host) as stub:
        listed = stub.ListDecoders(pb.DecoderEmpty(), timeout=10)
        reloaded = stub.Reload(pb.DecoderEmpty(), timeout=10)

    assert listed.status == "degraded"
    assert listed.ByteSize() <= MAX_LIST_BYTES
    assert reloaded.ByteSize() <= MAX_LIST_BYTES
    listed_names = {d.name for d in listed.decoders}
    assert "echo" in listed_names
    assert len(listed.decoders) < len(large_decoders) + 1
    assert listed.diagnostics
    assert all("aggregate RPC list size limit" in d.error for d in listed.diagnostics)
    assert len(listed.decoders) + len(listed.diagnostics) == len(large_decoders) + 1


def test_diagnostics_truncation_keeps_list_within_rpc_budget(tmp_path):
    registry = Registry(tmp_path, builtins=[Echo], entry_points=lambda: [], max_list_bytes=4096)
    registry.diagnostics = [
        Diagnostic(f"local:/tmp/bad_{i}.py", f"bad_{i}", "ValueError: " + ("x" * 200))
        for i in range(50)
    ]
    host = DecoderService(registry)
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert listed.status == "degraded"
    assert listed.ByteSize() <= 4096
    assert [(d.name, d.transport) for d in listed.decoders] == [("echo", 0)]
    assert len(listed.diagnostics) < 50
    assert "additional diagnostic(s) omitted" in listed.diagnostics[-1].error


def test_safe_text_bounds_multibyte_utf8_bytes():
    wide = "a" + ("\U0001f600" * 1024)
    trimmed = safe_text(wide, limit=1024)
    assert len(trimmed.encode("utf-8")) <= 1024
    assert trimmed == "a" + ("\U0001f600" * 255)


def test_multibyte_version_stays_within_list_budget_near_capacity_with_stale_entries(tmp_path):
    decoders_dir = tmp_path / "decoders"
    decoders_dir.mkdir()
    # Pack 8 near-limit (~255 KiB) decoders right up against the 2 MiB budget (~2,095,000 bytes).
    module_src = """
from trafficdeck_decoder_sdk import Decoder, MAX_DESCRIPTOR_BYTES, MAX_PEEK_BYTES, MatchRules, Prefix, Session, Transport

class _Sess(Session):
    def feed(self, chunk):
        return []

_PREFIXES = (
    Prefix(b"1" * MAX_PEEK_BYTES),
    Prefix(b"2" * MAX_PEEK_BYTES),
    Prefix(b"3" * MAX_PEEK_BYTES),
    Prefix(b"4" * (MAX_DESCRIPTOR_BYTES - (3 * MAX_PEEK_BYTES) - 512)),
)

DECODERS = [
    type(
        f"NearMax{i}",
        (Decoder,),
        {
            "name": f"near_max_{i:02d}",
            "transport": Transport.TCP,
            "match_rules": (MatchRules(prefix=_PREFIXES),),
            "new_session": lambda self, conn: _Sess(),
        },
    )
    for i in range(8)
]
"""
    decoder_file = decoders_dir / "packed.py"
    decoder_file.write_text(module_src, encoding="utf-8")

    # 1,024 four-byte Unicode characters (4,096 raw UTF-8 bytes before bounding).
    multibyte_version = "\U0001f600" * 1024
    host = DecoderService(
        Registry(tmp_path, builtins=[], entry_points=lambda: []),
        version=multibyte_version,
    )
    listed = host.ListDecoders(pb.DecoderEmpty(), None)
    assert len(listed.decoders) == 8
    assert len(listed.version.encode("utf-8")) <= 1024
    assert listed.ByteSize() <= MAX_LIST_BYTES

    decoder_file.unlink()
    reloaded = host.Reload(pb.DecoderEmpty(), None)
    assert len(reloaded.stale) == 8
    assert len(reloaded.list.version.encode("utf-8")) <= 1024
    assert reloaded.ByteSize() <= MAX_LIST_BYTES
