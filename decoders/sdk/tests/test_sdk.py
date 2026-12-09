from dataclasses import FrozenInstanceError
import importlib.metadata
import subprocess
import sys

import pytest

from trafficdeck_decoder_sdk import (
    API_VERSION, Chunk, ConnMeta, Decoder, MatchMode, MatchRules, Message, Name, Prefix,
    Session, Transport, validate_decoder, validate_messages,
)
from trafficdeck_decoder_sdk.testing import decode_chunks, split_chunk


class Lines(Session):
    def __init__(self):
        self.buffers = {True: b"", False: b""}

    def feed(self, chunk):
        parts = (self.buffers[chunk.from_client] + chunk.data).split(b"\n")
        self.buffers[chunk.from_client] = parts.pop()
        return [Message(chunk.from_client, part, ts_unix_micros=chunk.ts_unix_micros) for part in parts]


class Example(Decoder):
    name = "example"
    transport = Transport.TCP
    match_rules = [MatchRules(host=["example.com"])]

    def new_session(self, conn):
        return Lines()


def test_registration_has_one_transport_without_inherited_ws_configuration():
    decoder = Example()
    validate_decoder(decoder)
    assert decoder.transport == Transport.TCP
    assert tuple(decoder.ws_frames) == ()
    decoder.transport = Transport.WS
    validate_decoder(decoder)


@pytest.mark.parametrize("frames", [(), [], ("binary",), ("text",), ("text", "binary")])
def test_ws_registration_accepts_default_and_explicit_frame_configuration(frames):
    decoder = Example()
    decoder.transport = Transport.WS
    decoder.ws_frames = frames
    validate_decoder(decoder)
    frame = frames[0] if frames else "binary"
    messages = decode_chunks(decoder, [Chunk(True, b"ok\n", ws_frame=frame)])
    assert [message.payload for message in messages] == [b"ok"]


@pytest.mark.parametrize("frames", [("ping",), ("text", "text"), "binary", None])
def test_ws_registration_rejects_invalid_frame_configuration(frames):
    decoder = Example()
    decoder.transport = Transport.WS
    decoder.ws_frames = frames
    with pytest.raises(ValueError, match="ws_frames"):
        validate_decoder(decoder)


def test_connection_metadata_cannot_change_transport():
    conn = ConnMeta(transport=Transport.WS)
    with pytest.raises(FrozenInstanceError):
        conn.transport = Transport.TCP


def test_public_contract_and_chunk_helpers():
    assert API_VERSION == 1
    validate_decoder(Example())
    meta = ConnMeta(Transport.TCP, [Name("example.com", "sni")], server_port=443)
    chunk = Chunk(True, b"hello\nworld\n", 42)
    messages = decode_chunks(Example(), split_chunk(chunk, 2), meta)
    assert [m.payload for m in messages] == [b"hello", b"world"]
    assert all(m.ts_unix_micros == 42 and m.from_client for m in messages)
    assert decode_chunks(Example(), [Chunk(True, b"a"), Chunk(False, b"b\n"), Chunk(True, b"c\n")]) == [
        Message(False, b"b"), Message(True, b"ac")]
    with pytest.raises(ValueError):
        split_chunk(Chunk(True, b"text", ws_frame="text"), 1)
    with pytest.raises(ValueError):
        split_chunk(chunk, 0)


@pytest.mark.parametrize("magic,offset", [(b"a", 65535), (b"a" * 65536, 0)])
def test_prefix_end_is_bounded_by_match_peek_limit(magic, offset):
    decoder = Example()
    decoder.match_rules = [MatchRules(prefix=[Prefix(magic, offset=offset)])]
    validate_decoder(decoder)
    with pytest.raises(ValueError, match="prefix"):
        Prefix(magic + b"a", offset=offset)


def test_peek_bytes_is_bounded_by_match_peek_limit():
    decoder = Example()
    decoder.match_rules = [MatchRules(peek_bytes=65536)]
    validate_decoder(decoder)
    with pytest.raises(ValueError, match="peek_bytes"):
        MatchRules(peek_bytes=65537)


@pytest.mark.parametrize("factory", [
    lambda: Prefix(b""), lambda: Prefix(b"a", mask=b"bb"), lambda: Prefix(b"a", offset=-1),
    lambda: Prefix(b"ab", offset=2**32 - 1), lambda: Prefix("a"),
    lambda: MatchRules(host=["https://example.com"]), lambda: MatchRules(host=["*.example.com"]),
    lambda: MatchRules(ip_prefix=["256.1"]), lambda: MatchRules(ip_prefix=["10.0.0.0/33"]),
    lambda: MatchRules(ip_prefix=["2001:db8::/129"]), lambda: MatchRules(ip_prefix=["not-an-ip/24"]),
    lambda: MatchRules(ip_prefix=["10.0.0.0/255.0.0.0"]), lambda: MatchRules(ip_prefix=["10.0.0.0/08"]),
    lambda: MatchRules(ip_prefix=["10.0.0.0/8 "]), lambda: MatchRules(ip_prefix=["fe80::1%eth0/64"]),
    lambda: MatchRules(port=[0]),
    lambda: MatchRules(port=[True]), lambda: MatchRules(combine=0),
    lambda: MatchRules(combine=True), lambda: MatchRules(combine=2), lambda: MatchRules(combine="ALL"),
    lambda: MatchRules(prefix=[b"a"]), lambda: MatchRules(peek_bytes=-1),
    lambda: MatchRules(needs_rpc=1), lambda: Chunk(1, b"a"), lambda: Chunk(True, "a"),
    lambda: Chunk(True, b"a", 2**63), lambda: Chunk(True, b"a", ws_frame="ping"),
    lambda: ConnMeta(transport=0), lambda: ConnMeta(server_port=65536),
    lambda: ConnMeta(names=["example.com"]), lambda: Name(""),
    lambda: Message(True, "text"), lambda: Message(True, b"a", fields={1: "x"}),
    lambda: Message(True, b"a", fields={"x": 1}), lambda: Message(True, b"a", content_type="\ud800"),
])
def test_invalid_value_objects(factory):
    with pytest.raises((ValueError, TypeError)):
        factory()


@pytest.mark.parametrize("attr,value", [
    ("api_version", 2), ("api_version", True), ("name", "Bad name"),
    ("transport", None), ("transport", 0), ("transport", [Transport.TCP]),
    ("match_rules", ["bad"]), ("ws_frames", ["ping"]), ("ws_frames", ["binary"]),
    ("ws_frames", ["text", "text"]), ("new_session", None),
    ("match_rules", [MatchRules(needs_rpc=True)]),
])
def test_descriptor_validation(attr, value):
    decoder = Example()
    setattr(decoder, attr, value)
    with pytest.raises(ValueError):
        validate_decoder(decoder)


def test_ip_prefix_accepts_dotted_ipv4_and_cidr():
    rule = MatchRules(ip_prefix=["155.212", "155.212.", "155.212.3.4", "10.0.0.0/9", "10.0.0.1/24", "2001:db8::/32", "0.0.0.0/0"])
    assert rule.ip_prefix == ("155.212", "155.212.", "155.212.3.4", "10.0.0.0/9", "10.0.0.1/24", "2001:db8::/32", "0.0.0.0/0")


def test_match_modes_and_transport_specific_rules():
    assert MatchMode.ANY == 0 and MatchMode.ALL == 1
    assert MatchRules().combine is MatchMode.ANY
    decoder = Example()
    decoder.match_rules = [MatchRules(host=["example.com"], prefix=[Prefix(b"hi")], combine=MatchMode.ALL)]
    validate_decoder(decoder)
    decoder.match_rules = [MatchRules(path_prefix=["/ws"], combine=MatchMode.ALL)]
    with pytest.raises(ValueError, match="path_prefix.*TCP"):
        validate_decoder(decoder)
    decoder.transport = Transport.WS
    validate_decoder(decoder)
    decoder.match_rules = [MatchRules(needs_rpc=True)]
    decoder.match = lambda conn: True
    validate_decoder(decoder)


def test_legacy_transport_declarations_are_rejected():
    class Legacy(Decoder):
        name = "legacy"
        transports = (Transport.TCP, Transport.WS)
        match_rules = ()

        def new_session(self, conn):
            return Lines()

    with pytest.raises(ValueError, match="transport must be a Transport"):
        validate_decoder(Legacy())
    decoder = Example()
    decoder.transports = (Transport.TCP,)
    with pytest.raises(ValueError, match="transports"):
        validate_decoder(decoder)
    with pytest.raises(TypeError):
        MatchRules(transports=(Transport.TCP,))


@pytest.mark.parametrize("transport", list(Transport))
def test_decode_helper_rejects_other_transport_before_session_creation(transport):
    decoder = Example()
    decoder.transport = transport
    decoder.new_session = lambda conn: pytest.fail("wrong transport reached session factory")
    other = Transport.WS if transport == Transport.TCP else Transport.TCP
    with pytest.raises(ValueError, match="transport"):
        decode_chunks(decoder, [], ConnMeta(transport=other))


def test_output_validation_and_defensive_field_copy():
    fields = {"x": "y"}
    msg = Message(True, b"a", fields=fields)
    fields["x"] = "z"
    assert msg.fields == {"x": "y"}
    with pytest.raises(ValueError):
        validate_messages((msg,))
    with pytest.raises(ValueError):
        validate_messages(["not a message"])
    msg.fields["bad"] = 1
    with pytest.raises(ValueError):
        validate_messages([msg])


def test_sdk_has_no_runtime_dependencies_or_host_imports():
    requirements = importlib.metadata.requires("trafficdeck-decoder-sdk") or []
    assert requirements == []
    source = "import trafficdeck_decoder_sdk; import sys; assert not any(m in sys.modules for m in ['grpc','google.protobuf','msgpack','zstandard','traffic'])"
    subprocess.run([sys.executable, "-c", source], check=True)
