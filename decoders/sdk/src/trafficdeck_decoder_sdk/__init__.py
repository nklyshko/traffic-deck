"""The public decoder contract. Importing this package needs only Python's stdlib."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import IntEnum
import ipaddress
import re
from typing import Iterable

__version__ = "1.0.0"
API_VERSION = 1
MAX_PEEK_BYTES = 64 << 10
MAX_DESCRIPTOR_BYTES = 256 << 10
MAX_CHUNK_BYTES = 15 << 20
MAX_RESPONSE_BYTES = 16 << 20
__all__ = ["API_VERSION", "MAX_PEEK_BYTES", "MAX_DESCRIPTOR_BYTES", "MAX_CHUNK_BYTES", "MAX_RESPONSE_BYTES",
           "Decoder", "Session", "Message", "Chunk", "MatchMode", "MatchRules", "Prefix", "ConnMeta", "Name",
           "Transport", "ValidatedDescriptor", "effective_ws_frames", "validate_chunk",
           "validate_decoder", "validate_messages"]


class Transport(IntEnum):
    TCP = 0
    WS = 1


class MatchMode(IntEnum):
    ANY = 0
    ALL = 1


def _int(value: int, name: str, low: int, high: int) -> None:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")


def _str(value: str, name: str, *, nonempty: bool = False) -> None:
    if type(value) is not str or (nonempty and not value):
        raise ValueError(f"{name} must be {'a nonempty string' if nonempty else 'a string'}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} must be valid UTF-8") from exc


def _bytes(value: bytes, name: str) -> None:
    if type(value) is not bytes:
        raise ValueError(f"{name} must be bytes")


def _sequence(value: object, name: str) -> tuple[object, ...]:
    if isinstance(value, (str, bytes, bytearray)):
        raise ValueError(f"{name} must be a sequence of values, not a single string or bytes")
    try:
        return tuple(value)  # type: ignore[arg-type]
    except TypeError as exc:
        raise ValueError(f"{name} must be iterable") from exc


@dataclass(frozen=True)
class Name:
    name: str
    source: str = ""

    def __post_init__(self) -> None:
        _str(self.name, "name", nonempty=True)
        _str(self.source, "source")


@dataclass(frozen=True)
class ConnMeta:
    transport: Transport = Transport.TCP
    names: tuple[Name, ...] = ()
    server_ip: str = ""
    server_port: int = 0
    client_addr: str = ""
    path: str = ""
    first_client_bytes: bytes = b""

    def __post_init__(self) -> None:
        if type(self.transport) is not Transport:
            raise ValueError("transport must be a Transport")
        object.__setattr__(self, "names", tuple(self.names))
        if any(not isinstance(n, Name) for n in self.names):
            raise ValueError("names must contain Name values")
        for key in ("server_ip", "client_addr", "path"):
            _str(getattr(self, key), key)
        _int(self.server_port, "server_port", 0, 65535)
        _bytes(self.first_client_bytes, "first_client_bytes")


@dataclass(frozen=True)
class Prefix:
    magic: bytes
    offset: int = 0
    mask: bytes = b""

    def __post_init__(self) -> None:
        _bytes(self.magic, "magic")
        _bytes(self.mask, "mask")
        if not self.magic:
            raise ValueError("magic must not be empty")
        if self.mask and len(self.mask) != len(self.magic):
            raise ValueError("mask and magic must have equal length")
        _int(self.offset, "offset", 0, (1 << 32) - 1)
        if self.offset + len(self.magic) > MAX_PEEK_BYTES:
            raise ValueError(f"prefix end exceeds {MAX_PEEK_BYTES}")


def _validate_prefix(value: object) -> Prefix:
    if not isinstance(value, Prefix):
        raise ValueError("prefix must contain Prefix values")
    try:
        return Prefix(magic=value.magic, offset=value.offset, mask=value.mask)
    except AttributeError as exc:
        raise ValueError("prefix must contain valid Prefix values") from exc


def _validate_match_rule(value: object) -> MatchRules:
    if not isinstance(value, MatchRules):
        raise ValueError("match_rules must contain MatchRules values")
    try:
        return MatchRules(
            combine=value.combine,
            host=value.host,
            ip_prefix=value.ip_prefix,
            prefix=value.prefix,
            path_prefix=value.path_prefix,
            port=value.port,
            needs_rpc=value.needs_rpc,
            peek_bytes=value.peek_bytes,
        )
    except AttributeError as exc:
        raise ValueError("match_rules must contain valid MatchRules values") from exc


@dataclass(frozen=True)
class MatchRules:
    """Go combines identity groups by mode; values within a group are alternatives.

    Port and RPC remain mandatory constraints regardless of the combination mode.
    """
    combine: MatchMode = MatchMode.ANY
    host: tuple[str, ...] = ()
    ip_prefix: tuple[str, ...] = ()
    prefix: tuple[Prefix, ...] = ()
    path_prefix: tuple[str, ...] = ()
    port: tuple[int, ...] = ()
    needs_rpc: bool = False
    peek_bytes: int = 0

    def __post_init__(self) -> None:
        if type(self.combine) is not MatchMode:
            raise ValueError("combine must be a MatchMode")
        for key in ("host", "ip_prefix", "path_prefix", "prefix", "port"):
            object.__setattr__(self, key, _sequence(getattr(self, key), key))
        for host in self.host:
            _str(host, "host", nonempty=True)
            if any(not part or not re.fullmatch(r"[a-zA-Z0-9_-]+", part) for part in host.rstrip(".").split(".")):
                raise ValueError("host must be a DNS suffix, not a URL or wildcard")
        for prefix in self.ip_prefix:
            _str(prefix, "ip_prefix", nonempty=True)
            if "/" in prefix:
                addr, sep, mask = prefix.partition("/")
                if not sep or "/" in mask or "%" in addr or not mask.isascii() or not mask.isdigit() or (len(mask) > 1 and mask.startswith("0")):
                    raise ValueError("ip_prefix must be a dotted IPv4 prefix or CIDR")
                try:
                    ipaddress.ip_network(prefix, strict=False)
                except ValueError as exc:
                    raise ValueError("ip_prefix must be a dotted IPv4 prefix or CIDR") from exc
                continue
            parts = prefix.removesuffix(".").split(".")
            if len(parts) > 4 or any(not p.isascii() or not p.isdigit() or int(p) > 255 for p in parts):
                raise ValueError("ip_prefix must be a dotted IPv4 prefix or CIDR")
        for path in self.path_prefix:
            _str(path, "path_prefix", nonempty=True)
        object.__setattr__(self, "prefix", tuple(_validate_prefix(p) for p in self.prefix))
        for port in self.port:
            _int(port, "port", 1, 65535)
        if type(self.needs_rpc) is not bool:
            raise ValueError("needs_rpc must be bool")
        _int(self.peek_bytes, "peek_bytes", 0, MAX_PEEK_BYTES)


@dataclass(frozen=True)
class Chunk:
    from_client: bool
    data: bytes
    ts_unix_micros: int = 0
    ws_frame: str = ""

    def __post_init__(self) -> None:
        if type(self.from_client) is not bool:
            raise ValueError("from_client must be bool")
        _bytes(self.data, "data")
        _int(self.ts_unix_micros, "ts_unix_micros", -(1 << 63), (1 << 63) - 1)
        if self.ws_frame not in ("", "text", "binary"):
            raise ValueError("ws_frame must be empty, text or binary")


@dataclass(frozen=True)
class Message:
    """Decoded protocol message emitted by ``Session.feed``.

    ``raw`` is optional (defaults to ``b""``). Set it to the exact original
    protocol frame bytes to enable per-message raw inspection (``has_raw`` /
    ``get_message_body(raw=True)``); it counts toward ``MAX_RESPONSE_BYTES``
    (16 MiB) per ``feed()`` call. Omitting ``raw`` keeps the connection's
    combined raw bytes on the parent flow.
    """

    from_client: bool
    payload: bytes
    content_type: str = "application/octet-stream"
    ts_unix_micros: int = 0
    fields: dict[str, str] = field(default_factory=dict)
    raw: bytes = b""

    def __post_init__(self) -> None:
        if type(self.from_client) is not bool:
            raise ValueError("from_client must be bool")
        _bytes(self.payload, "payload")
        _bytes(self.raw, "raw")
        _str(self.content_type, "content_type", nonempty=True)
        _int(self.ts_unix_micros, "ts_unix_micros", -(1 << 63), (1 << 63) - 1)
        if not isinstance(self.fields, dict):
            raise ValueError("fields must be a dict[str, str]")
        for key, value in self.fields.items():
            _str(key, "field key", nonempty=True)
            _str(value, "field value")
        object.__setattr__(self, "fields", dict(self.fields))


class Session(ABC):
    @abstractmethod
    def feed(self, chunk: Chunk) -> list[Message]:
        """Return messages completed by this chunk, buffering partial TCP frames.

        Input chunks are bounded by MAX_CHUNK_BYTES (15 MiB) and the host caps the
        serialized response of a single feed() call at MAX_RESPONSE_BYTES (16 MiB).
        """
        raise NotImplementedError


class Decoder(ABC):
    api_version = API_VERSION
    name: str
    transport: Transport
    match_rules: Iterable[MatchRules]
    ws_frames: Iterable[str] = ()

    @abstractmethod
    def new_session(self, conn: ConnMeta) -> Session:
        raise NotImplementedError


@dataclass(frozen=True)
class ValidatedDescriptor:
    name: str
    transport: Transport
    match_rules: tuple[MatchRules, ...]
    ws_frames: tuple[str, ...]

    @property
    def identity(self) -> tuple[str, Transport]:
        return (self.name, self.transport)


def _varint_len(value: int) -> int:
    return max(1, (value.bit_length() + 6) // 7)


def _delimited_len(payload_len: int) -> int:
    return 1 + _varint_len(payload_len) + payload_len


def _descriptor_wire_size(descriptor: ValidatedDescriptor) -> int:
    """Serialized protobuf size of DecoderDescriptor excluding host-assigned source."""
    size = _delimited_len(len(descriptor.name.encode("utf-8")))
    if descriptor.transport:
        size += 2
    ws_frames = descriptor.ws_frames or (("binary",) if descriptor.transport == Transport.WS else ())
    for frame in ws_frames:
        size += _delimited_len(len(frame.encode("utf-8")))
    for rule in descriptor.match_rules:
        rule_size = 2 if rule.combine else 0
        for host in rule.host:
            rule_size += _delimited_len(len(host.encode("utf-8")))
        for ip_prefix in rule.ip_prefix:
            rule_size += _delimited_len(len(ip_prefix.encode("utf-8")))
        for prefix in rule.prefix:
            prefix_size = (1 + _varint_len(prefix.offset)) if prefix.offset else 0
            prefix_size += _delimited_len(len(prefix.magic))
            if prefix.mask:
                prefix_size += _delimited_len(len(prefix.mask))
            rule_size += _delimited_len(prefix_size)
            if size + rule_size > MAX_DESCRIPTOR_BYTES:
                return size + rule_size
        for path in rule.path_prefix:
            rule_size += _delimited_len(len(path.encode("utf-8")))
        if rule.port:
            packed = sum(_varint_len(port) for port in rule.port)
            rule_size += _delimited_len(packed)
        if rule.needs_rpc:
            rule_size += 2
        if rule.peek_bytes:
            rule_size += 1 + _varint_len(rule.peek_bytes)
        size += _delimited_len(rule_size)
        if size > MAX_DESCRIPTOR_BYTES:
            return size
    return size


def validate_decoder(decoder: Decoder) -> ValidatedDescriptor:
    """Reject incompatible contracts and malformed descriptors before registration."""
    version = getattr(decoder, "api_version", None)
    if type(version) is not int or version != API_VERSION:
        raise ValueError(f"unsupported SDK api_version {version!r}; host supports {API_VERSION}")
    name = getattr(decoder, "name", None)
    if type(name) is not str or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name):
        raise ValueError("name must be a lowercase decoder id (1-64 characters)")
    transport = getattr(decoder, "transport", None)
    if type(transport) is not Transport:
        raise ValueError("transport must be a Transport")
    if hasattr(decoder, "transports"):
        raise ValueError("transports is not supported; declare one transport per decoder")
    raw_rules = getattr(decoder, "match_rules", None)
    if not isinstance(raw_rules, (list, tuple)):
        raise ValueError("match_rules must be a list or tuple")
    match_rules = tuple(_validate_match_rule(rule) for rule in raw_rules)
    for rule in match_rules:
        if transport == Transport.TCP and rule.path_prefix:
            raise ValueError("path_prefix is not valid on TCP")
        if rule.needs_rpc and not callable(getattr(decoder, "match", None)):
            raise ValueError("needs_rpc requires match(conn)")
    raw_ws_frames = getattr(decoder, "ws_frames", None)
    if not isinstance(raw_ws_frames, (list, tuple)):
        raise ValueError("ws_frames must be a list or tuple")
    ws_frames = tuple(raw_ws_frames)
    if any(type(frame) is not str or frame not in ("text", "binary") for frame in ws_frames):
        raise ValueError("ws_frames may contain only text and binary")
    if len(set(ws_frames)) != len(ws_frames):
        raise ValueError("ws_frames must not contain duplicates")
    if transport == Transport.TCP and ws_frames:
        raise ValueError("ws_frames is not valid on TCP")
    if not callable(getattr(decoder, "new_session", None)):
        raise ValueError("decoder requires new_session(conn)")
    descriptor = ValidatedDescriptor(name, transport, match_rules, ws_frames)
    if _descriptor_wire_size(descriptor) > MAX_DESCRIPTOR_BYTES:
        raise ValueError(f"decoder descriptor exceeds {MAX_DESCRIPTOR_BYTES} bytes")
    return descriptor


def effective_ws_frames(transport: Transport, ws_frames: tuple[str, ...] = ()) -> tuple[str, ...]:
    return tuple(ws_frames or ("binary",)) if transport == Transport.WS else ()


def validate_chunk(chunk: Chunk, transport: Transport, ws_frames: tuple[str, ...] = ()) -> None:
    if transport == Transport.WS:
        if not chunk.ws_frame or chunk.ws_frame not in effective_ws_frames(transport, ws_frames):
            raise ValueError("WebSocket frame kind not declared by decoder")
    elif chunk.ws_frame:
        raise ValueError("TCP chunk must not specify a WebSocket frame kind")


def validate_messages(messages: list[Message]) -> None:
    """Validate again at the host boundary, including mutable message fields."""
    if not isinstance(messages, list):
        raise ValueError("feed must return list[Message]")
    for message in messages:
        if not isinstance(message, Message):
            raise ValueError("feed must return list[Message]")
        message.__post_init__()
