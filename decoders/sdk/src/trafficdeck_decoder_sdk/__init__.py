"""The public decoder contract. Importing this package needs only Python's stdlib."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import IntEnum
import re
from typing import Iterable

__version__ = "1.0.0"
API_VERSION = 1
__all__ = ["API_VERSION", "Decoder", "Session", "Message", "Chunk", "MatchRules",
           "Prefix", "ConnMeta", "Name", "Transport", "validate_decoder", "validate_messages"]


class Transport(IntEnum):
    TCP = 0
    WS = 1


def _int(value: int, name: str, low: int, high: int) -> None:
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"{name} must be an integer in [{low}, {high}]")


def _str(value: str, name: str, *, nonempty: bool = False) -> None:
    if not isinstance(value, str) or (nonempty and not value):
        raise ValueError(f"{name} must be {'a nonempty string' if nonempty else 'a string'}")
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{name} must be valid UTF-8") from exc


def _bytes(value: bytes, name: str) -> None:
    if not isinstance(value, bytes):
        raise ValueError(f"{name} must be bytes")


def _transports(values: Iterable[Transport], name: str, *, nonempty: bool = False) -> tuple[Transport, ...]:
    values = tuple(values)
    if (nonempty and not values) or any(not isinstance(v, Transport) for v in values):
        raise ValueError(f"{name} must contain Transport values")
    if len(set(values)) != len(values):
        raise ValueError(f"{name} must not contain duplicates")
    return values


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
        if not isinstance(self.transport, Transport):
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
        if self.offset + len(self.magic) > (1 << 32) - 1:
            raise ValueError("prefix end exceeds uint32")


@dataclass(frozen=True)
class MatchRules:
    transports: tuple[Transport, ...] = ()
    host: tuple[str, ...] = ()
    ip_prefix: tuple[str, ...] = ()
    prefix: tuple[Prefix, ...] = ()
    path_prefix: tuple[str, ...] = ()
    port: tuple[int, ...] = ()
    needs_rpc: bool = False
    peek_bytes: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "transports", _transports(self.transports, "transports"))
        for key in ("host", "ip_prefix", "path_prefix", "prefix", "port"):
            object.__setattr__(self, key, tuple(getattr(self, key)))
        for host in self.host:
            _str(host, "host", nonempty=True)
            if any(not part or not re.fullmatch(r"[a-zA-Z0-9_-]+", part) for part in host.rstrip(".").split(".")):
                raise ValueError("host must be a DNS suffix, not a URL or wildcard")
        for prefix in self.ip_prefix:
            _str(prefix, "ip_prefix", nonempty=True)
            parts = prefix.rstrip(".").split(".")
            if len(parts) > 4 or any(not p.isascii() or not p.isdigit() or int(p) > 255 for p in parts):
                raise ValueError("ip_prefix must be a dotted IPv4 prefix")
        for path in self.path_prefix:
            _str(path, "path_prefix", nonempty=True)
        if any(not isinstance(p, Prefix) for p in self.prefix):
            raise ValueError("prefix must contain Prefix values")
        for port in self.port:
            _int(port, "port", 1, 65535)
        if type(self.needs_rpc) is not bool:
            raise ValueError("needs_rpc must be bool")
        _int(self.peek_bytes, "peek_bytes", 0, (1 << 32) - 1)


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
    from_client: bool
    payload: bytes
    content_type: str = "application/octet-stream"
    ts_unix_micros: int = 0
    fields: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if type(self.from_client) is not bool:
            raise ValueError("from_client must be bool")
        _bytes(self.payload, "payload")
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
        """Return messages completed by this chunk, buffering partial TCP frames."""
        raise NotImplementedError


class Decoder(ABC):
    api_version = API_VERSION
    name: str
    transports: Iterable[Transport]
    match_rules: Iterable[MatchRules]
    ws_frames: Iterable[str] = ("binary",)

    @abstractmethod
    def new_session(self, conn: ConnMeta) -> Session:
        raise NotImplementedError


def validate_decoder(decoder: Decoder) -> None:
    """Reject incompatible contracts and malformed descriptors before registration."""
    version = getattr(decoder, "api_version", None)
    if type(version) is not int or version != API_VERSION:
        raise ValueError(f"unsupported SDK api_version {version!r}; host supports {API_VERSION}")
    name = getattr(decoder, "name", None)
    if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,63}", name):
        raise ValueError("name must be a lowercase decoder id (1-64 characters)")
    transports = _transports(decoder.transports, "transports", nonempty=True)
    if not isinstance(decoder.transports, (list, tuple)):
        raise ValueError("transports must be a list or tuple")
    if not isinstance(decoder.match_rules, (list, tuple)):
        raise ValueError("match_rules must be a list or tuple")
    for rule in decoder.match_rules:
        if not isinstance(rule, MatchRules):
            raise ValueError("match_rules must contain MatchRules values")
        if not set(rule.transports) <= set(transports):
            raise ValueError("rule transports must be declared by the decoder")
        if rule.needs_rpc and not callable(getattr(decoder, "match", None)):
            raise ValueError("needs_rpc requires match(conn)")
    if not isinstance(decoder.ws_frames, (list, tuple)) or not decoder.ws_frames:
        raise ValueError("ws_frames must be a nonempty list or tuple")
    if any(frame not in ("text", "binary") for frame in decoder.ws_frames):
        raise ValueError("ws_frames may contain only text and binary")
    if len(set(decoder.ws_frames)) != len(decoder.ws_frames):
        raise ValueError("ws_frames must not contain duplicates")
    if not callable(getattr(decoder, "new_session", None)):
        raise ValueError("decoder requires new_session(conn)")


def validate_messages(messages: list[Message]) -> None:
    """Validate again at the host boundary, including mutable message fields."""
    if not isinstance(messages, list):
        raise ValueError("feed must return list[Message]")
    for message in messages:
        if not isinstance(message, Message):
            raise ValueError("feed must return list[Message]")
        message.__post_init__()
