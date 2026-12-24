"""Deterministic discovery, with immutable loaded code across in-process reloads."""
from __future__ import annotations

import asyncio
from contextlib import redirect_stdout
from dataclasses import dataclass
import importlib.metadata
import inspect
import io
import os
from pathlib import Path
import re
import threading
from typing import Callable

from traffic.v1 import decoder_pb2 as pb
from trafficdeck_decoder_sdk import (
    Decoder, MAX_DESCRIPTOR_BYTES, Transport, ValidatedDescriptor, effective_ws_frames, validate_decoder,
)

# Isolate decoder-raised CancelledError alongside regular Exceptions without swallowing
# process-level BaseExceptions (KeyboardInterrupt, SystemExit, GeneratorExit).
DECODER_ERRORS = (Exception, asyncio.CancelledError)
# Aggregate cap for DecoderList / DecoderReloadResponse: comfortably under gRPC's 4 MiB default
# so CLI, TUI, MCP, and third-party clients receive the full registry without custom limits,
# while leaving headroom for gateway-added status and environment metadata.
MAX_LIST_BYTES = 2 << 20
# Headroom in DecoderList / DecoderReloadResponse for envelope metadata, version, and truncation notice.
LIST_ENVELOPE_RESERVE = 2048


def _varint_len(value: int) -> int:
    return max(1, (value.bit_length() + 6) // 7)


def _delimited_size(payload_size: int) -> int:
    return 1 + _varint_len(payload_size) + payload_size


def _ws_frames(loaded: Loaded) -> tuple[str, ...]:
    desc = loaded.descriptor
    return effective_ws_frames(desc.transport, desc.ws_frames)


def descriptor_to_proto(loaded: Loaded) -> pb.DecoderDescriptor:
    desc = loaded.descriptor
    return pb.DecoderDescriptor(
        name=desc.name, transport=desc.transport, ws_frames=_ws_frames(loaded), source=loaded.source,
        match=[pb.DecoderMatchRules(
            combine=rule.combine, host=rule.host, ip_prefix=rule.ip_prefix,
            prefix=[pb.DecoderPrefix(offset=p.offset, magic=p.magic, mask=p.mask) for p in rule.prefix],
            path_prefix=rule.path_prefix, port=rule.port, needs_rpc=rule.needs_rpc, peek_bytes=rule.peek_bytes,
        ) for rule in desc.match_rules],
    )


def _stale_entry_size(name: str, transport: Transport) -> int:
    body = _delimited_size(len(name.encode("utf-8"))) + (2 if transport else 0)
    return _delimited_size(body)


def _registration_wire_size(loaded: Loaded) -> int:
    desc_size = descriptor_to_proto(loaded).ByteSize()
    return _delimited_size(desc_size) + _stale_entry_size(*loaded.identity)


def _plain_utf8(value: str) -> str:
    # Call unbound str.encode so hostile str subclasses cannot intercept encode/splitlines.
    return str.encode(value, "utf-8", "replace").decode("utf-8")


def _truncate_utf8(value: str, limit: int) -> str:
    if limit <= 0:
        return ""
    encoded = str.encode(value, "utf-8", "replace")
    if len(encoded) <= limit:
        return encoded.decode("utf-8")
    # encoded is already valid UTF-8, so ignoring errors only drops a split trailing codepoint.
    return encoded[:limit].decode("utf-8", "ignore")


def safe_text(value: object, *, limit: int = 1024) -> str:
    if not isinstance(value, str):
        return ""
    try:
        return _truncate_utf8(value, limit)
    except DECODER_ERRORS:
        return ""


def safe_error(error: BaseException) -> str:
    try:
        raw_name = type(error).__name__
        name = _plain_utf8(raw_name) if isinstance(raw_name, str) else "Exception"
        try:
            raw = _plain_utf8(str(error))
        except DECODER_ERRORS:
            raw = ""
        lines = raw.splitlines()
        text = lines[0] if lines else name
        text = re.sub(r"(\w+://)[^\s/@]+(?::[^\s/@]*)?@", r"\1<redacted>@", text)
        text = re.sub(r"(?i)((?:authorization|cookie|set-cookie)\s*[:=]\s*).*", r"\1<redacted>", text)
        text = re.sub(r"(?i)((?:token|password|secret)[=:]\s*)[^\s,;&]+", r"\1<redacted>", text)
        return _truncate_utf8(f"{name}: {text}", 1024)
    except DECODER_ERRORS:
        return "decoder error"


def default_home() -> Path:
    return Path(os.environ.get("TRAFFIC_DECK_HOME") or str(Path.home() / ".traffic-deck")).expanduser()


@dataclass(frozen=True)
class Diagnostic:
    source: str
    name: str
    error: str
    transport: Transport | None = None


def _diagnostic_identity(obj) -> tuple[str, Transport | None]:
    try:
        name = getattr(obj, "name", "")
    except DECODER_ERRORS:
        name = ""
    try:
        transport = getattr(obj, "transport", None)
    except DECODER_ERRORS:
        transport = None
    return (
        safe_text(name),
        transport if type(transport) is Transport else None,
    )


@dataclass(frozen=True)
class Loaded:
    decoder: Decoder
    source: str
    descriptor: ValidatedDescriptor
    package: str

    @property
    def identity(self) -> tuple[str, Transport]:
        return self.descriptor.identity


@dataclass(frozen=True)
class _Source:
    provenance: str
    load: Callable[[], object]
    package: str = ""


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


class Registry:
    def __init__(self, *, builtins=None, entry_points=None,
                 max_list_bytes: int = MAX_LIST_BYTES) -> None:
        if builtins is None:
            from .builtin import BUILTINS
            builtins = BUILTINS
        self.max_list_bytes = max_list_bytes
        self._builtins = tuple(builtins)
        self._entry_points = entry_points
        self._snapshots: dict[str, Loaded | Diagnostic] = {}
        self.decoders: dict[tuple[str, Transport], Loaded] = {}
        self.diagnostics: list[Diagnostic] = []
        self.loaded_packages: frozenset[str] = frozenset()
        self.lock = threading.RLock()
        self.reload()

    def _sources(self) -> tuple[list[_Source], list[Diagnostic]]:
        sources = []
        diagnostics = []
        for cls in self._builtins:
            source = f"builtin:{cls.__module__}.{cls.__name__}"
            sources.append(_Source(source, lambda cls=cls: cls))
        try:
            eps = (self._entry_points() if self._entry_points else
                   importlib.metadata.entry_points(group="trafficdeck.decoders"))
            for ep in sorted(eps, key=lambda e: ((e.dist.name if e.dist else "").lower(), e.name, e.value)):
                dist_name = ep.dist.name if ep.dist else "unknown"
                package = _normalize_dist_name(ep.dist.name) if ep.dist and ep.dist.name else ""
                source = f"package:{dist_name}:{ep.name}={ep.value}"
                sources.append(_Source(source, ep.load, package))
        except Exception as exc:
            diagnostics.append(Diagnostic("entrypoints:trafficdeck.decoders", "", safe_error(exc)))
        return sources, diagnostics

    def _load(self, source: _Source) -> Loaded | Diagnostic:
        # Decoder stdout must never corrupt --probe's single JSON document.
        with redirect_stdout(io.StringIO()):
            candidate = source.load()
            decoder = None
            validated = None
            try:
                if not inspect.isclass(candidate):
                    raise ValueError("entry point must resolve to a decoder class")
                decoder = candidate()
                validated = validate_decoder(decoder)
                loaded = Loaded(decoder, source.provenance, validated, source.package)
                if descriptor_to_proto(loaded).ByteSize() > MAX_DESCRIPTOR_BYTES:
                    raise ValueError(f"decoder descriptor exceeds {MAX_DESCRIPTOR_BYTES} bytes")
                return loaded
            except DECODER_ERRORS as exc:
                if validated is not None:
                    name, transport = validated.identity
                else:
                    name, transport = _diagnostic_identity(decoder if decoder is not None else candidate)
                    if not name and decoder is not None:
                        name, fallback_transport = _diagnostic_identity(candidate)
                        if transport is None:
                            transport = fallback_transport
                return Diagnostic(source.provenance, name, safe_error(exc), transport)

    def reload(self) -> list[tuple[str, Transport]]:
        """Keep loaded code stable until restart, including changed or removed registrations."""
        with self.lock:
            sources, diagnostics = self._sources()
            accepted = self.decoders.copy()
            stale = set(accepted)
            decoder_budget = max(0, self.max_list_bytes - LIST_ENVELOPE_RESERVE)
            used_bytes = sum(_registration_wire_size(loaded) for loaded in accepted.values())
            for source in sources:
                snapshot = self._snapshots.get(source.provenance)
                if snapshot is None:
                    try:
                        snapshot = self._load(source)
                    except DECODER_ERRORS as exc:
                        diagnostics.append(Diagnostic(source.provenance, "", safe_error(exc)))
                        continue
                    # Retry failed imports, but don't repeat constructor side effects on reload.
                    self._snapshots[source.provenance] = snapshot
                if isinstance(snapshot, Diagnostic):
                    diagnostics.append(snapshot)
                    continue
                identity = snapshot.identity
                name, transport = identity
                if identity in accepted:
                    if accepted[identity] is snapshot and identity in stale:
                        stale.remove(identity)
                    else:
                        diagnostics.append(Diagnostic(
                            snapshot.source, name,
                            f"duplicate decoder registration {name}/{transport.name} with {accepted[identity].source}",
                            transport,
                        ))
                    continue
                cost = _registration_wire_size(snapshot)
                if used_bytes + cost > decoder_budget:
                    diagnostics.append(Diagnostic(
                        snapshot.source, name,
                        f"decoder registration exceeds aggregate RPC list size limit ({self.max_list_bytes} bytes)",
                        transport,
                    ))
                    continue
                accepted[identity] = snapshot
                used_bytes += cost
            self.decoders = dict(sorted(accepted.items()))
            self.diagnostics = diagnostics
            self.loaded_packages = frozenset(d.package for d in accepted.values() if d.package)
            return sorted(stale)
