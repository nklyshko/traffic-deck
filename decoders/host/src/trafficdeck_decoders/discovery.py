"""Deterministic discovery, with immutable loaded code across in-process reloads."""
from __future__ import annotations

import asyncio
from contextlib import contextmanager, redirect_stdout
from dataclasses import dataclass
import hashlib
import importlib.metadata
import importlib.util
import inspect
import io
import logging
import os
from pathlib import Path
import re
import sys
import threading
from typing import Callable

from traffic.v1 import decoder_pb2 as pb
from trafficdeck_decoder_sdk import (
    Decoder, MAX_DESCRIPTOR_BYTES, Transport, ValidatedDescriptor, effective_ws_frames, validate_decoder,
)

LOG = logging.getLogger(__name__)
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

    @property
    def identity(self) -> tuple[str, Transport]:
        return self.descriptor.identity


@dataclass(frozen=True)
class _Source:
    provenance: str
    load: Callable[[], list[object]]
    classes_only: bool = False
    package: str = ""


def _normalize_dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class _Snapshot:
    decoders: list[Loaded]
    diagnostics: list[Diagnostic]


@contextmanager
def _local_import_path(path: Path):
    old = sys.path[:]
    sys.path.insert(0, str(path))
    try:
        yield
    finally:
        sys.path[:] = old


def _load_local(path: Path) -> list[object]:
    module_name = "_trafficdeck_local_" + hashlib.sha256(os.fsencode(path)).hexdigest()
    spec = importlib.util.spec_from_file_location(module_name, path)
    if spec is None or spec.loader is None:
        raise ImportError("cannot create local protocol decoder module")
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        with _local_import_path(path.parent):
            # Source execution avoids timestamp/size based stale .pyc files after fast edits.
            exec(compile(path.read_bytes(), str(path), "exec"), module.__dict__)
        result = getattr(module, "DECODERS", None)
        if not isinstance(result, list):
            raise ValueError("local module must export a DECODERS list")
        return list(result)
    except BaseException:
        sys.modules.pop(module_name, None)
        raise


class Registry:
    def __init__(self, home: Path | None = None, *, builtins=None, entry_points=None,
                 max_list_bytes: int = MAX_LIST_BYTES) -> None:
        if builtins is None:
            from .builtin import BUILTINS
            builtins = BUILTINS
        self.home = Path(home) if home is not None else default_home()
        self.max_list_bytes = max_list_bytes
        self._builtins = tuple(builtins)
        self._entry_points = entry_points
        self._snapshots: dict[str, _Snapshot] = {}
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
            sources.append(_Source(source, lambda cls=cls: [cls], True))
        try:
            eps = (self._entry_points() if self._entry_points else
                   importlib.metadata.entry_points(group="trafficdeck.decoders"))
            for ep in sorted(eps, key=lambda e: ((e.dist.name if e.dist else "").lower(), e.name, e.value)):
                dist_name = ep.dist.name if ep.dist else "unknown"
                package = _normalize_dist_name(ep.dist.name) if ep.dist and ep.dist.name else ""
                source = f"package:{dist_name}:{ep.name}={ep.value}"
                sources.append(_Source(source, lambda ep=ep: [ep.load()], True, package))
        except Exception as exc:
            diagnostics.append(Diagnostic("entrypoints:trafficdeck.decoders", "", safe_error(exc)))
        directory = self.home / "decoders"
        try:
            for path in sorted(directory.glob("*.py")):
                try:
                    utf8_path = os.fsencode(path).decode("utf-8")
                except UnicodeDecodeError:
                    escaped = os.fsencode(path).decode("utf-8", "backslashreplace")
                    diagnostics.append(Diagnostic(f"local:{escaped}", "", "non-UTF-8 decoder path is not supported"))
                    continue
                source = f"local:{utf8_path}"
                sources.append(_Source(source, lambda path=path: _load_local(path)))
        except OSError as exc:
            diagnostics.append(Diagnostic(safe_text(f"local:{directory}"), "", safe_error(exc)))
        return sources, diagnostics

    def _load(self, source: _Source) -> _Snapshot:
        decoders = []
        diagnostics = []
        seen_identities: set[tuple[str, Transport]] = set()
        # Decoder stdout must never corrupt --probe's single JSON document.
        with redirect_stdout(io.StringIO()):
            candidates = source.load()
        for candidate in candidates:
            decoder = None
            validated = None
            try:
                if source.classes_only and not inspect.isclass(candidate):
                    raise ValueError("entry point must resolve to a decoder class")
                with redirect_stdout(io.StringIO()):
                    decoder = candidate() if inspect.isclass(candidate) else candidate
                    validated = validate_decoder(decoder)
                identity = validated.identity
                if identity in seen_identities:
                    raise ValueError(
                        f"duplicate decoder registration {validated.name}/{validated.transport.name} in {source.provenance}"
                    )
                loaded = Loaded(decoder, source.provenance, validated)
                if descriptor_to_proto(loaded).ByteSize() > MAX_DESCRIPTOR_BYTES:
                    raise ValueError(f"decoder descriptor exceeds {MAX_DESCRIPTOR_BYTES} bytes")
                seen_identities.add(identity)
                decoders.append(loaded)
            except DECODER_ERRORS as exc:
                if validated is not None:
                    name, transport = validated.identity
                else:
                    with redirect_stdout(io.StringIO()):
                        name, transport = _diagnostic_identity(decoder if decoder is not None else candidate)
                        if not name and decoder is not None:
                            fallback_name, fallback_transport = _diagnostic_identity(candidate)
                            name = fallback_name
                            if transport is None:
                                transport = fallback_transport
                diagnostics.append(Diagnostic(source.provenance, name, safe_error(exc), transport))
        return _Snapshot(decoders, diagnostics)

    def reload(self) -> list[tuple[str, Transport]]:
        """Keep loaded code stable until restart, including changed or removed registrations."""
        with self.lock:
            sources, diagnostics = self._sources()
            candidates: dict[tuple[str, Transport], list[Loaded]] = {}
            loaded_packages: set[str] = set()
            stale: set[tuple[str, Transport]] = set()
            for source in sources:
                snapshot = self._snapshots.get(source.provenance)
                if snapshot is None:
                    try:
                        snapshot = self._load(source)
                    except DECODER_ERRORS as exc:
                        diagnostics.append(Diagnostic(source.provenance, "", safe_error(exc)))
                        continue
                    # Even an empty or fully shadowed source may have import side effects.
                    self._snapshots[source.provenance] = snapshot
                diagnostics.extend(snapshot.diagnostics)
                if source.package and snapshot.decoders:
                    loaded_packages.add(source.package)
                for loaded in snapshot.decoders:
                    candidates.setdefault(loaded.identity, []).append(loaded)
            accepted: dict[tuple[str, Transport], Loaded] = {}
            for identity, old in self.decoders.items():
                stack = candidates.get(identity)
                replacement = stack[-1] if stack else None
                if replacement is None or replacement is not old:
                    stale.add(identity)
                accepted[identity] = old
            decoder_budget = max(0, self.max_list_bytes - LIST_ENVELOPE_RESERVE)
            used_bytes = sum(_registration_wire_size(loaded) for loaded in accepted.values())
            for identity, stack in candidates.items():
                if identity in accepted:
                    continue
                for idx in range(len(stack) - 1, -1, -1):
                    loaded = stack[idx]
                    cost = _registration_wire_size(loaded)
                    if used_bytes + cost > decoder_budget:
                        diagnostics.append(Diagnostic(
                            loaded.source,
                            loaded.descriptor.name,
                            f"decoder registration exceeds aggregate RPC list size limit ({self.max_list_bytes} bytes)",
                            loaded.descriptor.transport,
                        ))
                        continue
                    for shadowed in stack[:idx]:
                        LOG.info("decoder %s/%s shadows %s with %s", identity[0], identity[1].name,
                                 shadowed.source, loaded.source)
                    accepted[identity] = loaded
                    used_bytes += cost
                    break
            self.decoders = dict(sorted(accepted.items()))
            self.diagnostics = diagnostics
            self.loaded_packages = frozenset(loaded_packages)
            return sorted(stale)
