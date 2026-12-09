"""Deterministic discovery, with immutable loaded code across in-process reloads."""
from __future__ import annotations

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

from trafficdeck_decoder_sdk import Decoder, Transport, validate_decoder

LOG = logging.getLogger(__name__)


def safe_error(error: BaseException) -> str:
    text = str(error).splitlines()[0] if str(error) else type(error).__name__
    text = re.sub(r"(\w+://)[^\s/@]+(?::[^\s/@]*)?@", r"\1<redacted>@", text)
    text = re.sub(r"(?i)((?:authorization|cookie|set-cookie)\s*[:=]\s*).*", r"\1<redacted>", text)
    text = re.sub(r"(?i)((?:token|password|secret)[=:]\s*)[^\s,;&]+", r"\1<redacted>", text)
    return f"{type(error).__name__}: {text}"[:1024]


def default_home() -> Path:
    return Path(os.environ.get("TRAFFIC_DECK_HOME") or str(Path.home() / ".traffic-deck")).expanduser()


def fingerprint(paths: tuple[Path, ...]) -> str:
    """Hash code/helper trees and dependency metadata, not mtimes or bytecode caches."""
    digest = hashlib.sha256()
    for root in sorted(set(paths)):
        digest.update(str(root).encode())
        if root.is_dir():
            files = sorted(p for p in root.rglob("*") if p.is_file()
                           and not any(part in ("__pycache__", ".venv", ".git") for part in p.relative_to(root).parts)
                           and (p.suffix in (".py", ".so", ".pyd", ".toml", ".json", ".lock")
                                or p.name in ("METADATA", "entry_points.txt")))
        else:
            files = [root]
        for path in files:
            digest.update(str(path).encode())
            try:
                digest.update(path.read_bytes())
            except OSError:
                digest.update(b"<missing>")
    return digest.hexdigest()


@dataclass(frozen=True)
class Diagnostic:
    source: str
    name: str
    error: str
    transport: Transport | None = None


@dataclass(frozen=True)
class Loaded:
    decoder: Decoder
    source: str
    source_key: str


@dataclass(frozen=True)
class _Source:
    key: str
    provenance: str
    paths: tuple[Path, ...]
    load: Callable[[], list[object]]
    classes_only: bool = False


@dataclass
class _Snapshot:
    digest: str
    decoders: list[Loaded]
    diagnostics: list[Diagnostic]
    paths: tuple[Path, ...]


@contextmanager
def _local_import_path(path: Path):
    old = sys.path[:]
    sys.path.insert(0, str(path))
    try:
        yield
    finally:
        sys.path[:] = old


def _load_local(path: Path) -> list[object]:
    module_name = "_trafficdeck_local_" + hashlib.sha256(str(path).encode()).hexdigest()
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
        return result
    except BaseException:
        sys.modules.pop(module_name, None)
        raise


def _package_paths(module_name: str, dist=None) -> tuple[Path, ...]:
    paths: list[Path] = []
    spec = importlib.util.find_spec(module_name.split(".")[0])
    if spec:
        if spec.submodule_search_locations:
            paths.extend(Path(p) for p in spec.submodule_search_locations)
        elif spec.origin:
            paths.append(Path(spec.origin))
    if dist:
        for file in dist.files or ():
            if file.name in ("METADATA", "entry_points.txt", "direct_url.json"):
                paths.append(Path(dist.locate_file(file)))
        # Editable package helpers can live beside (rather than inside) the import package.
        try:
            import json
            from urllib.parse import unquote, urlparse
            direct = json.loads(dist.read_text("direct_url.json") or "{}")
            url = urlparse(direct.get("url", ""))
            if direct.get("dir_info", {}).get("editable") and url.scheme == "file":
                project = Path(unquote(url.path))
                paths.extend([project / "pyproject.toml", project / "uv.lock"])
                for file in project.glob("*.py"):
                    paths.append(file)
        except (ValueError, OSError, TypeError):
            pass
    return tuple(paths)


class Registry:
    def __init__(self, home: Path | None = None, *, builtins=None, entry_points=None) -> None:
        if builtins is None:
            from .builtin import BUILTINS
            builtins = BUILTINS
        self.home = Path(home) if home is not None else default_home()
        self._builtins = tuple(builtins)
        self._entry_points = entry_points
        self._snapshots: dict[str, _Snapshot] = {}
        self.decoders: dict[tuple[str, Transport], Loaded] = {}
        self.diagnostics: list[Diagnostic] = []
        self.lock = threading.RLock()
        self.reload()

    def _sources(self) -> tuple[list[_Source], list[Diagnostic]]:
        sources = []
        diagnostics = []
        for cls in self._builtins:
            source = f"builtin:{cls.__module__}.{cls.__name__}"
            sources.append(_Source(source, source, _package_paths(cls.__module__), lambda cls=cls: [cls], True))
        try:
            eps = (self._entry_points() if self._entry_points else
                   importlib.metadata.entry_points(group="trafficdeck.decoders"))
            for ep in sorted(eps, key=lambda e: ((e.dist.name if e.dist else "").lower(), e.name, e.value)):
                dist_name = ep.dist.name if ep.dist else "unknown"
                source = f"package:{dist_name}:{ep.name}={ep.value}"
                try:
                    paths = _package_paths(ep.value.split(":")[0], ep.dist)
                except Exception as exc:
                    diagnostics.append(Diagnostic(source, "", safe_error(exc)))
                    continue
                sources.append(_Source(source, source, paths, lambda ep=ep: [ep.load()], True))
        except Exception as exc:
            diagnostics.append(Diagnostic("entrypoints:trafficdeck.decoders", "", safe_error(exc)))
        directory = self.home / "decoders"
        try:
            for path in sorted(directory.glob("*.py")):
                source = f"local:{path}"
                # Freeze top-level dependencies at import time: a newly dropped decoder
                # must not mark every existing local decoder stale merely by appearing.
                paths = tuple(sorted(directory.glob("*.py"))) + tuple(
                    sorted(p for p in directory.iterdir() if p.is_dir() and p.name != "__pycache__")
                ) + (self.home / "config.toml",)
                sources.append(_Source(source, source, paths, lambda path=path: _load_local(path)))
        except OSError as exc:
            diagnostics.append(Diagnostic(f"local:{directory}", "", safe_error(exc)))
        return sources, diagnostics

    def _load(self, source: _Source, digest: str) -> _Snapshot:
        decoders = []
        diagnostics = []
        try:
            # Decoder stdout must never corrupt --probe's single JSON document.
            with redirect_stdout(io.StringIO()):
                candidates = source.load()
        except Exception as exc:
            return _Snapshot(digest, [], [Diagnostic(source.provenance, "", safe_error(exc))], source.paths)
        for candidate in candidates:
            name = ""
            transport = None
            try:
                candidate_name = getattr(candidate, "name", "")
                name = candidate_name if isinstance(candidate_name, str) else ""
                candidate_transport = getattr(candidate, "transport", None)
                transport = candidate_transport if isinstance(candidate_transport, Transport) else None
                if source.classes_only and not inspect.isclass(candidate):
                    raise ValueError("entry point must resolve to a decoder class")
                with redirect_stdout(io.StringIO()):
                    decoder = candidate() if inspect.isclass(candidate) else candidate
                    decoder_name = getattr(decoder, "name", "")
                    name = decoder_name if isinstance(decoder_name, str) else ""
                    decoder_transport = getattr(decoder, "transport", None)
                    transport = decoder_transport if isinstance(decoder_transport, Transport) else None
                    validate_decoder(decoder)
                decoders.append(Loaded(decoder, source.provenance, source.key))
            except Exception as exc:
                diagnostics.append(Diagnostic(source.provenance, name, safe_error(exc), transport))
        return _Snapshot(digest, decoders, diagnostics, source.paths)

    def reload(self) -> list[tuple[str, Transport]]:
        """Keep loaded code stable until restart, including changed or removed registrations."""
        with self.lock:
            sources, diagnostics = self._sources()
            proposed: dict[tuple[str, Transport], Loaded] = {}
            stale: set[tuple[str, Transport]] = set()
            seen = set()
            for source in sources:
                seen.add(source.key)
                snapshot = self._snapshots.get(source.key)
                try:
                    digest = fingerprint(snapshot.paths if snapshot else source.paths)
                except OSError as exc:
                    diagnostics.append(Diagnostic(source.provenance, "", safe_error(exc)))
                    digest = "<unreadable>"
                if snapshot is None:
                    snapshot = self._load(source, digest)
                    # Failed imports may be fixed by adding a dependency and restarted/synced;
                    # a pure import failure has no loaded code to protect and may be retried.
                    if snapshot.decoders:
                        self._snapshots[source.key] = snapshot
                elif snapshot.digest != digest:
                    stale.update((item.decoder.name, item.decoder.transport) for item in snapshot.decoders)
                diagnostics.extend(snapshot.diagnostics)
                for loaded in snapshot.decoders:
                    identity = (loaded.decoder.name, loaded.decoder.transport)
                    if identity in proposed and proposed[identity].source != loaded.source:
                        LOG.info("decoder %s/%s shadows %s with %s", identity[0], identity[1].name,
                                 proposed[identity].source, loaded.source)
                    proposed[identity] = loaded
            for key, snapshot in self._snapshots.items():
                if key not in seen:
                    stale.update((item.decoder.name, item.decoder.transport) for item in snapshot.decoders)
            for identity, old in self.decoders.items():
                replacement = proposed.get(identity)
                if replacement is None or replacement is not old:
                    stale.add(identity)
                proposed[identity] = old
            self.decoders = dict(sorted(proposed.items()))
            self.diagnostics = diagnostics
            return sorted(stale)
