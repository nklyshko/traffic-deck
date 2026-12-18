"""mitmproxy as a CaptureSourceService the gateway dials (ADR-0010).

Unlike the packet sources, mitmproxy is a *flow* source: it terminates TLS and its addon
pushes already-decoded flows (IngestService.PushFlows). Each capture is one `mitmdump` run
— the proxy is up while capturing and stops when the capture stops — so the source is
transient (keep_warm stays False), like Chrome. There is no device to provision; Describe
just offers the proxy options (mode, port, bind host).
"""

from __future__ import annotations

import os
import signal
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

from capture_sdk import source
from capture_sdk.proto import control_pb2 as ctl
from capture_sdk.sessionline import read_session_id
from capture_sdk.state import Store

from capture_mitmproxy.launch import mitmdump, upstream_tls_args

_ADDON = str(Path(__file__).resolve().parent / "addon.py")
_MODE_VALUES = ("regular", "socks5", "wireguard", "transparent", "local")


def _echo(line: str) -> None:
    print(line, end="" if line.endswith("\n") else "\n", flush=True)


def _parse_bool(value: str | None, *, default: bool) -> bool:
    v = (value or "").strip().lower()
    if v in ("false", "0", "no", "off"):
        return False
    return True if v in ("true", "1", "yes", "on") else default


def _local_addrs() -> set[str]:
    import psutil

    return {"0.0.0.0", "::", "127.0.0.1", "::1"} | {
        a.address.split("%", 1)[0]
        for items in psutil.net_if_addrs().values()
        for a in items
        if a.address
    }


def _valid_listen_host(host: str) -> str:
    if not host:
        return ""
    try:
        return host if host in _local_addrs() else ""
    except Exception:  # noqa: BLE001
        return ""


@dataclass(frozen=True, kw_only=True)
class _Settings:
    mode: str
    listen_port: str
    listen_host: str
    ssl_insecure: bool
    upstream_ca: str


class MitmproxySource(source.CaptureSource):
    """A transient mitmproxy source: each StartCapture runs one mitmdump; StopCapture stops
    it (its addon closes the session)."""

    def __init__(self, gateway: str) -> None:
        super().__init__()
        self._gateway = gateway
        self._store = Store("mitmproxy")
        self._caps: dict[str, subprocess.Popen] = {}  # session id -> mitmdump process
        self._lock = threading.Lock()

    def _resolve_params(self, params: Mapping[str, str]) -> _Settings:
        mode = params.get("mode") or self._store.get_valid("mode", _MODE_VALUES) or "regular"
        port = params.get("listen_port") or str(self._store.get("listen_port") or 8888)
        if "listen_host" in params:
            host = params["listen_host"]
        else:
            host = _valid_listen_host(str(self._store.get("listen_host") or ""))
        # Intentionally default to True: target apps often use self-signed or private-CA
        # upstream certs that should capture out of the box (opt into verification with
        # ssl_insecure=false, optionally paired with upstream_ca).
        ssl_insecure = _parse_bool(
            params.get("ssl_insecure"),
            default=bool(self._store.get("ssl_insecure", True)),
        )
        if "upstream_ca" in params:
            upstream_ca = params["upstream_ca"]
        else:
            remembered_ca = str(self._store.get("upstream_ca") or "")
            upstream_ca = remembered_ca if remembered_ca and Path(remembered_ca).is_file() else ""
        return _Settings(
            mode=mode, listen_port=port, listen_host=host,
            ssl_insecure=ssl_insecure, upstream_ca=upstream_ca,
        )

    def describe(self, params: Mapping[str, str]) -> ctl.SourceDescriptor:
        settings = self._resolve_params(params)
        return source.descriptor([
            source.param("mode", "Proxy mode", source.CHOICE, default=settings.mode,
                         choices=[source.choice("regular", "Regular HTTP proxy"),
                                  source.choice("socks5", "SOCKS5 proxy"),
                                  source.choice("wireguard", "WireGuard server"),
                                  source.choice("transparent", "Transparent"),
                                  source.choice("local", "Local (this host's traffic)")]),
            source.param("listen_port", "Listen port", source.INT, default=settings.listen_port),
            source.param("listen_host", "Bind / endpoint host (for WireGuard)", source.STRING, default=settings.listen_host),
            source.param("ssl_insecure", "Skip upstream TLS verification (--ssl-insecure)", source.BOOL,
                         default="true" if settings.ssl_insecure else "false"),
            source.param("upstream_ca", "Custom upstream CA PEM (used when verification is on)",
                         source.PATH, default=settings.upstream_ca),
        ], message="Point the device's proxy (or WireGuard) at this host; trust mitmproxy's CA.")

    def start_capture(self, label: str, params: Mapping[str, str]) -> str:
        settings = self._resolve_params(params)
        # flow_detail=0: the flows themselves reach the gateway, so mitmdump's log keeps only
        # what nothing else records — failed client handshakes (a pinned app), upstream
        # errors, warnings.
        cmd = [mitmdump(), "-s", _ADDON, "--mode", settings.mode, "--set", "flow_detail=0",
               "--listen-port", settings.listen_port]
        if settings.listen_host:
            cmd += ["--listen-host", settings.listen_host]
        cmd += upstream_tls_args(settings.ssl_insecure, settings.upstream_ca)
        env = dict(os.environ, GATEWAY_ADDR=self._gateway,
                   CAPTURE_LABEL=label or "mitmproxy", PYTHONUNBUFFERED="1")

        proc = self._spawn(cmd, env)
        sid = self._read_session(proc)
        self._remember(settings)
        with self._lock:
            self._caps[sid] = proc
        threading.Thread(target=self._watch, args=(sid, proc), daemon=True).start()
        return sid

    def _remember(self, settings: _Settings) -> None:
        self._store.remember("mode", settings.mode)
        try:
            self._store.remember("listen_port", int(settings.listen_port))
        except ValueError:
            pass
        self._store.remember("listen_host", settings.listen_host)
        self._store.remember("ssl_insecure", settings.ssl_insecure)
        self._store.remember("upstream_ca", settings.upstream_ca)

    def _spawn(self, cmd, env) -> subprocess.Popen:
        # own process group so a stop (SIGINT) reaches mitmdump for a graceful close.
        return subprocess.Popen(cmd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, bufsize=1, start_new_session=True)

    def _read_session(self, proc: subprocess.Popen) -> str:
        sid = read_session_id(proc, echo=_echo)
        if sid is None:
            raise RuntimeError("mitmdump exited before opening a session (port in use? bad mode? gateway down?)")
        return sid

    def _watch(self, sid: str, proc: subprocess.Popen) -> None:
        # Pass mitmdump's output on to ours, which the gateway writes to the source's log —
        # it is the only record of a connection that never became a flow. Draining also keeps
        # the pipe from filling. When mitmdump exits, drop the session.
        for line in proc.stdout:
            _echo(line)
        with self._lock:
            self._caps.pop(sid, None)
        self.session_ended(sid)

    def stop_capture(self, session_id: str) -> None:
        with self._lock:
            proc = self._caps.pop(session_id, None)
        if proc is None or proc.poll() is not None:
            return
        try:
            pgid = os.getpgid(proc.pid)
            os.killpg(pgid, signal.SIGINT)  # graceful: addon closes the session
        except ProcessLookupError:
            return
        # Wait for mitmdump to actually exit before returning, so its proxy port is free for
        # the next capture — otherwise a start-right-after-stop races the port and fails to
        # bind. Escalate to SIGKILL if the graceful shutdown hangs.
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(pgid, signal.SIGKILL)
                proc.wait(timeout=5)
            except (ProcessLookupError, subprocess.TimeoutExpired):
                pass
