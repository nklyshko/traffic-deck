"""Core per-app Android capture (library) — reusable by both CLIs.

Assumes the target is ready (root + frida-server); call frida_server.ensure_target_ready
first. Captures one app's traffic via UID→NFLOG tcpdump + a Frida TLS keylog and streams
pcap + key.log to the gateway over UploadCapture.
"""

from __future__ import annotations

import queue
import re
import shlex
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Sequence

import frida
import grpc

from capture_android.adb import AdbClient, nflog_rules, package_pids
from capture_android.frida_server import frida_device
from capture_sdk.proto import common_pb2 as cp
from capture_sdk.proto import ingest_pb2 as ip
from capture_sdk.proto import ingest_pb2_grpc as ig
from capture_sdk import metadata_keys as mk
from capture_sdk import terminal
from capture_sdk.shutdown import GracefulInterrupt
from capture_sdk.upload import SENTINEL, capture_chunks
from capture_sdk.viewer import PCAP_VIEWER_COLUMNS

_KEYLOG_SCRIPT = Path(__file__).resolve().parent / "frida_sslkeylog.js"
# Plain-IIFE bundle of frida-java-bridge that installs globalThis.Java; see
# frida_scripts/_bridge/. Prepended to legacy Java-global scripts on Frida >= 17.
_JAVA_BRIDGE = Path(__file__).resolve().parent / "frida_scripts" / "_bridge" / "java-bridge.js"
_HOOK_TEARDOWN_TIMEOUT = 2.0


def _frida_major() -> int:
    try:
        return int(frida.__version__.split(".", 1)[0])
    except (ValueError, AttributeError):
        return 0


def load_script(path: Path | str, log: Callable[[str], None] = lambda _m: None) -> str:
    """Read a Frida script, prepending the vendored frida-java-bridge bundle when it's a
    legacy script that uses the global `Java` and we're on Frida >= 17 (which dropped
    that global from the runtime). No-op on Frida <= 16, on scripts that don't touch
    `Java`, or on scripts that already bundle the bridge (e.g. frida-compile output)."""
    src = Path(path).read_text()
    if (_frida_major() >= 17 and re.search(r"\bJava\b", src)
            and "frida-java-bridge" not in src):
        log(f"prepending frida-java-bridge to {Path(path).name} (Frida {frida.__version__})")
        src = f"{_JAVA_BRIDGE.read_text()}\n{src}"
    return src


@dataclass
class CaptureResult:
    session_id: str
    flow_count: int
    secrets: int
    pcap_bytes: int


def _detach_session(session, loaded_scripts: Sequence = ()) -> None:
    """Best-effort teardown of one Frida session: unload scripts, disable child gating,
    and detach so attached app processes cannot leave forked children suspended."""
    for sc in loaded_scripts:
        try:
            sc.unload()
        except Exception:  # noqa: BLE001
            pass
    try:
        session.disable_child_gating()
    except Exception:  # noqa: BLE001
        pass
    try:
        session.detach()
    except Exception:  # noqa: BLE001
        pass


def _tcpdump_reader(stdout, q: "queue.Queue", stop: threading.Event) -> None:
    try:
        while not stop.is_set():
            # read1: return as soon as any data is available (one underlying read),
            # rather than read() which blocks until the full 64 KiB or EOF — that would
            # buffer a low-volume capture until close and defeat live decode.
            b = stdout.read1(65536)
            if not b:
                break
            q.put(("pcap", b))
    except Exception:  # noqa: BLE001
        pass


def run_capture(
    adb: AdbClient,
    package: str,
    *,
    gateway: str = "127.0.0.1:7331",
    label: str | None = None,
    url: str | None = None,
    duration: float | None = None,
    extra_scripts: Sequence[Path | str] = (),
    nflog_group: int = 30,
    mark: int = 0x2A,
    attach: bool = False,
    stop_event: threading.Event | None = None,
    on_session: Callable[[str], None] | None = None,
    log: Callable[[str], None] = print,
) -> CaptureResult:
    """Capture `package`'s traffic until `duration` elapses, `stop_event` is set, or
    Ctrl-C. Extra Frida scripts (e.g. SSL-unpinning) load alongside the keylog hook."""
    label = label or package
    uid = adb.app_uid(package)
    scripts = [_KEYLOG_SCRIPT.read_text()] + [load_script(s, log) for s in extra_scripts]
    log(f"{package} uid={uid}  scripts={1 + len(extra_scripts)}")

    chan = grpc.insecure_channel(gateway)
    ing = ig.IngestServiceStub(chan)
    # The capture's own options ride along as session metadata, as the browser sources do:
    # a bundle read back a week later otherwise says nothing about which app it recorded
    # under which uid. Strings for a person reading them, nothing parses them back.
    md = {mk.VIEWER_COLUMNS: PCAP_VIEWER_COLUMNS,
          mk.CAPTURE_ISOLATED: "true",
          mk.ANDROID_PACKAGE: package, mk.ANDROID_UID: str(uid),
          mk.ANDROID_SCRIPTS: str(1 + len(extra_scripts))}
    if url:
        md[mk.ANDROID_URL] = url
    if duration:
        md[mk.CAPTURE_DURATION_S] = f"{duration:g}"
    handle = ing.OpenSession(ip.OpenSessionRequest(
        label=label, source="android", shape=cp.SOURCE_SHAPE_PCAP, metadata=md))
    sid = handle.session_id
    max_chunk = handle.max_chunk_bytes or (1 << 20)
    log(f"session {sid}")
    if on_session is not None:
        on_session(sid)  # let a supervisor learn the session id while capture continues

    q: "queue.Queue" = queue.Queue()
    stop = threading.Event()

    add_rules, teardown_rules = nflog_rules(uid, mark, nflog_group)
    keys = {"n": 0}
    tcpdump = rt = ut = pid = device = on_child_added = None
    hook_cond = threading.Condition()
    tearing_down = False
    in_flight_hooks = 0
    hooked: set[int] = set()
    owned_pids: set[int] = set()
    sessions: dict[int, tuple] = {}
    ack: dict = {}
    result: CaptureResult | None = None

    def _finish_child_gating() -> None:
        if device is None:
            return
        with hook_cond:
            owned = set(owned_pids)
        if owned:
            try:
                for pending in device.enumerate_pending_children():
                    if getattr(pending, "parent_pid", None) in owned:
                        try:
                            device.resume(pending.pid)
                        except Exception:  # noqa: BLE001
                            pass
            except Exception:  # noqa: BLE001
                pass
        if on_child_added is not None:
            try:
                device.off("child-added", on_child_added)
            except Exception:  # noqa: BLE001
                pass
    # Everything after the NFLOG rules go in: a try/finally so the rules + tcpdump are
    # always torn down — even if Frida fails to spawn (common on locked-down devices).
    # First Ctrl-C requests a graceful stop (the loop breaks and the session is closed);
    # a second Ctrl-C raises through and aborts.
    # The interactive picker (questionary) may have left the tty in raw mode on a
    # CPR-less terminal — where ^C is a literal byte, not SIGINT — so restore canonical
    # mode before the capture, or Ctrl-C can't stop it.
    terminal.restore()
    interrupt = GracefulInterrupt()
    for rule in add_rules:
        adb.sh_root(" ".join(rule))
    with interrupt:
        try:
            # On-device tcpdump on the app's NFLOG group (as root). exec-out keeps stdout
            # raw; the device-side 2>/dev/null drops tcpdump's "listening on …" banner (it
            # would corrupt the first pcap record).
            tcpdump = subprocess.Popen(
                adb.execout_root_argv(f"tcpdump -i nflog:{nflog_group} -U -s 0 -w - 2>/dev/null"),
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
            rt = threading.Thread(target=_tcpdump_reader, args=(tcpdump.stdout, q, stop), daemon=True)
            rt.start()

            def upload():
                ack["ack"] = ing.UploadCapture(capture_chunks(sid, q, max_chunk, upload_id="android"))
            ut = threading.Thread(target=upload, daemon=True)
            ut.start()

            # Frida: hook the app's (and its <pkg>:child processes') TLS for the key.log.
            device = frida_device(adb.serial)

            def on_message(message, _data):
                if message.get("type") == "send":
                    p = message.get("payload") or {}
                    if p.get("type") == "keylog":
                        with hook_cond:
                            if tearing_down:
                                return
                            q.put(("keylog", (p["line"] + "\n").encode()))
                            keys["n"] += 1
                    elif p.get("type") == "log":
                        log(f"[frida] {p.get('message')}")
                elif message.get("type") == "error":
                    log(f"[frida-error] {message.get('description')}")

            def hook(target_pid: int) -> None:
                nonlocal in_flight_hooks
                with hook_cond:
                    if tearing_down or stop.is_set() or target_pid in hooked:
                        return
                    hooked.add(target_pid)
                    in_flight_hooks += 1
                s = None
                loaded_scripts: list = []
                try:
                    s = device.attach(target_pid)
                    with hook_cond:
                        if tearing_down or stop.is_set():
                            return
                        owned_pids.add(target_pid)
                    try:
                        s.enable_child_gating()
                    except Exception:  # noqa: BLE001
                        pass
                    for src in scripts:
                        with hook_cond:
                            if tearing_down or stop.is_set():
                                break
                        sc = s.create_script(src)
                        sc.on("message", on_message)
                        sc.load()
                        loaded_scripts.append(sc)
                    with hook_cond:
                        # Only fully initialized sessions can transfer cleanup to teardown.
                        if not tearing_down and not stop.is_set():
                            sessions[target_pid] = (s, loaded_scripts)
                            s = None
                finally:
                    if s is not None:
                        _detach_session(s, loaded_scripts)
                    with hook_cond:
                        # Keep ownership through detach so gated children can still be resumed.
                        if target_pid not in sessions and not tearing_down:
                            hooked.discard(target_pid)
                            owned_pids.discard(target_pid)
                        in_flight_hooks -= 1
                        hook_cond.notify_all()

            def on_child_added(child) -> None:
                parent_pid = getattr(child, "parent_pid", None)
                with hook_cond:
                    is_owned = parent_pid is None or parent_pid in owned_pids
                if not is_owned:
                    return
                # Child gating pauses forked children before their first instruction so we
                # hook TLS before any handshake; always resume so no process is left frozen.
                try:
                    if not stop.is_set():
                        hook(child.pid)
                except Exception as exc:  # noqa: BLE001
                    log(f"[frida] child {child.pid} hook failed: {exc}")
                finally:
                    try:
                        device.resume(child.pid)
                    except Exception:  # noqa: BLE001
                        pass

            device.on("child-added", on_child_added)

            if attach:
                target_pids = package_pids(adb, package)
                if not target_pids:
                    target_pids = [device.get_process(package).pid]
                for target_pid in target_pids:
                    hook(target_pid)
            else:
                pid = device.spawn([package])
                hook(pid)  # hook the main process before it runs
                device.resume(pid)
            if url:
                time.sleep(1.0)
                # One pre-quoted string, not separate argv: `adb shell` concatenates its
                # arguments and the *device* shell re-parses the result, so passing url as
                # its own arg gives no quoting. An unquoted url like "http://x/;reboot" (or
                # one containing &) would otherwise inject a command on the device.
                adb.shell(
                    f"am start -a android.intent.action.VIEW "
                    f"-d {shlex.quote(url)} {shlex.quote(package)}")

            def watch_children() -> None:
                # Fallback for Android :service processes spawned via Zygote (not direct
                # fork() children of the app, so child-gating does not intercept them).
                while not stop.is_set():
                    try:
                        for child_pid in package_pids(adb, package):
                            hook(child_pid)
                    except Exception:  # noqa: BLE001
                        pass
                    stop.wait(0.5)
            watch_thread = threading.Thread(target=watch_children, daemon=True)
            watch_thread.start()

            log(f"capturing {package}" + (f" (auto-stop in {duration:g}s)" if duration else " (Ctrl-C to stop)"))
            deadline = (time.monotonic() + duration) if duration else None
            while True:
                if deadline and time.monotonic() >= deadline:
                    break
                if interrupt.stopping or (stop_event and stop_event.is_set()):
                    break
                time.sleep(0.3)
        except Exception as exc:  # noqa: BLE001 — surface (don't swallow) e.g. a Frida spawn failure
            log(f"capture error: {type(exc).__name__}: {exc}")
        finally:
            stop.set()
            with hook_cond:
                tearing_down = True
                retained = list(sessions.values())
                sessions.clear()

            def cleanup_sessions() -> None:
                for session, loaded_scripts in retained:
                    _detach_session(session, loaded_scripts)
                # A late hook may still have gated children until its detach returns.
                with hook_cond:
                    hook_cond.wait_for(lambda: in_flight_hooks == 0)
                _finish_child_gating()

            # Frida can serialize even an unrelated detach behind a blocked script load.
            cleanup = threading.Thread(target=cleanup_sessions, daemon=True)
            cleanup.start()
            cleanup.join(timeout=_HOOK_TEARDOWN_TIMEOUT)
            if pid is not None:
                try:
                    (device or frida_device(adb.serial)).kill(pid)
                except Exception:  # noqa: BLE001
                    pass
            if tcpdump is not None:
                tcpdump.terminate()
            adb.sh_root("pkill tcpdump", check=False)
            for rule in teardown_rules:
                adb.sh_root(" ".join(rule), check=False)
            if tcpdump is not None:
                try:
                    tcpdump.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    tcpdump.kill()
            if rt is not None:
                rt.join(timeout=5)
            q.put(SENTINEL)
            # Drain the upload and close the session. A second Ctrl-C raises through here
            # (frida/tcpdump are already stopped) so the process exits at once.
            try:
                if ut is not None:
                    ut.join(timeout=30)
                a = ack.get("ack")
                pcap_bytes = a.pcap_received if a else 0
                if a:
                    log(f"uploaded pcap={a.pcap_received}B keylog={a.keylog_received}B ({keys['n']} secrets)")
                summary = ing.CloseSession(ip.CloseSessionRequest(session_id=sid))
                log(f"closed session {sid}: {summary.session.flow_count} flows")
                result = CaptureResult(sid, summary.session.flow_count, keys["n"], pcap_bytes)
            except KeyboardInterrupt:
                log("aborted — session left open (gateway closes it on timeout)")
                raise
    return result
