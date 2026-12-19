"""Tests for capture_android.capture teardown around Frida child gating."""

from __future__ import annotations

import importlib
import sys
import threading
import types
from types import SimpleNamespace

import pytest


@pytest.fixture
def capture_mod(monkeypatch):
    if "frida" not in sys.modules:
        fake_frida = types.ModuleType("frida")
        fake_frida.__version__ = "16.7.19"
        monkeypatch.setitem(sys.modules, "frida", fake_frida)
    return importlib.import_module("capture_android.capture")


class _FakeScript:
    def __init__(self, session: "_FakeSession") -> None:
        self.session = session
        self.unloaded = False

    def on(self, _event, cb) -> None:
        self.on_message = cb

    def load(self) -> None:
        cb = self.session.device.on_script_load
        if cb is not None:
            cb(self)

    def unload(self) -> None:
        self.unloaded = True
        self.session.device.events.append(("unload", self.session.pid))


class _FakeSession:
    def __init__(self, device: "_FakeDevice", pid: int) -> None:
        self.device = device
        self.pid = pid
        self.child_gating = False
        self.detached = False
        self.scripts: list[_FakeScript] = []

    def enable_child_gating(self) -> None:
        self.child_gating = True
        self.device.events.append(("enable_child_gating", self.pid))

    def disable_child_gating(self) -> None:
        cb = self.device.on_before_disable_gating
        if cb is not None:
            cb(self)
        self.child_gating = False
        self.device.events.append(("disable_child_gating", self.pid))

    def create_script(self, _src: str) -> _FakeScript:
        sc = _FakeScript(self)
        self.scripts.append(sc)
        return sc

    def detach(self) -> None:
        self.detached = True
        self.child_gating = False
        self.device.events.append(("detach", self.pid))


class _FakeDevice:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.events: list[tuple] = []
        self.sessions: list[_FakeSession] = []
        self.callbacks: list = []
        self.paused_children: dict[int, int] = {}
        self.resumed_children: list[int] = []
        self.on_attach = None
        self.on_script_load = None
        self.on_before_disable_gating = None

    def on(self, event: str, cb) -> None:
        assert event == "child-added"
        with self.lock:
            self.callbacks.append(cb)
            self.events.append(("on", event))

    def off(self, event: str, cb) -> None:
        assert event == "child-added"
        with self.lock:
            if cb in self.callbacks:
                self.callbacks.remove(cb)
            self.events.append(("off", event))

    def attach(self, pid: int) -> _FakeSession:
        if self.on_attach is not None:
            self.on_attach(pid)
        s = _FakeSession(self, pid)
        with self.lock:
            self.sessions.append(s)
            self.events.append(("attach", pid))
        return s

    def resume(self, pid: int) -> None:
        with self.lock:
            self.paused_children.pop(pid, None)
            self.resumed_children.append(pid)
            self.events.append(("resume", pid))

    def enumerate_pending_children(self):
        with self.lock:
            return [SimpleNamespace(pid=p, parent_pid=pp) for p, pp in sorted(self.paused_children.items())]

    def spawn_app_child(self, child_pid: int, parent_pid: int | None = None) -> None:
        """Simulate the attached Android app forking a child process.

        If any retained session is still attached with child gating enabled, Frida
        suspends the child until a registered child-added callback (or explicit resume)
        resumes it.
        """
        with self.lock:
            gated_sessions = [s for s in self.sessions if not s.detached and s.child_gating]
            gated = bool(gated_sessions)
            cbs = list(self.callbacks)
            if gated:
                pp = parent_pid if parent_pid is not None else gated_sessions[0].pid
                self.paused_children[child_pid] = pp
        if gated:
            child = SimpleNamespace(pid=child_pid, parent_pid=pp)
            for cb in cbs:
                cb(child)


class _FakeStdout:
    def __init__(self) -> None:
        self._closed = threading.Event()

    def read1(self, _n: int) -> bytes:
        self._closed.wait(timeout=5)
        return b""

    def close(self) -> None:
        self._closed.set()


class _FakeTcpdump:
    def __init__(self) -> None:
        self.stdout = _FakeStdout()

    def terminate(self) -> None:
        self.stdout.close()

    def wait(self, timeout=None) -> int:
        return 0

    def kill(self) -> None:
        self.stdout.close()


class _FakeAdb:
    serial = "emulator-5554"

    def app_uid(self, _pkg: str) -> int:
        return 10123

    def sh_root(self, _cmd: str, check: bool = True) -> str:
        return ""

    def execout_root_argv(self, cmd: str) -> list[str]:
        return ["adb", "exec-out", cmd]


class _FakeIngestStub:
    def __init__(self, on_upload_drain=None) -> None:
        self.on_upload_drain = on_upload_drain

    def OpenSession(self, _req):
        return SimpleNamespace(session_id="sess-1", max_chunk_bytes=1 << 20)

    def UploadCapture(self, chunks):
        for _ in chunks:
            pass
        if self.on_upload_drain is not None:
            self.on_upload_drain()
        return SimpleNamespace(pcap_received=128, keylog_received=0)

    def CloseSession(self, _req):
        return SimpleNamespace(session=SimpleNamespace(flow_count=1))


def _patch_capture_deps(monkeypatch, capture, device: _FakeDevice, stub: _FakeIngestStub, pids_fn):
    monkeypatch.setattr(capture.grpc, "insecure_channel", lambda _gw: object())
    monkeypatch.setattr(capture.ig, "IngestServiceStub", lambda _ch: stub)
    monkeypatch.setattr(capture, "frida_device", lambda _serial: device)
    monkeypatch.setattr(capture, "package_pids", lambda _adb, _pkg: pids_fn())
    monkeypatch.setattr(capture.subprocess, "Popen", lambda *a, **kw: _FakeTcpdump())
    monkeypatch.setattr(capture.terminal, "restore", lambda: None)
    monkeypatch.setattr(capture, "GracefulInterrupt", _NoopCtx)


class _NoopCtx:
    stopping = False

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_attach_teardown_disables_gating_and_detaches_before_removing_handler_and_draining(monkeypatch, capture_mod):
    capture = capture_mod
    device = _FakeDevice()
    drain_started = threading.Event()
    release_drain = threading.Event()

    mid_teardown_spawned = False

    def spawn_during_teardown(session: _FakeSession) -> None:
        nonlocal mid_teardown_spawned
        if not mid_teardown_spawned:
            mid_teardown_spawned = True
            # Child forked while gating is still being disabled must be resumed by the
            # still-registered handler, without attaching a new hook.
            device.spawn_app_child(3001)

    device.on_before_disable_gating = spawn_during_teardown

    def on_upload_drain() -> None:
        drain_started.set()
        # App forks another child while uploads are still draining.
        device.spawn_app_child(3002)
        release_drain.wait(timeout=5)

    stub = _FakeIngestStub(on_upload_drain=on_upload_drain)
    _patch_capture_deps(monkeypatch, capture, device, stub, lambda: [1001, 1002])

    stop_event = threading.Event()
    result_box: dict = {}

    def runner() -> None:
        result_box["res"] = capture.run_capture(
            _FakeAdb(), "com.example.app", attach=True, stop_event=stop_event, log=lambda _m: None,
        )

    t = threading.Thread(target=runner, daemon=True)
    t.start()

    # Wait until both initial PIDs are attached with child gating enabled, then stop.
    deadline = threading.Event()
    while len(device.sessions) < 2:
        deadline.wait(0.01)
    stop_event.set()

    assert drain_started.wait(timeout=5), "upload drain never started"
    # While draining is still in progress, neither mid-teardown nor mid-drain children may be paused.
    assert device.paused_children == {}
    assert all(s.detached and not s.child_gating for s in device.sessions)
    release_drain.set()

    t.join(timeout=5)
    assert not t.is_alive()
    assert result_box["res"].session_id == "sess-1"

    # Child 3001 was resumed during teardown without being hooked; 3002 was never gated at all.
    assert 3001 in device.resumed_children
    assert all(s.pid not in (3001, 3002) for s in device.sessions)
    assert device.paused_children == {}

    # Gating must be disabled and sessions detached BEFORE removing the child-added handler.
    off_idx = device.events.index(("off", "child-added"))
    for pid in (1001, 1002):
        assert device.events.index(("disable_child_gating", pid)) < off_idx
        assert device.events.index(("detach", pid)) < off_idx


def test_in_flight_hook_during_teardown_detaches_instead_of_leaving_gating_active(monkeypatch, capture_mod):
    capture = capture_mod
    device = _FakeDevice()
    child_attach_entered = threading.Event()
    release_child_attach = threading.Event()
    pids = [2001]

    def on_attach(pid: int) -> None:
        if pid == 2002:
            child_attach_entered.set()
            release_child_attach.wait(timeout=5)

    device.on_attach = on_attach
    stub = _FakeIngestStub()
    _patch_capture_deps(monkeypatch, capture, device, stub, lambda: list(pids))

    stop_event = threading.Event()
    t = threading.Thread(
        target=capture.run_capture,
        args=(_FakeAdb(), "com.example.app"),
        kwargs={"attach": True, "stop_event": stop_event, "log": lambda _m: None},
        daemon=True,
    )
    t.start()

    wait = threading.Event()
    while len(device.sessions) < 1:
        wait.wait(0.01)

    # Expose a second PID for watch_children to attach, then begin teardown while attach is in flight.
    pids.append(2002)
    assert child_attach_entered.wait(timeout=5), "watch_children never started attaching 2002"
    stop_event.set()
    wait.wait(0.05)  # give finally: a moment to enter wait_for(in_flight_hooks == 0)
    release_child_attach.set()

    t.join(timeout=5)
    assert not t.is_alive()

    # Both the initial session and the in-flight late session must be detached before handler removal.
    assert {s.pid for s in device.sessions} == {2001, 2002}
    assert all(s.detached and not s.child_gating for s in device.sessions)
    off_idx = device.events.index(("off", "child-added"))
    assert device.events.index(("disable_child_gating", 2002)) < off_idx
    assert device.events.index(("detach", 2002)) < off_idx


@pytest.mark.parametrize("blocked_pid", [2001, 2002])
def test_blocked_script_load_outlasting_teardown_timeout_keeps_handler_until_done(monkeypatch, capture_mod, blocked_pid):
    capture = capture_mod
    monkeypatch.setattr(capture, "_HOOK_TEARDOWN_TIMEOUT", 0.05)

    device = _FakeDevice()
    load_entered = threading.Event()
    release_load = threading.Event()
    pids = [2001]

    def on_script_load(sc: _FakeScript) -> None:
        if sc.session.pid == 2002 and len(sc.session.scripts) == 2:
            load_entered.set()
            release_load.wait(timeout=5)

    detach_entered = threading.Event()
    release_detach = threading.Event()
    handler_removed = threading.Event()
    detach = _FakeSession.detach
    off = device.off

    def blocking_detach(session):
        if session.pid == blocked_pid:
            detach_entered.set()
            release_detach.wait(timeout=10)
        detach(session)

    def track_off(event, cb):
        off(event, cb)
        handler_removed.set()

    monkeypatch.setattr(_FakeSession, "detach", blocking_detach)
    device.off = track_off
    device.on_script_load = on_script_load
    drained = threading.Event()
    stub = _FakeIngestStub(on_upload_drain=drained.set)
    uploads = capture.queue.Queue()
    monkeypatch.setattr(capture, "queue", SimpleNamespace(Queue=lambda: uploads))
    monkeypatch.setattr(capture, "load_script", lambda src, log: src)
    _patch_capture_deps(monkeypatch, capture, device, stub, lambda: list(pids))

    stop_event = threading.Event()
    t = threading.Thread(
        target=capture.run_capture,
        args=(_FakeAdb(), "com.example.app"),
        kwargs={"attach": True, "extra_scripts": ["blocked"], "stop_event": stop_event, "log": lambda _m: None},
        daemon=True,
    )
    t.start()

    wait = threading.Event()
    while len(device.sessions) < 1:
        wait.wait(0.01)

    pids.append(2002)
    assert load_entered.wait(timeout=5), "watch_children never reached sc.load() for 2002"
    stop_event.set()

    try:
        t.join(timeout=2)
        assert not t.is_alive()
        assert drained.is_set()
        first = device.sessions[1].scripts[0]
        assert not first.unloaded
        first.on_message({"type": "send", "payload": {"type": "keylog", "line": "late"}}, None)
        assert uploads.empty()
        if blocked_pid == 2001:
            assert detach_entered.wait(timeout=2)
        else:
            assert not detach_entered.is_set()
            assert device.sessions[0].detached
        assert len(device.callbacks) == 1
        device.spawn_app_child(3099, parent_pid=2002)
        assert 3099 in device.resumed_children
        assert 3099 not in device.paused_children

        release_load.set()
        assert detach_entered.wait(timeout=2)
        assert not handler_removed.is_set()
    finally:
        release_load.set()
        release_detach.set()
    assert handler_removed.wait(timeout=2)
    assert device.callbacks == []
    for session in device.sessions:
        assert device.events.count(("detach", session.pid)) == 1
        assert all(script.unloaded for script in session.scripts)


def test_teardown_ignores_unrelated_pending_child(monkeypatch, capture_mod):
    capture = capture_mod
    device = _FakeDevice()
    stub = _FakeIngestStub()
    _patch_capture_deps(monkeypatch, capture, device, stub, lambda: [1001])

    stop_event = threading.Event()
    t = threading.Thread(
        target=capture.run_capture,
        args=(_FakeAdb(), "com.example.app"),
        kwargs={"attach": True, "stop_event": stop_event, "log": lambda _m: None},
        daemon=True,
    )
    t.start()

    wait = threading.Event()
    while len(device.sessions) < 1:
        wait.wait(0.01)

    def fail_attach(pid):
        raise RuntimeError(f"PID {pid} exited")

    device.on_attach = fail_attach
    device.spawn_app_child(9999, parent_pid=1001)
    assert 9999 in device.resumed_children
    # An unrelated app can reuse a PID after a failed attach.
    device.spawn_app_child(8888, parent_pid=9999)
    assert 8888 not in device.resumed_children
    with device.lock:
        device.paused_children[7777] = 1001  # owned

    stop_event.set()
    t.join(timeout=5)
    assert not t.is_alive()

    assert 7777 in device.resumed_children
    assert 7777 not in device.paused_children
    assert 8888 not in device.resumed_children
    assert device.paused_children == {8888: 9999}
