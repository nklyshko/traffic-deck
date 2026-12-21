"""A capture whose packet backend dies on startup must say so, not record nothing.

This is the failure that has cost the most time on this project: tcpdump or dumpcap
refuses its interface, exits in milliseconds, writes not even a file header, and the
session runs to completion anyway — browser opens, key-log fills, zero packets, no stated
reason. The backend always explains itself on stderr; the job here is to make sure that
explanation reaches the user instead of a terminal nobody is watching.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import subprocess
import threading

import grpc
import pytest

from capture_sdk.proto import common_pb2 as cp
from capture_sdk.proto import ingest_pb2 as ip
from capture_sdk.proto import ingest_pb2_grpc as ig
from capture_sdk.livecapture import AlreadyRunning, CaptureBackendFailed, KeylogCapture


class _FakeIngest:
    """Just enough IngestService for start(): hand out a session, note the close."""

    def __init__(self) -> None:
        self.closed: list[str] = []

    def Capture(self, chunks):
        begin = next(chunks).begin
        assert begin.shape == cp.SOURCE_SHAPE_PCAP
        assert begin.mode == ip.CAPTURE_MODE_STREAMING_LIVE
        assert begin.source == "test"
        yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="sess-1", max_chunk_bytes=1024))
        for frame in chunks:
            if frame.HasField("end"):
                self.closed.append("sess-1")
        yield ip.CaptureResponse(closed=ip.SessionSummary(session={"id": "sess-1"}))


class _FakeChannel:
    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class _Capture(KeylogCapture):
    """A capture whose backend command and browser launch are both ours to choose."""

    name = "test"

    def __init__(self, backend: list[str], program=("sleep", "30"), **kw) -> None:
        super().__init__(gateway="127.0.0.1:1", label="t", iface="lo0", **kw)
        self.backend = backend
        self.program = list(program)
        self.launched = False

    def capture_command(self, iface: str) -> list[str]:
        return self.backend

    def launch(self, keylog: str) -> subprocess.Popen:
        self.launched = True
        return subprocess.Popen(self.program)


def _wire(cap: _Capture, monkeypatch) -> _FakeIngest:
    """Replace the gRPC plumbing start() would otherwise dial."""
    ing = _FakeIngest()
    import capture_sdk.livecapture as lc

    monkeypatch.setattr(lc.grpc, "insecure_channel", lambda _t: _FakeChannel())
    monkeypatch.setattr(lc.ig, "IngestServiceStub", lambda _c: ing)
    return ing


def test_backend_that_dies_on_startup_raises_with_its_own_message(monkeypatch):
    # The shape of every real case: exits at once, having explained itself on stderr.
    cap = _Capture(["sh", "-c", "echo 'en0: You don-t have permission' >&2; exit 1"])
    ing = _wire(cap, monkeypatch)

    with pytest.raises(CaptureBackendFailed) as e:
        cap.start()

    assert "permission" in str(e.value), "the backend's own words must reach the user"
    assert "exited immediately" in str(e.value)
    assert not cap.launched, "the browser must not open for a capture that cannot record"
    assert ing.closed == ["sess-1"], "a refused start must not leave the session open"


def test_backend_that_dies_silently_still_raises(monkeypatch):
    # Nothing on stderr is still a failure; the message has to admit it has no reason.
    cap = _Capture(["sh", "-c", "exit 2"])
    _wire(cap, monkeypatch)

    with pytest.raises(CaptureBackendFailed, match="without saying why"):
        cap.start()


def test_a_healthy_backend_is_not_refused(monkeypatch):
    # The guard costs a fraction of a second at every start, so it must never fire on a
    # backend that is merely quiet — a capture recording an idle interface writes nothing
    # for a while either.
    cap = _Capture(["sh", "-c", "sleep 5"])
    _wire(cap, monkeypatch)

    sid = cap.start()
    try:
        assert sid == "sess-1"
        assert cap.launched, "the browser launches once the backend is recording"
    finally:
        cap.stop()


def test_backend_stderr_is_echoed_on(monkeypatch, capfd):
    # Kept *and* echoed: a supervised source's log is where this is read after the fact.
    cap = _Capture(["sh", "-c", "echo 'tcpdump: pktap,en0: No such device' >&2; exit 1"])
    _wire(cap, monkeypatch)

    with pytest.raises(CaptureBackendFailed):
        cap.start()
    assert "No such device" in capfd.readouterr().err


def test_start_grace_is_short_enough_to_not_be_felt():
    # A guard that made every capture visibly slower would get removed, and the failure it
    # catches would come back.
    from capture_sdk.livecapture import _LAUNCH_GRACE, _START_GRACE

    assert _START_GRACE <= 0.5
    assert _LAUNCH_GRACE <= 0.5


def test_a_program_that_hands_off_and_exits_is_refused(monkeypatch):
    """The Firefox case: a browser launched against a profile another instance holds hands
    its arguments over and exits — status 0, silent, in a fraction of a second. Without this
    the capture tears itself down and leaves a one-second session with no stated reason."""
    cap = _Capture(["sh", "-c", "sleep 5"], program=["sh", "-c", "exit 0"])
    ing = _wire(cap, monkeypatch)

    with pytest.raises(AlreadyRunning) as e:
        cap.start()

    assert "handed off" in str(e.value)
    assert "temporary profile" in str(e.value), "the message has to say what to do instead"
    assert ing.closed == ["sess-1"], "the refused capture must not be left recording"
    assert cap._dump.poll() is not None, "dumpcap has to be stopped with it"


def test_a_program_that_keeps_running_is_not_refused(monkeypatch):
    cap = _Capture(["sh", "-c", "sleep 5"])
    _wire(cap, monkeypatch)

    assert cap.start() == "sess-1"
    try:
        assert cap._proc.poll() is None
    finally:
        cap.stop()


@pytest.mark.parametrize("startup", [True, False])
def test_stream_failure_stops_capture(monkeypatch, startup):
    cap = _Capture(["sleep", "30"])
    ing = _wire(cap, monkeypatch)
    failure = RuntimeError("upload rejected")
    fail = threading.Event()
    if startup:
        fail.set()

    def upload(chunks):
        begin = next(chunks).begin
        assert begin.shape == cp.SOURCE_SHAPE_PCAP
        assert begin.mode == ip.CAPTURE_MODE_STREAMING_LIVE
        assert begin.source == "test"
        if not startup:
            yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="sess-1", max_chunk_bytes=1024))
        assert fail.wait(5)
        raise failure

    monkeypatch.setattr(ing, "Capture", upload)
    with pytest.raises(RuntimeError) as caught:
        cap.start()
        assert not startup
        external = threading.Event()
        fail.set()
        watchdog = threading.Timer(3, external.set)
        watchdog.start()
        try:
            cap.wait(external)
        finally:
            watchdog.cancel()
        assert not external.is_set()
        cap.stop()
    assert caught.value is failure
    assert cap._chan.closed
    if startup:
        assert not cap.launched
        return
    with pytest.raises(RuntimeError) as repeated:
        cap.stop()
    assert repeated.value is failure
    assert cap._proc.poll() is not None and cap._dump.poll() is not None
    assert not cap._rt.is_alive() and not cap._kt.is_alive()


def test_open_timeout_never_launches_target(monkeypatch):
    cap = _Capture(["sleep", "30"])
    ing = _wire(cap, monkeypatch)

    def stalled(chunks):
        next(chunks)
        assert next(chunks).HasField("end")
        yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="late", max_chunk_bytes=1))

    monkeypatch.setattr(ing, "Capture", stalled)
    monkeypatch.setattr("capture_sdk.upload._OPEN_TIMEOUT", 0.05)
    with pytest.raises(TimeoutError, match="open"):
        cap.start()
    cap._ut.join(timeout=2)
    assert not cap._ut.is_alive() and not cap.launched
    assert cap._chan.closed and not Path(cap.keylog).parent.exists()


def test_missing_summary_is_not_success(monkeypatch):
    cap = _Capture(["sleep", "30"])
    ing = _wire(cap, monkeypatch)

    def upload(chunks):
        next(chunks)
        yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="sess-1", max_chunk_bytes=1024))
        for _ in chunks:
            pass

    monkeypatch.setattr(ing, "Capture", upload)
    cap.start()
    with pytest.raises(RuntimeError, match="capture summary"):
        cap.stop()
    assert cap._dump.poll() is not None


def test_failed_program_stop_releases_upload(monkeypatch):
    cap = _Capture(["sleep", "30"])
    _wire(cap, monkeypatch)
    cap.start()
    error = OSError("program termination failed")

    def fail():
        raise error

    monkeypatch.setattr(cap._proc, "terminate", fail)
    monkeypatch.setattr(cap._ut, "finish", lambda *_: pytest.fail("abort must not wait for a summary"))
    try:
        for _ in range(2):
            with pytest.raises(OSError) as exc:
                cap.stop()
            assert exc.value is error
        assert cap._chan.closed and cap._stop.is_set()
        assert cap._dump.poll() is not None
        assert not Path(cap.keylog).parent.exists()
        cap._ut.join(timeout=2)
        assert not cap._ut.is_alive()
    finally:
        for proc in (cap._proc, cap._dump):
            proc.kill()
            proc.wait(timeout=2)
        cap._stop.set()
        if cap._ut.is_alive():
            cap._q.put(ip.CaptureEnd())


def test_stop_timeout_survives_late_summary(monkeypatch):
    cap = _Capture(["sleep", "30"])
    ing = _wire(cap, monkeypatch)
    release = threading.Event()
    capture = ing.Capture

    def delayed(chunks):
        responses = capture(chunks)
        yield next(responses)
        assert release.wait(5)
        yield from responses

    monkeypatch.setattr(ing, "Capture", delayed)
    cap.start()
    monkeypatch.setattr(cap._ut._drained, "wait", lambda timeout: False)
    try:
        with pytest.raises(TimeoutError) as first:
            cap.stop()
        with pytest.raises(TimeoutError) as pending:
            cap.stop()
        assert pending.value is first.value
    finally:
        release.set()
        cap._ut.join(timeout=3)
    assert cap._ut.summary is not None
    with pytest.raises(TimeoutError) as late:
        cap.stop()
    assert late.value is first.value
    assert ing.closed == ["sess-1"] and cap._q.empty()


@pytest.mark.parametrize("stall", ["summary", "status"])
def test_cancel_finalization_releases_concurrent_stops(stall):
    waiting, cancelled = threading.Event(), threading.Event()

    class Gateway(ig.IngestServiceServicer):
        def Capture(self, requests, context):
            next(requests)
            yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="s", max_chunk_bytes=1024))
            assert list(requests)[-1].HasField("end")
            context.add_callback(cancelled.set)
            if stall == "status":
                yield ip.CaptureResponse(closed=ip.SessionSummary(session={"id": "s"}))
            waiting.set()
            cancelled.wait(5)

    with ThreadPoolExecutor(max_workers=3) as pool:
        server = grpc.server(pool)
        ig.add_IngestServiceServicer_to_server(Gateway(), server)
        port = server.add_insecure_port("127.0.0.1:0")
        server.start()
        try:
            cap = _Capture(["sleep", "30"])
            cap.gateway = f"127.0.0.1:{port}"
            cap.start()
            first = pool.submit(cap.stop)
            assert waiting.wait(3)
            second = pool.submit(cap.stop)
            cap.cancel_finalization()
            assert cancelled.wait(2)
            error = first.exception(timeout=2)
            assert isinstance(error, grpc.RpcError) and error.code() == grpc.StatusCode.CANCELLED
            assert second.exception(timeout=2) is error
            with pytest.raises(grpc.RpcError) as repeated:
                cap.stop()
            assert repeated.value is error
        finally:
            server.stop(None).wait()


def test_concurrent_stop_shares_one_summary(monkeypatch):
    cap = _Capture(["sleep", "30"])
    ing = _wire(cap, monkeypatch)
    cap.start()
    draining = threading.Event()
    release = threading.Event()
    finish = cap._ut.finish

    def paused(metadata):
        draining.set()
        assert release.wait(5)
        return finish(metadata)

    monkeypatch.setattr(cap._ut, "finish", paused)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(cap.stop)
        assert draining.wait(3)
        second = pool.submit(cap.stop)
        release.set()
        summary = first.result(timeout=3)
        assert summary.session.id == "sess-1"
        assert second.result(timeout=3) is summary
    cap.cancel_finalization()
    assert cap.stop() is summary
    assert ing.closed == ["sess-1"] and cap._q.empty()
