"""The dumpcap + `SSLKEYLOGFILE` capture engine, shared by the tools that launch a
TLS-key-logging program and record the interface it talks on.

[KeylogCapture][capture_sdk.livecapture.KeylogCapture] owns one capture's machinery: open
a gateway session, start dumpcap, launch the program, stream the pcap + key.log over
`Capture`, and tear it all down on stop. A tool subclasses it and implements
[launch][capture_sdk.livecapture.KeylogCapture.launch] — the only genuinely
program-specific step (Chrome takes a `--ssl-key-log-file` flag, Firefox reads the
`SSLKEYLOGFILE` environment variable, and each has its own profile flags).

It is split start / wait / stop so a CLI can block on it (until the program exits) while
a serve-mode source starts it, returns the session id, and lets it run in the background.
"""

from __future__ import annotations

import abc
import collections
from contextlib import suppress
import math
import os
import queue
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time

import grpc

from capture_sdk import dumpcap as dumpcap_mod
from capture_sdk import metadata_keys as mk
from capture_sdk.proto import common_pb2 as cp
from capture_sdk.proto import ingest_pb2 as ip
from capture_sdk.proto import ingest_pb2_grpc as ig
from capture_sdk.upload import UploadThread
from capture_sdk.viewer import PCAP_VIEWER_COLUMNS

#: How long to give the capture backend to fail before assuming it started. One that cannot
#: open its interface exits at once; one that started is still running well inside this.
_START_GRACE = 0.3

#: Lines of the backend's stderr kept for the error message. Enough for the real complaint
#: plus the usage text some tools print after it.
_MAX_KEPT_STDERR = 20

#: How long to give the launched program to hand off before assuming it is really running.
#: A browser that handed its arguments to an instance already holding the profile is gone
#: in under a fifth of a second (measured: 0.17s); one that started is up for minutes. The
#: wait cannot be cut short, since being alive at 50ms proves nothing about 170ms — so it is
#: paid at every start, which is why it stays this close to the measurement.
_LAUNCH_GRACE = 0.5


class CaptureBackendFailed(RuntimeError):
    """The packet-capture backend exited on startup instead of recording. Carries what it
    printed, which is the only place the reason is ever stated."""


class AlreadyRunning(RuntimeError):
    """The browser was already running on the profile we were asked to capture, so our
    launch handed off to that instance and recorded nothing. Carries an actionable message.

    Lives here rather than beside one browser's runner because both ways of finding out are
    general: a preflight on the profile lock before launching (ChromeCapture.start), and the
    launched process exiting at once (KeylogCapture._fail_if_program_died)."""


def _stderr_thread(stderr, kept: collections.deque) -> None:
    """Keep the backend's stderr and echo it on, so it is both reportable and logged."""
    try:
        for line in iter(stderr.readline, b""):
            text = line.decode("utf-8", "replace")
            kept.append(text)
            sys.stderr.write(text)
        sys.stderr.flush()
    except (OSError, ValueError):
        pass


def wait_for_stop(proc: subprocess.Popen, duration: float | None, stop: threading.Event,
                  external: threading.Event | None = None) -> None:
    """Block until `proc` exits, `duration` elapses, or a stop is requested. Polls so the
    request is seen promptly without a handler having to raise — keeping teardown intact."""
    deadline = (time.monotonic() + duration) if duration else None
    while proc.poll() is None:
        if stop.is_set() or (external and external.is_set()) or (deadline and time.monotonic() >= deadline):
            break
        time.sleep(0.2)


def _reader_thread(stdout, q: queue.Queue, stop: threading.Event) -> None:
    """Stream dumpcap's pcap bytes (stdout) into the queue."""
    try:
        while not stop.is_set():
            # read1: return as soon as any data is available (one underlying read), rather
            # than read() which blocks until the full 64 KiB or EOF. On a quiet capture
            # that block takes minutes to fill, and until it does the gateway has no
            # packets: requests sit in the viewer counting up a duration that never
            # arrives, and the whole tail lands at once when the capture stops. `-U` on
            # the sniffer does not help — it flushes into the pipe we then sit on.
            b = stdout.read1(65536)
            if not b:
                break
            q.put(("pcap", b))
    except Exception:  # noqa: BLE001
        pass


def _keylog_thread(path: str, q: queue.Queue, stop: threading.Event) -> None:
    """Tail the SSLKEYLOGFILE and stream new bytes into the queue."""
    while not os.path.exists(path) and not stop.is_set():
        time.sleep(0.1)
    if not os.path.exists(path):
        return
    # Under pktap this tail runs as root, inside a directory the invoking user owns (it was
    # handed to them so the browser can write the key-log). Open no-follow and insist on a
    # regular file: otherwise the user could swap key.log for a symlink to a root-only file
    # (which would be read and uploaded) or for a FIFO/device that blocks or never ends.
    try:
        # O_NONBLOCK so opening a FIFO returns instead of waiting for a writer; it does not
        # change reads of the regular file we then insist on.
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        print(f"key-log: not reading {path}: {exc}", file=sys.stderr, flush=True)
        return
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        print(f"key-log: not reading {path}: not a regular file", file=sys.stderr, flush=True)
        return
    with os.fdopen(fd, "rb") as f:
        while True:
            b = f.read()
            if b:
                q.put(("keylog", b))
            if stop.is_set():
                break
            if not b:
                time.sleep(0.1)
        if b := f.read():
            q.put(("keylog", b))


class KeylogCapture(abc.ABC):
    """One live pcap + key.log capture. `start` opens the session and launches everything
    (returns the session id, non-blocking); `wait` blocks until the launched program exits /
    the duration elapses / stop is requested; `stop` tears down and closes the session
    (idempotent).

    Every capture of this kind is `SOURCE_SHAPE_PCAP` by construction — it streams packets
    for the gateway to decode — so subclasses declare only their `name`."""

    #: The tool's own name, recorded as the session's provenance and used to name this
    #: capture's upload stream and its keylog tempdir.
    name: str = "capture"

    #: (uid, gid) to run the launched program as, when the capture itself needs privilege
    #: the program must not inherit — macOS pktap needs root, but a browser launched as
    #: root would use root's home and profile. None (the default) launches as we are.
    run_as: tuple[int, int] | None = None

    def __init__(self, *, gateway: str, label: str, iface: str | None = None,
                 dumpcap: str | None = None, capture_filter: str = "",
                 duration: float | None = None, keylog_dir: str | None = None) -> None:
        self.gateway = gateway
        self.label = label
        self.iface = iface
        self.dumpcap = dumpcap
        self.capture_filter = capture_filter
        # A non-finite duration (nan/inf, which float("nan")/float("inf") produce from a
        # param) silently disables auto-stop: the deadline comparison is never true. Treat
        # anything not finite and positive as "no limit" so the behaviour is explicit.
        self.duration = duration if (duration and math.isfinite(duration) and duration > 0) else None
        self.keylog_dir = keylog_dir

        self.session_id: str | None = None
        self.keylog: str | None = None
        self._proc: subprocess.Popen | None = None  # the launched program; None until launch()
        self._stop = threading.Event()
        self._q: queue.Queue = queue.Queue()
        self._stop_result: ip.SessionSummary | BaseException | None = None
        self._teardown_lock = threading.Lock()

    # --- implement this ------------------------------------------------------

    @abc.abstractmethod
    def launch(self, keylog: str) -> subprocess.Popen:
        """Start the program under capture, making it write its TLS secrets to `keylog`.
        Called once the capture is recording, so nothing is missed."""

    def capture_command(self, iface: str) -> list[str]:
        """The packet-capture command, streaming a pcap to stdout. The default records the
        whole interface with dumpcap; a source that captures more narrowly (macOS pktap,
        which filters by process) overrides this."""
        cmd = [self.dumpcap or dumpcap_mod.binary(), "-i", iface, "-P", "-w", "-", "-q"]
        if self.capture_filter:
            cmd += ["-f", self.capture_filter]
        return cmd

    def open_metadata(self) -> dict[str, str]:
        """How this capture was configured, recorded on the session at `CaptureBegin`.

        A bundle otherwise says what was captured and never how it was produced: which
        browser, which profile, whether anything was asked to auto-stop. Those are known
        before the first packet, so they go on at open — the other half, for what only the
        running capture learns, is `close_metadata`.

        The values are strings for a person reading the session back, not for anything to
        parse: nothing in the gateway or the viewers interprets them (`capture.pids` is the
        one exception, and it is reported at close). Subclasses add their own and keep these."""
        md = {}
        if self.duration:
            md[mk.CAPTURE_DURATION_S] = f"{self.duration:g}"
        return md

    def close_metadata(self) -> dict[str, str]:
        """Metadata to attach to `CaptureEnd` — what this capture learned while running.

        The metadata passed at `CaptureBegin` states intent, and has to: the gateway needs it
        before any packets arrive. This is the other half, for facts that only exist once
        the capture is under way and may still change during it — the macOS per-process
        source reports the pids its browser's network process used, which it discovers by
        watching, and which grow if that process is replaced.

        Empty by default: a source with nothing to add says nothing."""
        return {}

    # --- lifecycle -----------------------------------------------------------

    def start(self) -> str:
        """Open the session, spawn dumpcap + upload threads, launch the program. Returns
        the session id while capture continues."""
        self._start_recording()
        self._fail_if_program_died()
        return self.session_id

    def _start_recording(self) -> None:
        """The part of start that spawns the processes. Kept apart because it is the only
        part a privileged subclass must serialize (pktap's root work); the launch-grace
        wait after it needs no privilege."""
        iface = self.iface or dumpcap_mod.default_interface()
        keydir = tempfile.mkdtemp(prefix=f"{self.name}-keylog-", dir=self.keylog_dir)
        if self.run_as:
            # The program writes the keylog as that user; we tail it as ourselves. mkdtemp
            # made it 0700 and ours, so hand it over or the secrets never get written.
            #
            # fchown through an O_NOFOLLOW|O_DIRECTORY handle, not os.chown(path): under
            # pktap this runs as root and keylog_dir is the invoking user's own temp dir,
            # which they can write to. A path-based chown there is a TOCTOU — the user can
            # swap the fresh dir for a symlink to a root-owned target between mkdtemp and
            # the chown and have root chown that target to them. Opening the dir handle
            # no-follow refuses the swapped symlink instead of following it.
            dfd = os.open(keydir, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fchown(dfd, *self.run_as)
            finally:
                os.close(dfd)
        self.keylog = os.path.join(keydir, "key.log")

        begin = ip.CaptureBegin(
            label=self.label, source=self.name, shape=cp.SOURCE_SHAPE_PCAP,
            mode=ip.CAPTURE_MODE_STREAMING_LIVE,
            metadata={mk.VIEWER_COLUMNS: PCAP_VIEWER_COLUMNS,
                      mk.CAPTURE_IFACE: iface, **self.open_metadata()})
        dump_cmd = self.capture_command(iface)
        self._chan = grpc.insecure_channel(self.gateway)
        try:
            self._ut = UploadThread(ig.IngestServiceStub(self._chan), begin, self._q, self._stop)
            self._ut.start()
            self.session_id = self._ut.handle.session_id
        except BaseException:
            self._chan.close()
            shutil.rmtree(keydir, ignore_errors=True)
            raise

        # stderr is captured rather than discarded or merely inherited: it is the only
        # place a capture backend says why it produced nothing (a bad filter, a device it
        # cannot open, an unsupported link type). Discarding it turned every such failure
        # into a silent zero-byte capture; inheriting it only helps when someone is
        # watching the terminal this source was started in, which for a serve-mode source
        # started by hand under sudo is nobody. The lines are echoed on as well as kept,
        # so they still reach this source's log when supervised.
        try:
            self._dump = subprocess.Popen(dump_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        except BaseException:
            self._abort_start()
            raise
        self._dump_err: collections.deque[str] = collections.deque(maxlen=_MAX_KEPT_STDERR)
        self._et = threading.Thread(target=_stderr_thread, args=(self._dump.stderr, self._dump_err),
                                    daemon=True)
        self._et.start()
        self._fail_if_capture_died(dump_cmd)

        self._rt = threading.Thread(target=_reader_thread, args=(self._dump.stdout, self._q, self._stop), daemon=True)
        self._kt = threading.Thread(target=_keylog_thread, args=(self.keylog, self._q, self._stop), daemon=True)
        self._rt.start()
        self._kt.start()

        try:
            if self._ut.error is not None:
                raise self._ut.error
            self._proc = self.launch(self.keylog)
        except BaseException:
            # dumpcap, the reader/keylog threads and the upload are all already running. If
            # the program fails to launch (a stale binary path, no permission), tear them
            # down and close the session — otherwise a whole-interface capture would stream
            # to an open session forever with no way to stop it (serve mode never registered
            # this capture, so nothing else can).
            with suppress(Exception):
                self.stop()
            raise

    def _fail_if_program_died(self) -> None:
        """Refuse a capture whose program exited instead of running under it.

        A browser launched against a profile another instance already holds does not
        complain: it hands its arguments to that instance and exits — status 0, nothing on
        stderr, in under a fifth of a second. `wait` is waiting on that process, so the
        capture tears itself down at once, and what the user gets is a one-second session
        holding twenty packets, no flows and no stated reason.

        Chrome preflights the case it can read (`ChromeCapture.start`, via the singleton
        lock). This catches it for every program, including the ones where there is nothing
        to read beforehand: on macOS Firefox leaves no lock file at all, only a `.parentlock`
        that is present whether or not it is running.

        Torn down through `stop`, so nothing keeps recording and the session is closed
        rather than left open."""
        if self._stop.wait(_LAUNCH_GRACE) and self._ut.error is not None:
            self.stop()
        if self._proc.poll() is None:
            return
        rc = self._proc.returncode
        self.stop()
        raise AlreadyRunning(
            f"{self.name} exited immediately (status {rc}) instead of running under "
            f"capture — it handed off to a copy already running on this profile, which logs "
            f"no TLS keys. Quit it fully (Cmd+Q on macOS; closing the windows is not "
            f"enough) and retry, or capture with a temporary profile.")

    def _fail_if_capture_died(self, cmd: list[str]) -> None:
        """Refuse a capture whose backend exited on startup, quoting what it said.

        A backend that cannot open its interface — no privilege, no such device, a filter
        the kernel rejects — exits within milliseconds and writes nothing at all, not even
        a pcap file header. Without this the session runs to completion anyway: the browser
        opens, the user browses, the key-log fills, and the result is a closed session with
        zero packets and no stated reason. That failure has cost more time on this project
        than any other, so it is worth a fraction of a second at every start to turn it into
        an error that names itself.

        The session is closed before raising, so a refused start leaves no session stuck
        open behind it."""
        if self._dump.poll() is None:
            time.sleep(_START_GRACE)
        if self._dump.poll() is None:
            return
        self._stop.set()
        self._et.join(timeout=1)
        why = " ".join(line.strip() for line in self._dump_err if line.strip())
        self._abort_start()
        raise CaptureBackendFailed(
            f"{os.path.basename(cmd[0])} exited immediately (status "
            f"{self._dump.returncode}) and captured nothing"
            + (f": {why}" if why else " without saying why"))

    def _abort_start(self) -> None:
        try:
            self._ut.finish()
        except Exception:
            pass  # A failed drain must not mask the original startup failure.
        finally:
            self._chan.close()
            shutil.rmtree(os.path.dirname(self.keylog), ignore_errors=True)

    def wait(self, stop_event: threading.Event | None = None) -> None:
        """Block until the program exits, the duration elapses, or `stop_event` (or an
        internal request_stop) is set."""
        wait_for_stop(self._proc, self.duration, self._stop, stop_event)

    def request_stop(self) -> None:
        """Ask a `wait` in progress to return (without tearing down)."""
        self._stop.set()

    def cancel_finalization(self) -> None:
        """Abandon the gateway wait without taking the lock held by stop()."""
        self._ut.cancel_finalization()

    def _stop_recording(self) -> None:
        """The part of stop that signals the processes: the program, then the capture
        backend."""
        try:
            if self._proc is not None and self._proc.poll() is None:
                self._proc.terminate()
                try:
                    self._proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    self._proc.kill()
        except BaseException:
            with suppress(Exception):
                self._stop_backend()
            raise
        self._stop_backend()

    def _stop_backend(self) -> None:
        """Stop the capture backend. Kept apart because it is the only step a privileged
        subclass must serialize (pktap's root-owned tcpdump); waiting on the program before
        it, and the final upload drain, can take half a minute."""
        self._stop.set()
        self._dump.terminate()
        try:
            self._dump.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self._dump.kill()

    def stop(self) -> ip.SessionSummary:
        """Stop the program + dumpcap first (so nothing keeps recording), then drain the
        upload and close the session. Idempotent — safe to call from both the stop path and
        a watcher that saw the program exit. Returns the final session summary."""
        with self._teardown_lock:
            # A late worker response must not change a timeout already reported to the owner.
            if self._stop_result is None:
                try:
                    self._stop_result = self._finish_capture()
                except BaseException as exc:
                    self._stop_result = exc
                    raise
            if isinstance(self._stop_result, BaseException):
                raise self._stop_result
            return self._stop_result

    def _finish_capture(self) -> ip.SessionSummary:
        try:
            with self._ut.closing(self._chan):
                self._stop_recording()
                self._rt.join(timeout=5)
                self._kt.join(timeout=5)
                return self._ut.finish(self.close_metadata())
        finally:
            # The key-log holds live TLS secrets; delete its directory once the capture is
            # over rather than leaving it in a temp dir indefinitely.
            if self.keylog:
                shutil.rmtree(os.path.dirname(self.keylog), ignore_errors=True)
