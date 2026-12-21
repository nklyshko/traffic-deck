"""Packet capture: one bidirectional RPC owns the session through finalization."""

from __future__ import annotations

from contextlib import contextmanager, suppress
import queue
import threading

from capture_sdk.proto import common_pb2 as cp
from capture_sdk.proto import ingest_pb2 as ip

_OPEN_TIMEOUT = 30
_KINDS = {"pcap": cp.FILE_KIND_PCAP, "keylog": cp.FILE_KIND_KEYLOG}


class UploadThread(threading.Thread):
    def __init__(self, ingest, begin: ip.CaptureBegin, q: queue.Queue, stop: threading.Event):
        super().__init__(daemon=True)
        self.q = q
        self.stop_event = stop
        self._drained = threading.Event()
        self._cancel_finalization = threading.Event()
        self._end_queued = False
        self.summary = None
        self.error: Exception | None = None
        self._opened = threading.Event()
        self.handle = None
        self.responses = ingest.Capture(self._requests(begin))

    def start(self) -> None:
        # An RPC deadline would also end healthy captures after startup.
        try:
            super().start()
            if not self._opened.wait(timeout=_OPEN_TIMEOUT):
                raise TimeoutError(f"gateway did not open a capture within {_OPEN_TIMEOUT} seconds")
            if self.handle is None:
                raise self.error
        except BaseException:
            self.stop_event.set()
            self.q.put(ip.CaptureEnd())
            with suppress(Exception):
                self.responses.cancel()
            raise

    def _requests(self, begin):
        yield ip.CaptureRequest(begin=begin)
        while True:
            item = self.q.get()
            if isinstance(item, ip.CaptureEnd):
                yield ip.CaptureRequest(end=item)
                self._drained.set()
                return
            kind, payload = item
            size = self.handle.max_chunk_bytes
            for i in range(0, len(payload), size):
                yield ip.CaptureRequest(data=ip.CaptureData(kind=_KINDS[kind], payload=payload[i:i + size]))

    def run(self):
        try:
            first = next(self.responses, None)
            if first is None or not first.opened.session_id or not first.opened.max_chunk_bytes:
                raise RuntimeError("gateway did not open a capture session")
            self.handle = first.opened
            self._opened.set()
            response = next(self.responses, None)
            if response is None or response.closed.session.id != self.handle.session_id:
                raise RuntimeError("gateway did not return the capture summary")
            # Reading to EOF also checks the final gRPC status.
            if next(self.responses, None) is not None:
                raise RuntimeError("unexpected response after capture summary")
            self.summary = response.closed
        except Exception as exc:
            self.error = exc
            self.stop_event.set()
            self._opened.set()
            # A failed RPC may never pull another request.
            self._drained.set()

    def abort(self, channel):
        self.stop_event.set()
        # Closing the channel cancels the RPC but cannot interrupt a Python queue.get().
        if not self._end_queued:
            self.q.put(ip.CaptureEnd())
        channel.close()

    @contextmanager
    def closing(self, channel):
        try:
            yield
        except BaseException:
            with suppress(Exception):
                self.abort(channel)
            raise
        else:
            channel.close()

    def cancel_finalization(self):
        # A cancellation during local teardown must not discard queued capture data.
        self._cancel_finalization.set()
        if self._drained.is_set() and self.is_alive():
            self.responses.cancel()

    def finish(self, metadata=None):
        self.q.put(ip.CaptureEnd(metadata=metadata))
        self._end_queued = True
        if not self._drained.wait(timeout=30):
            raise TimeoutError("capture upload did not finish within 30 seconds")
        # Batch decoding and verification can outlast the upload budget.
        if self._cancel_finalization.is_set() and self.is_alive():
            self.responses.cancel()
        self.join()
        if self.error is not None:
            raise self.error
        return self.summary
