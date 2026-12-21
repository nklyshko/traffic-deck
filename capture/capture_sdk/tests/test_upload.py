from concurrent import futures
import queue
import threading

import grpc
import pytest

from capture_sdk.proto import common_pb2 as cp
from capture_sdk.proto import ingest_pb2 as ip
from capture_sdk.proto import ingest_pb2_grpc as ig
from capture_sdk.upload import UploadThread


def _begin():
    return ip.CaptureBegin(label="test", shape=cp.SOURCE_SHAPE_PCAP, mode=ip.CAPTURE_MODE_STREAMING_LIVE)


@pytest.mark.parametrize("failure", [None, "drain", "finalization"])
def test_only_request_drain_is_timed(monkeypatch, failure):
    release = threading.Event()

    class Gateway:
        def Capture(self, requests):
            next(requests)
            yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="s", max_chunk_bytes=2))
            if failure == "drain":
                raise RuntimeError(failure)
            assert [r.WhichOneof("msg") for r in requests] == ["end"]
            assert release.wait(3)
            if failure:
                raise RuntimeError(failure)
            yield ip.CaptureResponse(closed=ip.SessionSummary(session={"id": "s"}))

    upload = UploadThread(Gateway(), _begin(), queue.Queue(), threading.Event())
    join = upload.join

    def wait_for_summary(timeout=None):
        # Simulate a gateway that takes longer than any finite upload budget.
        if timeout is None:
            release.set()
        join(timeout=0 if timeout is not None else 3)

    monkeypatch.setattr(upload, "join", wait_for_summary)
    upload.start()
    try:
        if failure:
            with pytest.raises(RuntimeError, match=failure):
                upload.finish()
            assert upload.stop_event.is_set()
        else:
            assert upload.finish().session.id == "s"
    finally:
        release.set()
        join(timeout=3)


def test_cancel_during_drain_preserves_end_metadata():
    frames = []
    cancelled = threading.Event()
    failure = RuntimeError("cancelled")

    class Call:
        def __next__(self):
            return next(self.responses)

        def cancel(self):
            cancelled.set()

        def Capture(self, requests):
            def responses():
                next(requests)
                yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="s", max_chunk_bytes=16))
                frames.extend(requests)
                assert cancelled.wait(2)
                raise failure

            self.responses = responses()
            return self

    q = queue.Queue()
    upload = UploadThread(Call(), _begin(), q, threading.Event())
    upload.start()
    upload.cancel_finalization()
    assert not cancelled.is_set()
    q.put(("pcap", b"capture"))
    with pytest.raises(RuntimeError) as caught:
        upload.finish({"capture.pids": "42"})
    assert caught.value is failure
    assert frames[0].data.payload == b"capture"
    assert frames[1].end.metadata == {"capture.pids": "42"}


@pytest.mark.parametrize("stall", [False, True])
def test_stream_handshake_chunk_limit_and_final_metadata(monkeypatch, stall):
    timeout = 0.5
    monkeypatch.setattr("capture_sdk.upload._OPEN_TIMEOUT", timeout)
    cancelled = threading.Event()
    released = threading.Event()

    class Requests(queue.Queue):
        def get(self):
            item = super().get()
            released.set()
            return item

    class Gateway(ig.IngestServiceServicer):
        def Capture(self, requests, context):
            assert next(requests).begin == _begin()
            context.add_callback(cancelled.set)
            if stall:
                cancelled.wait(3)
                return
            yield ip.CaptureResponse(opened=ip.SessionHandle(session_id="s", max_chunk_bytes=2))
            frames = list(requests)
            assert [f.data.payload for f in frames[:-1]] == [b"ab", b"c", b"de"]
            assert [f.data.kind for f in frames[:-1]] == [cp.FILE_KIND_PCAP, cp.FILE_KIND_PCAP, cp.FILE_KIND_KEYLOG]
            assert frames[-1].end.metadata == {"capture.pids": "42"}
            yield ip.CaptureResponse(closed=ip.SessionSummary(session={"id": "s", "pcap_bytes": 3}))

    server = grpc.server(futures.ThreadPoolExecutor(max_workers=1))
    ig.add_IngestServiceServicer_to_server(Gateway(), server)
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    try:
        with grpc.insecure_channel(f"127.0.0.1:{port}") as channel:
            q = Requests()
            upload = UploadThread(ig.IngestServiceStub(channel), _begin(), q, threading.Event())
            if stall:
                with pytest.raises(TimeoutError, match="open"):
                    upload.start()
                assert cancelled.wait(2) and released.wait(2)
                upload.join(timeout=2)
                assert not upload.is_alive()
                return
            upload.start()
            assert upload.handle.session_id == "s"
            assert not cancelled.wait(timeout * 1.5)
            q.put(("pcap", b"abc"))
            q.put(("keylog", b"de"))
            summary = upload.finish({"capture.pids": "42"})
            assert summary.session.pcap_bytes == 3
    finally:
        server.stop(None).wait()
