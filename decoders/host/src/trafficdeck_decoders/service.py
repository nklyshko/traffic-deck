"""Synchronous RPC boundary: one generator multiplexes a bounded set of sessions."""
from __future__ import annotations

from dataclasses import dataclass
import logging
import os
import threading

from traffic.v1 import decoder_pb2 as pb, decoder_pb2_grpc as rpc
from trafficdeck_decoder_sdk import (
    MAX_RESPONSE_BYTES, Chunk, ConnMeta, Name, Transport, validate_chunk, validate_messages,
)

from .discovery import (
    DECODER_ERRORS as _DECODER_ERRORS, Registry, _delimited_size, _ws_frames,
    descriptor_to_proto, safe_error, safe_text,
)

# Host RPC wire contract version, independent of trafficdeck_decoder_sdk.API_VERSION.
HOST_RPC_API_VERSION = 1
# Match remote.MaxMessageBytes: a larger response would terminate every connection's stream.
MAX_MESSAGE_BYTES = MAX_RESPONSE_BYTES
MAX_SESSIONS = 1024
LOG = logging.getLogger(__name__)


def _message_limit_label() -> str:
    if MAX_MESSAGE_BYTES % (1 << 20) == 0:
        return f"{MAX_MESSAGE_BYTES >> 20} MiB"
    return f"{MAX_MESSAGE_BYTES} bytes"


def conn_from_proto(conn: pb.DecoderConnMeta) -> ConnMeta:
    transport = Transport.TCP if conn.transport == pb.DECODER_TRANSPORT_TCP else Transport(conn.transport)
    return ConnMeta(transport, tuple(Name(n.name, n.source) for n in conn.names),
                    conn.server_ip, conn.server_port, conn.client_addr, conn.path, conn.first_client_bytes)


@dataclass
class _Connection:
    session: object
    conn: ConnMeta
    ws_frames: tuple[str, ...]
    seq: int = 0


class DecoderService(rpc.DecoderServiceServicer):
    def __init__(self, registry: Registry | None = None, *, max_sessions: int = MAX_SESSIONS,
                 version: str | None = None) -> None:
        self.registry = registry if registry is not None else Registry()
        self.version = version if version is not None else os.environ.get("TRAFFICDECK_VERSION", "")
        self.max_sessions = max_sessions
        self._active_sessions = 0
        # Multiple RPC worker threads must not concurrently run non-thread-safe decoder code.
        self._execution = threading.RLock()

    def _build_decoder_list(self, *, max_bytes: int) -> pb.DecoderList:
        with self.registry.lock:
            result = pb.DecoderList(
                api_version=HOST_RPC_API_VERSION,
                decoders=[descriptor_to_proto(d) for d in self.registry.decoders.values()],
                version=safe_text(self.version),
                running=True,
                status="degraded" if self.registry.diagnostics else "running",
            )
            raw_diagnostics = list(self.registry.diagnostics)
        if not raw_diagnostics:
            return result
        size = result.ByteSize()
        summary_reserve = 128
        omitted = 0
        for index, diag in enumerate(raw_diagnostics):
            entry = pb.DecoderDiagnostic(
                source=safe_text(diag.source),
                name=safe_text(diag.name),
                error=safe_text(diag.error),
                transport=diag.transport,
            )
            entry_wire = _delimited_size(entry.ByteSize())
            remaining_after = len(raw_diagnostics) - index - 1
            limit = max_bytes - (summary_reserve if remaining_after > 0 else 0)
            if size + entry_wire > limit:
                omitted = len(raw_diagnostics) - index
                break
            result.diagnostics.append(entry)
            size += entry_wire
        if omitted > 0:
            summary = pb.DecoderDiagnostic(
                source="host",
                name="",
                error=f"{omitted} additional diagnostic(s) omitted (RPC size limit)",
            )
            if size + _delimited_size(summary.ByteSize()) <= max_bytes:
                result.diagnostics.append(summary)
        return result

    def ListDecoders(self, request, context):
        return self._build_decoder_list(max_bytes=min(MAX_MESSAGE_BYTES, self.registry.max_list_bytes))

    def _resolve_decoder(self, request):
        if not request.HasField("conn"):
            raise ValueError("request requires conn metadata")
        conn = conn_from_proto(request.conn)
        loaded = self.registry.decoders.get((request.decoder, conn.transport))
        if loaded is None:
            raise ValueError("unknown decoder for transport")
        return conn, loaded

    def Match(self, request, context):
        try:
            with self._execution, self.registry.lock:
                conn, loaded = self._resolve_decoder(request)
                matcher = getattr(loaded.decoder, "match", None)
                if not callable(matcher):
                    raise ValueError("decoder has no RPC match method")
                result = matcher(conn)
                if type(result) is not bool:
                    raise ValueError("match must return bool")
                return pb.DecoderMatchResponse(matches=result)
        except _DECODER_ERRORS as exc:
            return pb.DecoderMatchResponse(error=safe_error(exc))

    def Reload(self, request, context):
        with self._execution:
            stale = self.registry.reload()
            stale_protos = [pb.DecoderRegistration(name=name, transport=transport) for name, transport in stale]
            stale_bytes = sum(_delimited_size(entry.ByteSize()) for entry in stale_protos)
            # Reserve 5 bytes for DecoderReloadResponse.list field tag + length varint (<= 16 MiB).
            list_budget = max(0, min(MAX_MESSAGE_BYTES, self.registry.max_list_bytes) - stale_bytes - 5)
            return pb.DecoderReloadResponse(
                list=self._build_decoder_list(max_bytes=list_budget),
                stale=stale_protos,
            )

    def Decode(self, request_iterator, context):
        sessions: dict[str, _Connection] = {}

        def release(conn_id):
            state = sessions.pop(conn_id, None)
            if state is not None:
                # Retire state before decoder session cleanup, which may itself fail.
                self._active_sessions -= 1
                closer = getattr(state.session, "close", None)
                if callable(closer):
                    closer()

        try:
            for request in request_iterator:
                op = request.WhichOneof("op")
                data = getattr(request, op) if op else None
                conn_id = data.conn_id if data is not None else ""
                seq = 0 if op == "open" or data is None else data.seq
                response = pb.DecodeResponse(conn_id=conn_id, seq=seq)
                with self._execution:
                    try:
                        if not conn_id:
                            raise ValueError("request requires a conn_id and operation")
                        if request.ByteSize() > MAX_MESSAGE_BYTES:
                            raise ValueError(f"request exceeds {_message_limit_label()}")
                        if op == "open":
                            if conn_id in sessions:
                                raise ValueError("connection is already open")
                            if self._active_sessions >= self.max_sessions:
                                raise ValueError("host session limit reached")
                            with self.registry.lock:
                                conn, loaded = self._resolve_decoder(data)
                                session = loaded.decoder.new_session(conn)
                                if not callable(getattr(session, "feed", None)):
                                    raise ValueError("new_session must return a session with feed(chunk)")
                                sessions[conn_id] = _Connection(session, conn, _ws_frames(loaded))
                                self._active_sessions += 1
                        elif op in ("chunk", "close"):
                            state = sessions.get(conn_id)
                            if state is None:
                                raise ValueError("connection is not open")
                            if data.seq != state.seq + 1:
                                raise ValueError("connection sequence is not consecutive")
                            state.seq = data.seq
                            if op == "close":
                                release(conn_id)
                            else:
                                chunk = Chunk(data.from_client, data.data, data.ts_unix_micros, data.ws_frame)
                                validate_chunk(chunk, state.conn.transport, state.ws_frames)
                                messages = state.session.feed(chunk)
                                validate_messages(messages)
                                # Pre-check a strict lower bound before copying into protobuf so huge batches
                                # fail without duplicating payloads, then track exact wire size incrementally.
                                size = response.ByteSize()
                                for message in messages:
                                    lower_bound = (
                                        len(message.payload)
                                        + len(message.raw)
                                        + len(message.content_type.encode())
                                        + sum(len(k.encode()) + len(v.encode()) for k, v in message.fields.items())
                                        + 2
                                    )
                                    if size + lower_bound > MAX_MESSAGE_BYTES:
                                        raise ValueError(f"decoder response exceeds {_message_limit_label()}")
                                    entry = response.messages.add(
                                        from_client=message.from_client, payload=message.payload,
                                        content_type=message.content_type, ts_unix_micros=message.ts_unix_micros,
                                        fields=message.fields, raw=message.raw,
                                    )
                                    size += _delimited_size(entry.ByteSize())
                                    if size > MAX_MESSAGE_BYTES:
                                        raise ValueError(f"decoder response exceeds {_message_limit_label()}")
                                if response.ByteSize() > MAX_MESSAGE_BYTES:
                                    raise ValueError(f"decoder response exceeds {_message_limit_label()}")
                        else:
                            raise ValueError("request has no operation")
                    except _DECODER_ERRORS as exc:
                        err = safe_error(exc)
                        LOG.warning("failing decoder session conn_id=%s op=%s seq=%d: %s", conn_id or "<empty>", op or "<none>", seq, err)
                        try:
                            release(conn_id)
                        except _DECODER_ERRORS as close_exc:
                            # Preserve the original failure, not a secondary cleanup error.
                            LOG.warning("cleanup failed for conn_id=%s: %s", conn_id or "<empty>", safe_error(close_exc))
                        response.ClearField("messages")
                        response.error = err
                # An empty result still acknowledges completion so synchronous callers never hang.
                yield response
        finally:
            with self._execution:
                for conn_id in list(sessions):
                    try:
                        release(conn_id)
                    except _DECODER_ERRORS:
                        # A broken stream cannot report cleanup errors; still release its peers.
                        pass
