"""Synchronous RPC boundary: one generator multiplexes a bounded set of sessions."""
from __future__ import annotations

from dataclasses import dataclass
import os
import threading

from traffic.v1 import decoder_pb2 as pb, decoder_pb2_grpc as rpc
from trafficdeck_decoder_sdk import API_VERSION, Chunk, ConnMeta, Name, Transport, validate_messages

from .discovery import Registry, safe_error

# Match remote.MaxMessageBytes: a larger response would terminate every connection's stream.
MAX_MESSAGE_BYTES = 16 << 20
MAX_SESSIONS = 1024


def conn_from_proto(conn: pb.DecoderConnMeta) -> ConnMeta:
    return ConnMeta(Transport(conn.transport), tuple(Name(n.name, n.source) for n in conn.names),
                    conn.server_ip, conn.server_port, conn.client_addr, conn.path, conn.first_client_bytes)


def _ws_frames(decoder) -> tuple[str, ...]:
    return tuple(decoder.ws_frames or ("binary",)) if decoder.transport == Transport.WS else ()


def descriptor_to_proto(loaded) -> pb.DecoderDescriptor:
    decoder = loaded.decoder
    return pb.DecoderDescriptor(
        name=decoder.name, transport=decoder.transport, ws_frames=_ws_frames(decoder), source=loaded.source,
        match=[pb.DecoderMatchRules(
            combine=rule.combine, host=rule.host, ip_prefix=rule.ip_prefix,
            prefix=[pb.DecoderPrefix(offset=p.offset, magic=p.magic, mask=p.mask) for p in rule.prefix],
            path_prefix=rule.path_prefix, port=rule.port, needs_rpc=rule.needs_rpc, peek_bytes=rule.peek_bytes,
        ) for rule in decoder.match_rules],
    )


@dataclass
class _Connection:
    session: object
    conn: ConnMeta
    ws_frames: tuple[str, ...]
    seq: int = 0


class DecoderService(rpc.DecoderServiceServicer):
    def __init__(self, registry: Registry | None = None, *, max_sessions: int = MAX_SESSIONS,
                 runtime_id: str | None = None, generation: str | None = None) -> None:
        self.registry = registry if registry is not None else Registry()
        self.runtime_id = runtime_id if runtime_id is not None else os.environ.get("DECODER_RUNTIME_ID", "")
        self.generation = generation if generation is not None else os.environ.get("DECODER_GENERATION", "")
        self.max_sessions = max_sessions
        self._active_sessions = 0
        # Multiple RPC worker threads must not concurrently run non-thread-safe plugin code.
        self._execution = threading.RLock()

    def ListDecoders(self, request, context):
        with self.registry.lock:
            return pb.DecoderList(
                api_version=API_VERSION,
                decoders=[descriptor_to_proto(d) for d in self.registry.decoders.values()],
                diagnostics=[pb.DecoderDiagnostic(source=d.source, name=d.name, error=d.error,
                                                  transport=d.transport)
                             for d in self.registry.diagnostics],
                runtime_id=self.runtime_id, generation=self.generation, running=True,
                status="degraded" if self.registry.diagnostics else "running",
            )

    def Match(self, request, context):
        try:
            with self._execution, self.registry.lock:
                if not request.HasField("conn"):
                    raise ValueError("request requires conn metadata")
                conn = conn_from_proto(request.conn)
                loaded = self.registry.decoders.get((request.decoder, conn.transport))
                if loaded is None:
                    raise ValueError("unknown decoder for transport")
                matcher = getattr(loaded.decoder, "match", None)
                if not callable(matcher):
                    raise ValueError("decoder has no RPC match method")
                result = matcher(conn)
                if type(result) is not bool:
                    raise ValueError("match must return bool")
                return pb.DecoderMatchResponse(matches=result)
        except Exception as exc:
            return pb.DecoderMatchResponse(error=safe_error(exc))

    def Reload(self, request, context):
        with self._execution:
            stale = self.registry.reload()
            return pb.DecoderReloadResponse(
                list=self.ListDecoders(request, context),
                stale=[pb.DecoderRegistration(name=name, transport=transport) for name, transport in stale],
            )

    def Decode(self, request_iterator, context):
        sessions: dict[str, _Connection] = {}

        def release(conn_id):
            state = sessions.pop(conn_id, None)
            if state is not None:
                # Retire state before plugin cleanup, which may itself fail.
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
                            raise ValueError("request exceeds 16 MiB")
                        if op == "open":
                            if conn_id in sessions:
                                raise ValueError("connection is already open")
                            if self._active_sessions >= self.max_sessions:
                                raise ValueError("host session limit reached")
                            with self.registry.lock:
                                if not data.HasField("conn"):
                                    raise ValueError("request requires conn metadata")
                                conn = conn_from_proto(data.conn)
                                loaded = self.registry.decoders.get((data.decoder, conn.transport))
                                if loaded is None:
                                    raise ValueError("unknown decoder for transport")
                                session = loaded.decoder.new_session(conn)
                                if not callable(getattr(session, "feed", None)):
                                    raise ValueError("new_session must return a session with feed(chunk)")
                                sessions[conn_id] = _Connection(session, conn, _ws_frames(loaded.decoder))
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
                                if state.conn.transport == Transport.WS:
                                    if not chunk.ws_frame or chunk.ws_frame not in state.ws_frames:
                                        raise ValueError("WebSocket frame kind not declared by decoder")
                                elif chunk.ws_frame:
                                    raise ValueError("TCP chunk must not specify a WebSocket frame kind")
                                messages = state.session.feed(chunk)
                                validate_messages(messages)
                                # Check before protobuf copies a plugin's potentially huge batch.
                                size = 0
                                for message in messages:
                                    size += len(message.payload) + len(message.content_type.encode()) + 64
                                    size += sum(len(k.encode()) + len(v.encode()) + 16 for k, v in message.fields.items())
                                    if size > MAX_MESSAGE_BYTES:
                                        raise ValueError("decoder response exceeds 16 MiB")
                                    response.messages.add(
                                        from_client=message.from_client, payload=message.payload,
                                        content_type=message.content_type, ts_unix_micros=message.ts_unix_micros,
                                        fields=message.fields,
                                    )
                                if response.ByteSize() > MAX_MESSAGE_BYTES:
                                    raise ValueError("decoder response exceeds 16 MiB")
                        else:
                            raise ValueError("request has no operation")
                    except Exception as exc:
                        try:
                            release(conn_id)
                        except Exception:
                            # Preserve the original failure, not a secondary cleanup error.
                            pass
                        response.ClearField("messages")
                        response.error = safe_error(exc)
                # An empty result still acknowledges completion so synchronous callers never hang.
                yield response
        finally:
            with self._execution:
                for conn_id in list(sessions):
                    try:
                        release(conn_id)
                    except Exception:
                        # A broken stream cannot report cleanup errors; still release its peers.
                        pass
