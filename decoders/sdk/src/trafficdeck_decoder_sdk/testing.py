"""In-memory authoring helpers; no gateway, protobuf or codecs required."""
from collections.abc import Iterable
from . import (
    Chunk, ConnMeta, Decoder, Message, effective_ws_frames, validate_chunk,
    validate_decoder, validate_messages,
)


def decode_chunks(decoder: Decoder, chunks: Iterable[Chunk], conn: ConnMeta | None = None) -> list[Message]:
    validated = validate_decoder(decoder)
    conn = conn if conn is not None else ConnMeta(transport=validated.transport)
    if validated.transport != conn.transport:
        raise ValueError("decoder transport must match conn.transport")
    ws_frames = effective_ws_frames(validated.transport, validated.ws_frames)
    session = decoder.new_session(conn)
    messages = []
    for chunk in chunks:
        validate_chunk(chunk, validated.transport, ws_frames)
        batch = session.feed(chunk)
        validate_messages(batch)
        messages.extend(batch)
    return messages


def split_chunk(chunk: Chunk, size: int) -> list[Chunk]:
    """Split TCP data while preserving direction and completion timestamps."""
    if type(size) is not int or size <= 0:
        raise ValueError("size must be a positive integer")
    if chunk.ws_frame:
        raise ValueError("splitting would discard WebSocket message boundaries")
    return [Chunk(chunk.from_client, chunk.data[i:i + size], chunk.ts_unix_micros)
            for i in range(0, len(chunk.data), size)]
