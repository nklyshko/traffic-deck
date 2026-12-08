"""In-memory authoring helpers; no gateway, protobuf or codecs required."""
from collections.abc import Iterable
from . import Chunk, ConnMeta, Decoder, Message, validate_decoder, validate_messages


def decode_chunks(decoder: Decoder, chunks: Iterable[Chunk], conn: ConnMeta | None = None) -> list[Message]:
    validate_decoder(decoder)
    conn = conn if conn is not None else ConnMeta(transport=decoder.transport)
    if decoder.transport != conn.transport:
        raise ValueError("decoder transport must match conn.transport")
    session = decoder.new_session(conn)
    messages = []
    for chunk in chunks:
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
