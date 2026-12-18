-- Per-session bundle DB (sessions/<id>/flows.sqlite). HTTP schema for now; the
-- generic records/decode_runs/streams model arrives with Kaitai (plan §6.3, Phase 6).
CREATE TABLE IF NOT EXISTS analyses (
    id                 TEXT PRIMARY KEY,
    session_id         TEXT NOT NULL,
    engine             TEXT NOT NULL,
    tls_key_log_used   INTEGER NOT NULL DEFAULT 0,
    plaintext_fallback INTEGER NOT NULL DEFAULT 0,
    created_at         INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS flows (
    id            TEXT PRIMARY KEY,
    session_id    TEXT NOT NULL,
    analysis_id   TEXT NOT NULL,
    frame_number  INTEGER,
    ts_micros     INTEGER,
    method        TEXT,
    scheme        TEXT,
    authority     TEXT,
    path          TEXT,
    query         TEXT,
    protocol      TEXT,
    status        INTEGER,
    src_addr      TEXT,
    dst_addr      TEXT,
    user_agent    TEXT,
    content_type  TEXT,
    request_bytes INTEGER,
    tls_decrypted INTEGER NOT NULL DEFAULT 0,
    connection_id TEXT,           -- TCP stream number, or quic:<n> for HTTP/3
    stream_id     TEXT,           -- HTTP/2 or HTTP/3 stream within it; NULL/'' for HTTP/1
    req_body_ref  TEXT,
    resp_body_ref TEXT,
    proxy_addr    TEXT,           -- proxy this connection went through (host:port), if any
    proxy_type    TEXT,           -- "http" | "socks"
    proxy_user    TEXT,
    proxy_pass    TEXT,
    error         TEXT NOT NULL DEFAULT '',  -- failure reason (no response / transport error), "" if none
    duration_micros INTEGER NOT NULL DEFAULT 0,  -- request→response elapsed µs, 0 while pending
    http2_fingerprint TEXT NOT NULL DEFAULT '',  -- HTTP/2 client fingerprint (Akamai format), "" if n/a
    ja3 TEXT NOT NULL DEFAULT '',              -- TLS JA3 (MD5)
    ja4 TEXT NOT NULL DEFAULT '',              -- TLS JA4
    tls_client_hello TEXT NOT NULL DEFAULT '', -- readable ClientHello (JA3 text + ALPN), for export
    redirect_location TEXT NOT NULL DEFAULT '', -- absolute Location URL for a 3xx, "" otherwise
    tls_hrr INTEGER NOT NULL DEFAULT 0,         -- server sent a HelloRetryRequest (⇒ a second ClientHello)
    -- Transport encoding the body bytes had on the wire ("gzip", "br"…), "" if none. The
    -- stored blob is decoded from it where the decoder supports the encoding.
    req_content_encoding  TEXT NOT NULL DEFAULT '',
    resp_content_encoding TEXT NOT NULL DEFAULT ''
);

-- Raw ClientHello handshake messages (verbatim, msg_type+length+body), for export/replay.
-- More than one row per flow only after a HelloRetryRequest; ord is wire order.
CREATE TABLE IF NOT EXISTS flow_client_hellos (
    flow_id TEXT NOT NULL,
    ord     INTEGER NOT NULL,
    raw     BLOB NOT NULL,
    PRIMARY KEY (flow_id, ord)
);

CREATE TABLE IF NOT EXISTS flow_headers (
    flow_id   TEXT NOT NULL,
    response  INTEGER NOT NULL,   -- 0 request headers, 1 response headers
    ord       INTEGER NOT NULL,
    name      TEXT NOT NULL,
    value     TEXT NOT NULL
);

-- Custom per-flow metadata supplied by the capture source (e.g. proxy provider).
-- Opaque key/value pairs; a side table (not flows columns) so existing bundles
-- created before this feature still read cleanly — the table is just empty.
CREATE TABLE IF NOT EXISTS flow_metadata (
    flow_id TEXT NOT NULL,
    key     TEXT NOT NULL,
    value   TEXT NOT NULL,
    PRIMARY KEY (flow_id, key)
);

-- Content-addressed bodies (plan §6.4): small bodies inline (bytes set), large
-- bodies spilled to sessions/<id>/blobs/<sha256> (external_path set, bytes NULL).
CREATE TABLE IF NOT EXISTS blobs (
    sha256        TEXT PRIMARY KEY,
    size          INTEGER NOT NULL,
    bytes         BLOB,           -- NULL when spilled to a file
    external_path TEXT            -- set when spilled; relative to the data root
);

-- WebSocket frames and custom-decoder frames (plan §8.6): message-shaped records
-- belonging to a flow.
CREATE TABLE IF NOT EXISTS messages (
    id           TEXT PRIMARY KEY,
    flow_id      TEXT NOT NULL,        -- parent Upgrade flow
    frame_number INTEGER,
    ts_micros    INTEGER,
    from_client  INTEGER NOT NULL DEFAULT 0,
    opcode       TEXT,
    content_type TEXT NOT NULL DEFAULT '',
    payload_len  INTEGER NOT NULL DEFAULT 0,
    payload_ref  TEXT,                 -- -> blobs.sha256 (NULL when empty)
    raw_ref      TEXT                  -- original undecoded bytes -> blobs.sha256 (NULL unless a decoder produced this)
);

-- Header fields a custom decoder pulled out of a frame (command code, sequence number,
-- protocol opcode). Opaque key/value pairs, the message-side twin of flow_metadata — and a
-- side table for the same reason: a bundle written before this feature still reads
-- cleanly, the table is simply empty.
CREATE TABLE IF NOT EXISTS message_metadata (
    message_id TEXT NOT NULL,
    key        TEXT NOT NULL,
    value      TEXT NOT NULL,
    PRIMARY KEY (message_id, key)
);

CREATE INDEX IF NOT EXISTS flows_ts_idx          ON flows (ts_micros, frame_number);
CREATE INDEX IF NOT EXISTS flows_authority_idx   ON flows (authority);
CREATE INDEX IF NOT EXISTS flow_headers_flow_idx ON flow_headers (flow_id);
CREATE INDEX IF NOT EXISTS flow_client_hellos_flow_idx ON flow_client_hellos (flow_id);
CREATE INDEX IF NOT EXISTS flow_metadata_flow_idx ON flow_metadata (flow_id);
CREATE INDEX IF NOT EXISTS messages_flow_idx     ON messages (flow_id, ts_micros, frame_number);
CREATE INDEX IF NOT EXISTS message_metadata_msg_idx ON message_metadata (message_id);

-- Annotations (plan §12). A "record" is a flow today (a WebSocket message later).
-- tags/groups here mirror the catalog defs so the bundle stays self-contained;
-- assignments, comments, and marks are authoritative here.
CREATE TABLE IF NOT EXISTS tags (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    color       TEXT NOT NULL DEFAULT '',
    is_favorite INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS record_tags (
    record_id TEXT NOT NULL,
    tag_id    TEXT NOT NULL,
    PRIMARY KEY (record_id, tag_id)
);

CREATE TABLE IF NOT EXISTS comments (
    id         TEXT PRIMARY KEY,
    record_id  TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS record_marks (
    record_id TEXT PRIMARY KEY,
    color     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS groups (
    id         TEXT PRIMARY KEY,
    name       TEXT NOT NULL,
    color      TEXT NOT NULL DEFAULT '',
    parent_id  TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS group_members (
    group_id  TEXT NOT NULL,
    record_id TEXT NOT NULL,
    PRIMARY KEY (group_id, record_id)
);

CREATE INDEX IF NOT EXISTS record_tags_rec_idx   ON record_tags (record_id);
CREATE INDEX IF NOT EXISTS comments_rec_idx      ON comments (record_id);
CREATE INDEX IF NOT EXISTS group_members_rec_idx ON group_members (record_id);

-- Connections a packet capture carried that produced no flow (decode.UndecodedConn): an
-- index, not a copy — the bytes stay in capture.pcap, found again from pcap_offset. Kept
-- out of `flows` because on an interface-wide capture most of them are other programs'.
CREATE TABLE IF NOT EXISTS undecoded_connections (
    connection_id TEXT PRIMARY KEY,
    transport   TEXT NOT NULL,          -- tcp | udp
    client      TEXT NOT NULL,          -- host:port that opened it
    server      TEXT NOT NULL,          -- host:port it went to
    sni         TEXT NOT NULL DEFAULT '',
    ja4         TEXT NOT NULL DEFAULT '',
    reason      TEXT NOT NULL,          -- no_key | handshake_incomplete | unsupported | unparsed | udp
    detail      TEXT NOT NULL DEFAULT '',
    bytes_up    INTEGER NOT NULL DEFAULT 0,
    bytes_down  INTEGER NOT NULL DEFAULT 0,
    first_ts_micros INTEGER NOT NULL,   -- unix micros
    last_ts_micros  INTEGER NOT NULL,
    pcap_offset INTEGER NOT NULL DEFAULT -1  -- first packet's record; -1 unknown
);
