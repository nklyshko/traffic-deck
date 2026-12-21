# Architecture

A modular traffic-analysis system for reverse-engineering and parser fingerprinting:
capture an app's traffic, decode it (HTTP/1.1, HTTP/2, HTTP/3, WebSocket, and custom
binary protocols), and browse the decoded flows in a TUI or via an LLM/agent (MCP).

## Components

| Module | Language | Role |
|--------|----------|------|
| `proto/` | protobuf | gRPC contract (source of truth), generated for Go + Python via `buf` |
| `gateway/` | Go | ingest, decode, store, serve |
| `capture/` | Python | capture apps (`capture_chrome`, `capture_firefox`, `capture_mitmproxy`, `capture_android`) over a shared `capture_sdk` |
| `tui/` | Python (Textual) | terminal UI over the gateway's read API |
| `mcp/` | Python (FastMCP) | Model Context Protocol server over the same read API |

```mermaid
flowchart LR
  subgraph capture[capture]
    chrome[capture_chrome]
    mitm[capture_mitmproxy]
    android[capture_android]
  end

  chrome -- "Capture\n(pcap + key.log)" --> gw
  android -- "Capture\n(pcap + key.log)" --> gw
  mitm -- "Capture\n(decoded flows)" --> gw

  subgraph gw[gateway]
    ingest[IngestService]
    decode[decode pipeline]
    store[(per-session SQLite\n+ catalog)]
    viewer[ViewerService]
    control[ControlService]
    ingest --> decode --> store
    store --> viewer
    store --> control
  end

  viewer -- "StreamFlows / StreamMessages\nGetFlow / GetBody" --> tui[tui]
  viewer --> mcp[mcp]
  control -- "annotations, export" --> tui
```

## Storage layout

The gateway has no database server: each session is a self-contained bundle, and a
small global catalog lists them.

```
data/
  catalog.sqlite                 # session list + tag/group definitions
  sessions/<id>/
    capture.pcap                 # raw capture (packet sources)
    key.log                      # TLS secrets (NSS key-log)
    flows.sqlite                 # decoded flows, headers, ws/custom messages, annotations
    blobs/<sha256>               # bodies/payloads too large to inline
```

A bundle is portable on its own (tag/group definitions are mirrored into it), which is
what makes session export/import a single `.tar.gz` (catalog row + the bundle files).
See [ADR-0001](adr/0001-embedded-per-session-sqlite.md).

## Decode pipeline

There are two decoders, and the **native one is the default** across live capture,
pcap import (`--engine native`), and batch finalization (`GATEWAY_LIVE_DECODE=false`) —
fully in-process in Go, with no `tshark`. `tshark` is retained only as an opt-in,
deprecated fallback (`--engine tshark`) and diagnostic verifier (`GATEWAY_TSHARK_VERIFY`).
See [ADR-0009](adr/0009-native-live-decode-default.md), which supersedes much of
[ADR-0002](adr/0002-tshark-for-dissection.md).

```mermaid
flowchart TD
  pcap["capture.pcap + key.log"] --> which{decoder}

  which -- "native (live, default batch)" --> gopacket["gopacket: TCP + QUIC reassembly"]
  gopacket --> tlsdec["in-process TLS/QUIC decryption\n(SSL 3.0 – TLS 1.3, from the key-log)"]
  tlsdec --> classify{"classify the\ndecrypted stream"}
  classify --> nhttp["HTTP/1.1 · HTTP/2 · HTTP/3 flows"]
  classify --> nws["WebSocket frames\n(message records)"]
  classify --> ndec["decoder session\n→ custom-protocol frames"]

  which -- "tshark fallback (--engine tshark, verify)" --> tshark["tshark -T pdml"]
  tshark --> stitch[stitcher]
  stitch --> http["HTTP/1.1 · HTTP/2 · HTTP/3 flows"]
  stitch --> ws["WebSocket frames\n(message records)"]
  stitch --> meta["per-TLS-stream metadata\n(SNI, stream index)"]
  meta --> match{matches a\nprotocol decoder?}
  match -- yes --> follow["tshark -z follow,tls,raw\n(decrypted bytes)"]
  follow --> dec[decoder session]
  dec --> custom["custom-protocol frames\n(message records)"]
```

Both decoders produce the same model:

- HTTP request/response pairs become `Flow`s; WebSocket and custom-protocol frames
  become **message records** bound to their flow, rendered as one directional timeline.
  See [ADR-0005](adr/0005-message-shaped-records.md).
- Protocol decoders are Python modules loaded by the gateway-managed decoder host. Go
  evaluates their declarative rules and routes claimed TCP/WS connections over one
  multiplexed gRPC stream; each Python session frames that connection's payloads.
  There is no compiled-in Go decoder registration API. See
  [ADR-0016](adr/0016-python-decoder-host.md).
- A flow records the connection it rode on (`connection_id`: a TCP stream number, or
  `quic:<n>` for HTTP/3) and, for HTTP/2 and HTTP/3, its stream within that connection
  (`stream_id`) — so multiplexed requests can be grouped back onto their connection.

In the `tshark` fallback decoder specifically, one PDML `<proto>` element becomes one stitcher
record, so multiplexed HTTP/2 frames in a single packet keep their own stream id. See
[ADR-0003](adr/0003-per-frame-pdml-decode.md).

## Live vs. batch decode

A streaming capture is decoded **live** so flows appear while the user browses. The live
decode is authoritative — its flows are persisted as they settle and on close, and no
batch pass re-decodes them
([ADR-0009](adr/0009-native-live-decode-default.md#removing-the-batch-alternative)). The live pipeline itself is
toggleable (`GATEWAY_LIVE_DECODE`); when off, captures are archived and decoded only by
the native batch pass on close.

```mermaid
flowchart TD
  up["Capture chunks"] --> tee{tee}
  tee --> archive[(append to capture.pcap)]
  tee --> pipe["Go decode pipeline"]
  pipe --> hub[live hub]
  hub -- "StreamFlows / StreamMessages" --> client[viewer / mcp]
  hub -. "as flows settle, and on close" .-> sqlite[(flows.sqlite)]
  archive -. "on close (GATEWAY_LIVE_DECODE=false)" .-> batch["native batch decode"]
  batch --> sqlite
```

- Both live decode and default batch decode (`--engine native` import and
  `GATEWAY_LIVE_DECODE=false` finalization) run **fully in-process in Go — no tshark**. A
  single pipeline reassembles TCP and QUIC (`gopacket`, incl. the Android NFLOG link type),
  decrypts TLS (SSL 3.0 – TLS 1.3) and QUIC from the key-log, and frames HTTP/1.1, HTTP/2,
  HTTP/3, WebSocket and custom raw-TCP protocols — plaintext or TLS. See
  [ADR-0009](adr/0009-native-live-decode-default.md), which grew out of
  [ADR-0006](adr/0006-in-process-tls-decryption.md).
- `tshark` is used only when explicitly requested: pcap import with `--engine tshark`
  (deprecated fallback — e.g. to re-import a closed session's capture into a new session
  and recover a connection the native decode engine skipped) and `GATEWAY_TSHARK_VERIFY`
  (diagnostic, never persisted). It is never used for live capture, default pcap import,
  or `GATEWAY_LIVE_DECODE=false` finalization.
- Only the native decode engine produces the TLS/HTTP2 fingerprints (`ja3`, `ja4`,
  `client_hellos`, `http2_fingerprint`), so a tshark import trades those for tshark's
  dissectors.

## Capture sources

Each bidirectional `IngestService.Capture` stream owns one session. Send
`CaptureBegin` with the source, required shape and initial metadata. Wait for
`opened` with the gateway-assigned session ID before starting capture.

- **PCAP**: select `STREAMING_LIVE` or `BATCH_ON_CLOSE` mode. Send `CaptureData`
  chunks for the pcap or key log in file order, respecting `opened.max_chunk_bytes`.
- **FLOWS**: leave mode unspecified. Send `FlowBatch` frames on the same stream,
  with parent flows before their messages and closed flow IDs. Batches carry no
  session ID. Do not reconnect or replay after ambiguous delivery.

Neither shape requires any traffic, and a stream cannot mix shapes. Send
`CaptureEnd` with any final metadata, half-close the request stream, then read
`closed` and the final RPC status. A disconnect triggers best-effort finalization,
not a resumable session. `ForceCloseSession` is for administrative intervention,
including manual recovery of sessions left open by a gateway crash.

Upgrade all capture sources and the gateway together. The separate flow RPCs
are gone, and packet sources must now specify their shape. Existing bundles
remain readable.

```mermaid
flowchart LR
  subgraph pkt[packet sources → Capture]
    c[Chrome: dumpcap + SSLKEYLOGFILE]
    a[Android: Frida libssl key-log + UID→NFLOG tcpdump]
  end
  subgraph flow[flow source → Capture]
    m[mitmproxy: terminates TLS, pushes decoded flows]
  end
  c --> gw[gateway]
  a --> gw
  m --> gw
```

- **Chrome** and **Android** are *packet* sources: they stream a pcap + a TLS key-log,
  and the gateway decodes. Android captures one app's traffic from a rooted
  device/emulator (Frida hooks the system `libssl` for the key-log; the app's packets
  are isolated by UID). See [ADR-0007](adr/0007-android-per-app-capture.md).
- **mitmproxy** is a *flow* source: it terminates TLS and pushes already-decoded flows,
  so no pcap/key-log is involved.

## Capture-tools structure

Each capture tool is an independent app with isolated dependencies (installing the
Chrome tool pulls neither `mitmproxy` nor `frida`), sharing a light `capture_sdk`. See
[ADR-0008](adr/0008-independent-capture-apps.md).

## Architecture decisions

The decisions above are recorded as ADRs in [`docs/adr/`](adr/).
