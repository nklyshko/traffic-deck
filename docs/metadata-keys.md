# Metadata keys

Sessions and flows carry free-form `map<string,string>` metadata (`proto/traffic/v1`). The
gateway stores and forwards it verbatim, so the keys below are a contract between
components that share no code. Add a key here when you add a producer or a reader.

Where to name a key in code:

- **Capture tools** (Python): `capture_sdk/metadata_keys.py`.
- **Gateway** (Go): the constants named in the table.
- **TUI and MCP server**: keep their own string copies (they do not depend on
  `capture_sdk`); `tui/traffic_viewer/metadata.py` holds the TUI's display labels.

Beyond the readers named below, MCP's `list_sessions` returns every session key and the
TUI's flow detail and every MCP flow summary (`metadata`) carry every flow key, so any
key here is visible to a person or agent.

## Session metadata

| Key | Written by | Read by | Meaning |
|-----|-----------|---------|---------|
| `viewer.columns` | capture tools (`VIEWER_COLUMNS`) | TUI | Default extra flow-table columns, comma-separated. |
| `capture.iface` | `capture_sdk` live capture | nothing by name | Interface a pcap capture recorded on. |
| `capture.duration_s` | `capture_sdk` live capture, Android | nothing by name | Requested auto-stop, seconds. |
| `capture.pids` | macOS pktap source, at CloseSession | gateway (`pidsCaptureKey`) | Pids the browser used; the gateway prunes the pcap to them. |
| `capture.isolated` | Android per-app capture, macOS pktap source (`CAPTURE_ISOLATED`) | gateway (`captureIsolatedKey`) | `true` when packet capture isolates traffic to the target app/process, so undecoded connections are recorded as hidden flows in addition to the undecoded index. |
| `undecoded.indexed` | gateway native decoder (`store.UndecodedIndexedKey`) | gateway | `true` when the capture recorded its undecoded-connection index, so an empty index means nothing went undecoded rather than never looked. The counts are not stored: `ListUndecodedConnections` takes them from the index. |
| `browser.binary`, `browser.profile`, `browser.url`, `browser.extra_args` | browser sources (`capture_sdk.browser.launch_metadata`) | nothing by name | The browser binary, the profile it ran with, the URL it opened and any extra arguments. `browser.*` rather than per browser, so captures from different browsers compare key for key. |
| `browser.incognito` | Chrome source (`BROWSER_INCOGNITO`) | nothing by name | `true` or `false`, always stated. |
| `pktap.proc` | macOS pktap source (`PKTAP_PROC`) | nothing by name | The process name pktap's kernel filter matched. |
| `android.package`, `android.uid`, `android.scripts`, `android.url` | Android per-app capture (`ANDROID_*`) | nothing by name | The app, its uid, how many Frida scripts were loaded, and the URL opened. |
| `android.package`, `android.method`, `android.serial`, `android.url` | Android Chrome-proxy capture (`ANDROID_*`) | nothing by name | The app, `proxy`, the device serial and the URL opened. |
| `mitmproxy.mode`, `mitmproxy.listen_port`, `mitmproxy.listen_host`, `mitmproxy.ssl_insecure`, `mitmproxy.upstream_ca` | mitmproxy addon (`MITMPROXY_*`) | nothing by name | The proxy mode, listen address (absent when mitmproxy defaulted it), whether upstream TLS verification was skipped (`true`/`false`, always stated), and any custom upstream CA PEM path. |

Sessions recorded before `undecoded.indexed` carry per-reason counts instead:
`undecoded.<reason>` from the gateway (whose presence the gateway still reads as the marker)
and `conn.undecoded.<outcome>` from the mitmproxy addon. Nothing reads them now; for a
mitmproxy session the same connections are its flows hidden by default (`hidden_reason`).

## Flow metadata

| Key | Written by | Read by | Meaning |
|-----|-----------|---------|---------|
| `tls.sni` | mitmproxy addon (`TLS_SNI`), gateway isolated hidden flows (`tlsSNIKey`) | gateway (`tlsSNIKey`), TUI | SNI the client sent; the gateway uses it to match protocol decoders. |
| `hostname.source` | mitmproxy addon (`HOSTNAME_SOURCE`), gateway isolated hidden flows (`hostnameSourceKey`) | gateway (`hostnameSourceKey`), TUI | Where the hostname came from: host, authority, sni, dns, ip or connect. |
| `hostname.dns_flow` | mitmproxy addon (`HOSTNAME_DNS_FLOW`) | TUI | The DNS flow that named the host, when the source is dns. |
| `hostname.dns_candidates` | mitmproxy addon (`HOSTNAME_DNS_CANDIDATES`) | TUI | Other names the address resolved to. |
| `conn.outcome` | mitmproxy addon (`CONN_OUTCOME`), gateway isolated hidden flows (`filter.ConnOutcomeKey`) | gateway (`filter.ConnOutcomeKey`), TUI, MCP | Fate of a connection that produced no decoded request; some outcomes are hidden by default. |
| `conn.bytes_up` / `conn.bytes_down` | mitmproxy addon (`CONN_BYTES_UP` / `CONN_BYTES_DOWN`), gateway isolated hidden flows (`connBytesUpKey` / `connBytesDownKey`) | TUI | Bytes each way on such a connection. |
| `dns.rcode` | mitmproxy addon (`DNS_RCODE`) | TUI | A DNS flow's response code (NOERROR, NXDOMAIN, …). |
| `body.truncated` | mitmproxy addon (`BODY_TRUNCATED`, 64 MiB cap), gateway decoders (`decode.BodyTruncatedKey`, 256 MiB after decompression) | TUI | Which bodies were cut at a size cap: `request`, `response`, or both comma-separated; on a message, `payload`. The kept bytes are the body's beginning and its size is the cut size. Each cut is also logged. |

## Message fields

A protocol decoder's message carries its own header fields, namespaced by decoder name
(for example `bip.cmd`, `bip.opcode`, `bip.seq`). Field names and semantics are defined
by the individual decoder package, not the gateway.
