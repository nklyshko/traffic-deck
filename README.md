<h1 align="center">
  <img src="docs/icon.svg" width="80" alt=""><br>
  TrafficDeck
</h1>

<p align="center">
  <strong>See what any app sends. Give your coding agent the same view.</strong>
</p>

<p align="center">
  Capture network traffic from browsers, Android apps and proxies. Inspect it in the browser,
  in your terminal or with your coding agent via MCP.
</p>

<p align="center">
  <a href="#quick-start">Quick start</a> ·
  <a href="#connect-your-agent">Connect your agent</a> ·
  <a href="docs/capture-sources.md">Capture sources</a> ·
  <a href="#documentation">Documentation</a>
</p>

![TrafficDeck web viewer showing two checkout requests, one successful and one rejected with “Currency is required”](docs/demo/checkout.png)

## Quick start

Build and launch the web viewer with [mise](https://mise.jdx.dev/) and Make:

```sh
git clone https://github.com/nklyshko/traffic-deck.git
cd traffic-deck
mise install
make build
GATEWAY_VIEWER=web ./trafficdeck
```

On the Sessions screen, choose **New capture** to [set up a capture source](docs/capture-sources.md)
or **Import pcap** to open an existing capture.

## Compare two requests

Select two requests, click **Compare** and choose **Side by side** under **Request body**.
In this synthetic example, the first checkout returned `201 Created`. The second returned
`400 Bad Request`. The diff shows which field went missing.

![Side-by-side request body diff: the first checkout includes currency USD and the second omits it](docs/demo/compare.png)

Keep the gateway running while your agent inspects traffic. **Ctrl+C** stops it; closing the browser tab doesn't.
Prefer the terminal? Run `./trafficdeck` instead. Press `Enter` to open a session, `a` to start a [live capture](docs/capture-sources.md), or `q` to quit.

## Connect your agent

The gateway starts a [Model Context Protocol server](docs/mcp.md) by default.
Add `http://127.0.0.1:8765/mcp` as a **Streamable HTTP** server in your MCP client. For the example above, you could ask:

> In the “Checkout regression” session, compare the two POST requests to `/v1/checkout`.
> What changed in the JSON, and what did the server say about it?

The agent can use `search` to find the two requests and `get_body` to read both sides of each exchange.
The first request includes `"currency":"USD"`. The second omits it, and the server replies:

```json
{"error":"validation_failed","field":"currency","message":"Currency is required"}
```

**MCP is read-only by default.** Set `MCP_READONLY=0` before launch to let your agent
start and stop captures, rename and group sessions, and reload decoders.

In either mode, connected clients can read stored headers and bodies. Use a trusted client,
or set `GATEWAY_MCP=off` before launch to run without MCP.

## Capture your own traffic

- **Debug a browser session.** Capture Chrome or Firefox using `dumpcap` and a TLS key log, without installing a proxy certificate. Follow HTTP/1.1, HTTP/2 and HTTP/3 over QUIC as requests arrive.
- **Compare desktop and mobile.** Capture an [Android app or browser](docs/capture-sources.md#e-android-emulatordevice-per-app-or-browser) or connect a device through mitmproxy. Compare requests across sessions, down to header order and [TLS fingerprints](docs/fingerprints.md).
- **Trace a conversation.** Search headers and bodies with [filters](docs/filters.md), step through WebSocket messages, or add a [Python decoder](docs/decoder-tutorial.md) for a custom binary protocol.
- **Hand off a reproduction.** The Go gateway stores each session in its own SQLite bundle. [Export a session](docs/sessions.md) for a teammate to inspect without repeating the capture.

## Documentation

| | |
|---|---|
| [Installation](docs/installation.md) | Build, install, and run the gateway and TUI separately |
| [Capture sources](docs/capture-sources.md) | pcap import, Chrome, Firefox, mitmproxy, Android — flags and prerequisites |
| [The TUI](docs/tui.md) | keys by screen, the windowed flow table, HTTP/2 columns, Wireshark |
| [The web viewer](docs/web.md) | running it in a browser, stopping it, its settings |
| [Filter syntax](docs/filters.md) | the filter DSL: terms, cost, RE2 |
| [MCP server](docs/mcp.md) | tools, paging, running it |
| [Configuration](docs/configuration.md) | every environment variable |
| [Protocol decoders](docs/decoders.md) | decoding a non-HTTP binary protocol |
| [Decoder tutorial](docs/decoder-tutorial.md) | scaffold, test, and enroll a Python decoder package |
| [Sharing sessions](docs/sessions.md) | export/import a session bundle |
| [TLS fingerprint names](docs/fingerprints.md) | naming clients from JA3/JA4 |
| [Third-party modules](docs/modules.md) | plugging in your own capture source or viewer |
| [Architecture](docs/architecture.md) · [ADRs](docs/adr/) | how it fits together, and why |

## Components

| Dir | What |
|-----|------|
| [`proto/`](proto/) | gRPC contract (source of truth) |
| [`gateway/`](gateway/) | Go service: ingest, decode, filter, per-session SQLite store, serve |
| [`capture/`](capture/) | Independent Python capture apps over a shared `capture_sdk` |
| [`tui/`](tui/) | Textual TUI |
| [`web/`](web/) | Browser viewer: a Go bridge to the gateway and an embedded React SPA |
| [`mcp/`](mcp/) | MCP server exposing recorded sessions to LLM/agent clients |

The generated gRPC stubs are committed, so a clone builds without codegen; run
`mise run gen` after editing `proto/`.
