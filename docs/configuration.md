# Configuration

Gateway settings are configured by environment variable. To make a setting permanent without
touching a shell rc, put it in `~/.traffic-deck/config.toml` — the keys are the same env var
names, and the environment still wins over the file:

```toml
# ~/.traffic-deck/config.toml  ($TRAFFIC_DECK_HOME/config.toml)
GATEWAY_VIEWER = "web"          # bare `trafficdeck` brings up the web viewer, not the TUI
GATEWAY_MCP = false             # values may be strings, bools or numbers
DATA_ROOT = "/path/to/captures"
```

Gateway keys are matched case-insensitively (`gateway_viewer` works too), settings are flat,
and an unknown key is ignored. Protocol decoder packages are declared separately in
`$TRAFFIC_DECK_HOME/decoders.toml` (see below). A malformed file is logged and skipped
rather than fatal — a typo in config must not stop the gateway from starting. Precedence is
**env → file → built-in default**, so `GATEWAY_VIEWER=tui trafficdeck` still overrides the
file for one run.

## Gateway

| Env | Default | Meaning |
|-----|---------|---------|
| `DATA_ROOT` | `~/.traffic-deck/data` installed, `<checkout>/data` in a dev build; required for any other binary (`go run`, a copy) | SQLite bundles + catalog. Don't set it in `config.toml`, which an installed and a dev gateway share: a gateway refuses a database written by a newer one, so sharing a catalog can lock the installed gateway out ([ADR-0017](adr/0017-frozen-install.md)). |
| `TRAFFIC_DECK_HOME` | `~/.traffic-deck` installed, `<checkout>/.traffic-deck` in a dev build | per-user root, propagated to child capture tools and viewers: `config.toml`, `decoders.toml`, [plugin manifests](modules.md), profiles, `decoder-env/`. Env only — a config file can't relocate the directory it lives in. |
| `GATEWAY_ADDR` | `127.0.0.1:7331` | gRPC listen / viewer + tools connect addr |
| `TRAFFICDECK_FP_DIR` | `$TRAFFIC_DECK_HOME/fingerprints` | dir of user TLS-fingerprint `*.json` files (on top of the builtin set) — see [TLS client fingerprint names](fingerprints.md) |
| `TSHARK_PATH` | `tshark` | optional `tshark` binary for deprecated `--engine tshark` imports and `GATEWAY_TSHARK_VERIFY` (not used by the default live or import paths) |
| `GATEWAY_LIVE_DECODE` | `true` | decode a streaming capture live, fully in-process in Go. Set `0`/`false` to archive only and decode with the native batch pass on close. |
| `GATEWAY_TSHARK_VERIFY` | `false` | on close, compare the live-decoded flows against a tshark decode and log the differences. |
| `GATEWAY_MCP` | `true` | auto-start the [MCP server](mcp.md) on launch, so an agent client can attach without a viewer. Set `off` to keep it down; the TUI toggles it with `X` either way. The gateway owns it, so it outlives the viewer, and a gateway with no MCP launcher installed just logs that and carries on. |
| `GATEWAY_DECODERS` | `true` | start the managed [protocol decoder](decoders.md) host on launch. Set `off` (or `false` in `config.toml`) to disable it. |
| `GATEWAY_DECODER_TIMEOUT` | `10s` | per-request timeout for the protocol decoder host (Go duration). |
| `GATEWAY_UPDATE_CHECK` | `true` | compare this checkout — and every [module](modules.md) that declared a `source_dir` — against its git remote, so a viewer can say a newer version is published ([ADR-0014](adr/0014-update-checks-read-git.md)). One `git ls-remote` per checkout at launch, plus whatever a viewer asks for: read-only, no `fetch`, to the remotes you cloned from. The TUI asks with `U`. Set `off` to make no outbound connection at all. |
| `GATEWAY_UPDATE_HINT` | `make install` installed, `git pull && make build` in a checkout | what a viewer tells you to run when **TrafficDeck itself** is behind. Set it when something else owns updating this tree — a bundle installer that lays TrafficDeck down beside other checkouts and rebuilds them together sets it to its own script (`run ~/.local/bin/traffic-deck-bundle/update.sh`), so the notification offers one action rather than a different one per component. A [module](modules.md) says this for itself with `update_hint` in its manifest; TrafficDeck has no manifest, and one claiming this checkout is deduplicated away, so this setting is the only way in. Never executed — it is text. |
| `GATEWAY_LOG_FILE` | `<DATA_ROOT>/logs/gateway.log` | rolling log file; logs are teed to stderr. Set `off` for stderr only. |
| `GATEWAY_VIEWER` | `tui`, or the install's `make install VIEWER=…` | what bare `trafficdeck` runs in the foreground: `tui` or [`web`](web.md) (built-in, and they win over a module of that name, which `name:process` still selects); a [module](modules.md) viewer by name (`acme`, or `acme:ui` when a module declares several) — its command, `cwd`, `env`, `url` and `screen` come from the manifest; a bare command line (`myviewer --flag`, assumed full-screen, split on spaces, no shell quoting); or `none` — nothing in the foreground, the gateway stays up until Ctrl-C while a module (or you) serves the UI. The viewer inherits the terminal and gets `GATEWAY_ADDR`; when it exits, the gateway shuts down. |

### Decoders

`$TRAFFIC_DECK_HOME/decoders.toml` declares `packages`, `editable`, and `dependencies` string
arrays, kept separate from `config.toml` so package commands never rewrite `config.toml`.
`trafficdeck decoders sync` prepares a
runtime-specific environment; editing `decoders.toml` does not trigger downloads at startup. See
[protocol decoders](decoders.md) for SDK export, external repositories and the authoring loop.

Launcher environment overrides (env only): `TRAFFICDECK_SERVICE_DECODERS` overrides the decoder
host launcher (like `TRAFFICDECK_SERVICE_MCP`). `DECODER_HOST_ADDR` is allocated by the gateway
and should not normally be set by users. The `decoders` child log is available through the
gateway log catalog.

### Logging

Size/retention knobs: `GATEWAY_LOG_MAX_SIZE_MB` (50), `GATEWAY_LOG_MAX_BACKUPS` (10),
`GATEWAY_LOG_MAX_AGE_DAYS` (30), `GATEWAY_LOG_COMPRESS` (true).

Under `trafficdeck` (one-command mode) the terminal belongs to the TUI, so the gateway and
its children log to the file only — `tail -f` it to watch, press `L` in the TUI, or use
`trafficdeck serve`. Each spawned child (capture source, MCP, a [module's](modules.md)
processes) also gets its own rolling file in the same directory — `logs/chrome.log`,
`logs/mcp.log` — so one tool can be read on its own; under `serve` its output is
additionally teed to the terminal tagged `[chrome]`.

## TUI

| Env | Default | Meaning |
|-----|---------|---------|
| `GATEWAY_ADDR` | `127.0.0.1:7331` | gateway to attach to |
| `TRAFFICDECK_PAGE_SIZE` | `250` | rows in the flow table's window, clamped to 50–2000 — see [the TUI guide](tui.md#the-flow-table-is-a-window-not-a-page) |
| `TRAFFICDECK_META_COLUMNS` | — | comma-separated extra flow-table columns to show by default (e.g. `conn,stream`, or any source metadata key) |
| `TRAFFICDECK_WIRESHARK` | `wireshark` | Wireshark GUI binary for `W` |
| `EDITOR` / `VISUAL` | — | editor used to open a body |

## MCP server

| Env | Default | Meaning |
|-----|---------|---------|
| `GATEWAY_ADDR` | `127.0.0.1:7331` | gateway to read from |
| `MCP_TRANSPORT` | `streamable-http` | also `sse` or `stdio` |
| `MCP_HOST` / `MCP_PORT` | `127.0.0.1` / `8765` | bind address for the HTTP transports (endpoint `/mcp`) |
| `MCP_READONLY` | `1` | expose only the read tools; `0` also exposes `rename_session`, `set_session_group` and capture control (`start_capture`/`stop_capture` — these launch processes, see [mcp.md](mcp.md#driving-a-capture)) |
