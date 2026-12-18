# Protocol decoders

Custom TCP and WebSocket payload decoders run in a gateway-managed Python process. HTTP
classification and declarative matching stay in Go; unmatched traffic never enters Python.
See [ADR-0016](adr/0016-python-decoder-host.md) for the contract and failure model.

## Using decoders

Installed TrafficDeck includes a prepared decoder host, but no protocol decoder packages.
Protocol decoder packages are maintained separately and must be enrolled explicitly.
Normal startup does not invoke uv, install dependencies, or fetch repositories.
`GATEWAY_DECODERS=off` disables protocol decoders. A development build prepares its host as
part of `make build`.

```sh
trafficdeck decoders list
trafficdeck decoders add 'bip-decoder @ git+https://example.org/team/bip-decoder.git@v0.2.0'
trafficdeck decoders add --editable /path/to/decoder-repository
trafficdeck decoders sync
trafficdeck decoders update
trafficdeck decoders reload
trafficdeck decoders restart
```

Package installation executes trusted third-party code. Install only packages and repositories
you trust. Private Git repositories use your existing Git credential setup; do not put tokens
or passwords into package URLs.

`add` records the request in `$TRAFFIC_DECK_HOME/decoders.toml` and synchronizes it. `sync`
applies configuration while preserving compatible locked versions; `update` explicitly
refreshes versions/revisions (including same-version local `file://` sources). Both prepare a
new environment and probe discovery before changing the active one; any discovery diagnostic
(including errors in `$TRAFFIC_DECK_HOME/decoders/*.py`) intentionally blocks activation and
leaves the previous active environment untouched. Use `--no-activate` with `add`, `sync`, or
`update` to prepare without contacting a running gateway.
A prepared environment is used on the next matching gateway launch. Activation of a live
host interrupts its existing decoder sessions; raw bytes and completed messages remain.

```toml
# $TRAFFIC_DECK_HOME/decoders.toml
packages = []
editable = []
dependencies = []
```

`packages` contains Python requirements (including Git URLs); `editable` contains absolute
local project paths. `dependencies` supplies imports for standalone files under
`$TRAFFIC_DECK_HOME/decoders/*.py`. Packaged decoders declare their own dependencies.
Gateway settings live separately in `$TRAFFIC_DECK_HOME/config.toml` and are never modified
by package commands.

`reload` discovers new sources without installing dependencies. It does not check loaded
files for edits. Use `restart` to apply changes to existing files or helpers, removals, or
overrides of active registrations. Adding dependencies requires `sync`, not just
reload. The web/TUI decoder controls and MCP `list_decoders`/`reload_decoders` expose the same
runtime status and discovery errors; mutating MCP control requires `MCP_READONLY=0`.

Synced decoder environments live under `$TRAFFIC_DECK_HOME/decoder-env/<trafficdeck-version>/`
alongside declarations (`$TRAFFIC_DECK_HOME/decoders.toml` and `$TRAFFIC_DECK_HOME/decoders/*.py`).
Dev builds default `TRAFFIC_DECK_HOME` to `<checkout>/.traffic-deck` (untracked) so they stay
isolated from an installed copy under `~/.traffic-deck`. Each TrafficDeck version keeps its own
active environment (`VERSION`, e.g. `0.4.0+g<commit>` or `0.4.0-dev+g<commit>`) and retains at
most its active and immediately preceding generations, so upgrading or rolling back between clean
TrafficDeck versions never overwrites or prunes another clean version's environment.

**Dirty decoder environments are disposable.** Only one dirty build at a time is supported
per `TRAFFIC_DECK_HOME`. This applies to dirty development builds and `ALLOW_DIRTY=1` installs.
When another version (even a clean one) prepares a new environment in that home, it removes
other dirty versions' environments, even with `--no-activate` and even if a host is using one.
A running host may keep decoding but fail to load its packages after restart.

Use separate `TRAFFIC_DECK_HOME` directories for builds that need to coexist; separate install
prefixes alone are not enough. To recover, run `trafficdeck decoders sync` with the affected
build and its home. Restart alone cannot rebuild a removed environment.

A pending configuration does not replace a working environment on startup. If no environment
matches the current TrafficDeck version, startup reports that sync is required and leaves
the decoder host stopped with an empty protocol registry until `trafficdeck decoders sync`
is run. Likewise, if the decoder host exits before its initial handshake, startup does not
retry-loop; it leaves the host stopped (`host exited during startup`) until the underlying
environment issue is fixed and the host is restarted explicitly.
No background package updates occur. `make install` finishes by running the newly installed
binary's `decoders sync --no-activate`. When `decoders.toml` is empty and no custom environment is
active for this version, it makes no `uv` calls or writes to `$TRAFFIC_DECK_HOME`: it is a
zero-subprocess no-op if no standalone files exist under `$TRAFFIC_DECK_HOME/decoders/*.py`, and
probes discovery against the prebuilt host when standalone files are present so broken local
decoders surface immediately. If a custom environment is still active for this version after all
declarations were cleared, `sync` resets to the prebuilt host without calling `uv`: it probes
discovery against the prebuilt host, removes `active.toml`, and prunes superseded environments
(keeping the previous generation for any still-running gateway). Otherwise it prepares protocol
decoders for the new version without restarting a live gateway. This step may download dependencies. If it fails,
the application remains installed and the installer prints a warning and an exact retry
command; preserved package declarations and the previous environment are not removed. The
prepared environment is used when the new gateway starts. A running gateway keeps its current
host.

## Authoring a decoder package

Start with the [decoder tutorial](decoder-tutorial.md) to generate a tested package using
`trafficdeck decoders init`, develop it locally, and enroll it explicitly. To assemble a
package manually, export the public SDK into a generated, Git-ignored `wheels/` directory
inside your project:

```sh
trafficdeck sdk export ./wheels --sdk decoders
```

The output is a pure-Python SDK wheel and a provenance/checksum manifest. Decoder authors do
not need protobuf or a gRPC server. Installed SDK export copies prebuilt artifacts without
network access; dev export builds from the checkout selected by the TrafficDeck executable.
A conflicting previous export is refused rather than overwritten.

```toml
[project]
name = "example-decoder"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["trafficdeck-decoder-sdk>=1.0,<2"]

[project.entry-points."trafficdeck.decoders"]
example-tcp = "example_decoder:ExampleTCPDecoder"
example-ws = "example_decoder:ExampleWebSocketDecoder"

[[tool.uv.index]]
name = "trafficdeck-sdk"
url = "wheels"
format = "flat"
explicit = true

[tool.uv.sources]
trafficdeck-decoder-sdk = { index = "trafficdeck-sdk" }

[build-system]
requires = ["hatchling"]
build-backend = "hatchling.build"
```

Your project can use `uv sync` and its own tests. The explicit named flat index restricts
SDK resolution to the exported source, without pinning a wheel filename or depending on
an app-bundle or TrafficDeck source path. SDK test helpers exercise sessions in memory.
Other build/test dependencies still need to be declared by your project.

Add `wheels/` to `.gitignore` for a manually assembled project; `decoders init` does this
for you. Do not commit SDK wheels or their provenance manifest. `uv.lock` can remain
tracked. After a fresh clone, reconstruct the export and refresh its SDK lock before
synchronizing:

```sh
trafficdeck sdk export ./wheels --sdk decoders
uv lock --upgrade-package trafficdeck-decoder-sdk
uv sync
```

The lock refresh accommodates a different compatible exported SDK build. Immediately
after `decoders init`, the export already exists and initial setup needs only `uv sync`.
To replace an existing conflicting export, deliberately remove the generated `wheels/`
directory first; do not commit artifacts to make another clone work.

At runtime TrafficDeck supplies its exact SDK wheel satisfying your package's compatibility
range. It does not use your development `.venv`, lockfile, or locally exported test SDK. All external
packages within one host share dependencies; incompatible dependency sets cannot currently
run together. One package may export several entry points, and several repositories can be
configured simultaneously.

Each decoder declares one `transport = Transport.TCP` or `transport = Transport.WS`.
To support both, export independent classes such as `ExampleTCPDecoder` and
`ExampleWebSocketDecoder`, each with `name = "example"`, and share their parser/session
implementation. The registry key is `(name, transport)`, so these registrations coexist.
`--transport both` on `decoders init` is authoring convenience: it generates those two
classes and entry points, not an API transport list. TCP descriptors have empty `ws_frames`;
WS registrations default to `("binary",)` and must opt into text explicitly.

A standalone file instead exports `DECODERS = [ExampleTCPDecoder, ExampleWebSocketDecoder]`;
it uses the same SDK. Discovery loads built-ins, sorted package entry points, then sorted
local files. Across different sources, later registrations override earlier ones only for
the same `(name, transport)` key, with provenance logged; duplicate `(name, transport)`
registrations within the same source keep the first registration and reject the duplicate
with a diagnostic. A bad import is reported separately from
active decoders. CLI, web, TUI, and MCP listings show independent TCP and WS rows even when
the runtime name is shared. Python SDK contract version 1 and host RPC contract version 1
are independent compatibility boundaries; the SDK package version remains 1.0.0.

## Matching and testing

A decoder declares one transport and `match_rules`; `MatchRules` has no transport field.
Declarative matching remains in Go. Within each rule:

- The identity groups are `host`, `ip_prefix`, `prefix`, and `path_prefix`.
- `combine=MatchMode.ANY` (0, default) accepts any populated identity group.
  `combine=MatchMode.ALL` (1) requires all populated identity groups.
- Values inside each group are always ORed, including under ALL. With no populated
  identity groups, identity is unconstrained under either mode.
- `port` (OR within its values) and the optional `needs_rpc` code predicate are always
  AND constraints on that identity result; ALL/ANY never makes them alternatives.
- Separate `match_rules` are ORed.

For example, `MatchRules(host=("example.test",), path_prefix=("/chat",),
combine=MatchMode.ALL)` requires both that host suffix and that path prefix. Import
`MatchMode` from `trafficdeck_decoder_sdk`; it is an enum, not a string or boolean.
Host suffixes match at DNS label boundaries across SNI, authority, and inferred names.
`ip_prefix` accepts dotted IPv4 prefixes (e.g. `155.212`, `155.212.3.4`) and IPv4/IPv6 CIDRs
(e.g. `10.0.0.0/9`, `2001:db8::/32`).
Prefix rules support offsets and masks. Code matching is opt-in with `needs_rpc`; it
sees only connection metadata and bounded initial client bytes, not a provisional claim
over an arbitrary stream. TCP recognition retains any valid incomplete HTTP method
token, including extension methods, until more bytes distinguish it from HTTP. If it
remains ambiguous at EOF or the 64 KiB peek limit, it stays undecoded rather than being
claimed by a custom prefix or hostname rule. Prefix ends and requested peek lengths must
fit within that same 64 KiB window; SDK validation rejects larger declarations, and each
serialized decoder descriptor is capped at 256 KiB (`MAX_DESCRIPTOR_BYTES`) while the
aggregate decoder listing response stays within the 2 MiB listing limit (well under gRPC's
4 MiB default so CLI, TUI, and MCP clients receive it without custom limits; oversized or
overflowing registrations are rejected with diagnostics without hiding healthy decoders).
When any candidate decoder depends on `first_client_bytes` (`prefix`, `peek_bytes`, or
`needs_rpc`), both WebSocket and pushed-TCP selection wait for the first non-empty client
data before deciding, buffering earlier server frames up to 4,096 frames or 16 MiB and
replaying them in order once selection completes. If the buffer bound is hit or the stream
closes with no client bytes, matching still runs against empty `first_client_bytes` (so
prefix-requiring rules do not match and flush raw, while RPC or host-only rules can still
evaluate).

```sh
trafficdeck decoders test --pcap capture.pcap --keylog key.log --decoder bip
```

The test command runs the native pipeline and prints messages without creating a stored
session. `--decoder` selects the runtime name across both transports, not a class or entry
point; same-name TCP and WS registrations are both eligible. For recognized TLS, the gateway
passes only decrypted application bytes to decoders. Without decryption, the connection
remains undecoded. Recognition is best-effort: a capture starting inside a TLS record can
look like ordinary binary data. A match does not guarantee valid input; handle truncated,
unrelated or encrypted bytes. The SDK does not supply application-level encryption keys.

## Failures and diagnostics

`decoder_failed` identifies a claimed raw-TCP connection whose decoder raised an error,
exceeded a limit/timeout, or lost its host. A matched WebSocket decoder failure is recorded
directly on the WebSocket flow (`flow.error`) rather than in `undecoded_connections`, because
the WebSocket connection itself is natively decoded; remaining frames fall back to raw
WebSocket messages. Runtime decoder failures are logged immediately by the Python host, while
flow-level `flow.error` annotations and TCP `undecoded_connections` rows are intentionally
recorded once when the connection closes. Completed messages and available raw bytes remain available.
An unavailable host's cached declarative claims still identify failed connections. Code-only
claims cannot be evaluated while it is down. Input chunks are capped at 15 MiB
(`MAX_CHUNK_BYTES` in the SDK), and a serialized decoder response is limited to 16 MiB
(`MAX_RESPONSE_BYTES`), including all messages, fields, and the RPC envelope; excessive
output fails only its connection. The host calls an optional session `close()` once when the connection is
closed, fails, or loses its RPC stream. Explicit close errors reach the caller; cleanup
errors during stream teardown do not prevent other sessions from being released.
Restart uses bounded exponential backoff and
stops after five failures in ten minutes; explicit restart resets that limit.

The host log is `decoders` in the gateway log catalog. `GATEWAY_DECODER_TIMEOUT` accepts a Go
duration, default `10s`. `TRAFFICDECK_SERVICE_DECODERS` overrides the launcher for development.
Decoders are trusted Python code, not sandboxed extensions.

## Distribution note

SDK wheels and their provenance manifests are generated local development artifacts, not
files to commit or include in decoder source repositories. Keep decoder distribution
source-only; TrafficDeck supplies the managed runtime SDK separately. The SDK export
mechanism does not grant redistribution rights, and this repository currently has no
declared software license.
