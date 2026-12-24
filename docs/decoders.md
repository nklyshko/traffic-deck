# Protocol decoders

Custom TCP and WebSocket payload decoders run in a gateway-managed Python process. HTTP
classification and declarative matching stay in Go; unmatched traffic never enters Python.
See [ADR-0016](adr/0016-python-decoder-host.md) for the contract and failure model.

## Using decoders

TrafficDeck includes a prepared Python host, but no external Protocol Decoders. `make build`
prepares the development host. Neither `make install` nor Gateway startup installs or updates
external packages. Start the Gateway first (`trafficdeck serve` for headless use), then run
commands in another terminal with the same `TRAFFIC_DECK_HOME`. The default is `~/.traffic-deck`
when installed or `<checkout>/.traffic-deck` in development. Only one Gateway can own a home.

**Install only code you trust.** `install` authorizes third-party code execution without a
second prompt. Dependencies, package builds and imports are not sandboxed. Even resolving an
update **before you confirm** can run build code. Use your existing Git credentials, SSH
config/agent, or `GIT_SSH_COMMAND` in the Gateway's environment; never put passwords or tokens
in URLs. Package operations may need `uv` and network access.

```text
trafficdeck decoders install <url> [--branch NAME | --tag TAG | --rev SHA] [--subdirectory PATH]
trafficdeck decoders install --editable PATH
trafficdeck decoders list
trafficdeck decoders update <name> [--yes]
trafficdeck decoders update --all [--yes]
trafficdeck decoders remove <name> [--yes]
trafficdeck decoders prepare
trafficdeck decoders reload
trafficdeck decoders restart
```

For example, if a repository contains a distribution named `example-decoder` in `python/`:

```sh
trafficdeck decoders install https://example.org/team/protocols.git --branch main --subdirectory python
trafficdeck decoders list
trafficdeck decoders update example-decoder
trafficdeck decoders remove example-decoder
```

- **Install** from HTTPS or SSH Git (`https://...`, `ssh://...`, or SCP-style
  `git@host:org/repo.git` — default HEAD, branch, tag or exact commit) or a local
  editable project. A distribution needs a static project name and `trafficdeck.decoders`
  entry points in `pyproject.toml`. It can depend on PyPI libraries, but you cannot install
  a decoder directly from PyPI. Installing the same source again is a no-op. To switch
  sources, pins or branches, remove the distribution first, then install it again.
- **List** distinguishes installed Decoder Distributions from live Decoder Registrations.
  Update and remove use the normalized distribution name, not a runtime name. For example,
  `example-decoder` below supplies both `example` TCP and `example` WebSocket registrations.
- **Update** previews Git revision and dependency changes. A moved tag counts even when the
  Python version is unchanged; exact commits and editable projects are skipped. No new
  revision means no rebuild or restart. `--all` succeeds or fails as one operation. Confirm
  to apply the exact preview, or use `--yes` for automation. Run the command again if the
  preview expires, the Gateway restarts or another package change makes it stale. There are
  no background decoder update checks.
- **Remove** asks for confirmation unless given `--yes`. It drops unused dependencies without
  needing the removed source. Removing the last distribution returns to the bundled host
  without network access. Removal never deletes your editable checkout.
- **Restart** loads edits to editable package code. `reload` discovers additions, not
  changes to already imported code. For dependency metadata changes, remove and reinstall.
  A missing checkout blocks unrelated changes: restore it or remove that distribution.

Package changes require the running Gateway's private `$TRAFFIC_DECK_HOME/run/admin.sock`,
not `GATEWAY_ADDR`. The CLI neither starts a Gateway nor publishes offline. Web and TUI
controls inspect the host and manage its runtime, not packages. MCP `list_decoders` and
`reload_decoders` operate on registrations; mutation requires `MCP_READONLY=0`.

### Recovery and upgrades

Stop affected capture, decoding imports or redecode before changing packages. A conflicting
operation returns busy rather than queuing, including during preview generation and again
on confirmation. Reading stays available while work runs. Disconnecting the CLI does not
cancel an accepted change; check `trafficdeck decoders list` before retrying.

The Gateway reuses a compatible environment across upgrades, including Go-only changes.
If the Python runtime, host, SDK or protocol bindings change incompatibly, or the environment
is damaged, the Gateway remains usable without external decoding. Check the `decoders` log and
`trafficdeck decoders list`. Run `trafficdeck decoders prepare` to rebuild against the
current runtime **without advancing decoder revisions**. If a package is incompatible,
explicitly update or remove it. These commands work even with the host down. With
`GATEWAY_DECODERS=off` changes are still validated but no persistent host is started.

The Gateway owns `decoder-env/current.toml` and the projects under `decoder-env/envs/` in
its home. Do not edit them or run `uv` there. Each generation locks the shared dependency
tree. Failed validation leaves the committed selection unchanged. If activation or publication
fails, the Gateway tries to restore the previous host. If that also fails, inspect both
errors and repair the committed environment as above. After interruption, restart the Gateway;
it uses the committed selection, not an unfinished candidate. Managed Python decoder hosts
(including `--probe`) exit on Gateway death; external `uv`, `git` and package build tools are
reaped on timeout while the Gateway is running, but are not tracked across a Gateway crash
(`SIGKILL`). They exit when their work finishes; if a third-party build hangs after a crash,
terminate the leftover `uv`, `git` or Python build process manually. See
[ADR-0020](adr/0020-transactional-decoder-management.md).

### Migrating from legacy decoders

There is no automatic conversion or deletion. `decoders.toml`, standalone `decoders/*.py`
files and version-specific environments are no longer sources of active decoders. Keep the
old files for reference until you have verified the replacements.

1. For each Git requirement in `decoders.toml`, install its repository URL with the appropriate
   ref and subdirectory. Use `--rev` with the previously locked commit to keep an exact pin.
   Reinstall each editable project with `install --editable PATH`.
2. Convert standalone files to packages with `trafficdeck decoders init` (see the
   [tutorial](decoder-tutorial.md)). Export classes through entry points instead of a
   `DECODERS` list. Move helper imports and dependencies into the package and declare its
   requirements in `project.dependencies`. Test it and install it as editable or from Git.
3. Check `trafficdeck decoders list` for the expected names and transports. Replace old
   `add`, `sync` and `--no-activate` scripts with explicit operations against a running Gateway.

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

At runtime TrafficDeck supplies its own SDK within your package's compatibility range
(installed wheels or development checkout sources). It does not use your development `.venv`, lockfile, or locally exported test SDK. All external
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

Duplicate `(name, transport)` registrations are rejected, even across distributions.
Each distribution must supply working registrations. A bad import is reported separately from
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
