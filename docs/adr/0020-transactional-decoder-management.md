# 0020 — The Gateway commits external decoder changes transactionally

Status: accepted. Partially supersedes [0016](0016-python-decoder-host.md) (package
configuration, discovery and activation), [0017](0017-frozen-install.md) (installer scope,
runtime selection and home ownership) and [0018](0018-web-viewer-bridge.md) (bridge boundary).

## Context

A CLI could change declarations before a build succeeded, publish an environment before a
running host accepted it, or prune a generation still in use. Keying environments by the
application commit also forced rebuilds after unrelated changes. Package resolution can run
third-party code, so making installation another unauthenticated viewer control would let a
local TCP client execute code as the Gateway user.

## Decision

**One writer per home.** The Gateway holds a lifetime lock on `TRAFFIC_DECK_HOME`. Its
DecoderManager owns preparation, activation, publication and recovery. Clients use a private
gRPC AdminService on `run/admin.sock` (0600 in a private directory), never TCP ControlService
or the Web bridge. Viewer inspection and existing runtime controls remain separate. The CLI
neither starts a Gateway nor writes offline; the installer provisions the bundled host only.

**One shared environment.** Keep the Python host and SDK contract from 0016. Manage external
Decoder Distributions by normalized name, each from one Git or editable source. Require static
project names and package entry points; drop standalone discovery, helper declarations and
registration overrides. One distribution can provide multiple distinct `(name, transport)`
registrations. Sharing one dependency tree costs compatibility between packages, but avoids
one host per distribution and makes validation and activation a single decision.

**One durable commit point.** Under `decoder-env/`, seed a candidate from the committed
`pyproject.toml` and `uv.lock`, the sole registry and lock. Build at `envs/<id>/` because a
`.venv` can contain absolute paths. Never change a committed project in place. Preserve
compatible resolutions, including transitive dependencies and unrelated Git commits. Use
read-only prefix wheels directly or checkout sources in development. Compatibility depends on
host, SDK and proto artifacts and Python identity/ABI, not the TrafficDeck Git revision.

Run `uv pip check` and host `--probe` before stopping the previous host. Reject missing
registrations, duplicate runtime identities and fatal discovery errors. Require a bounded
`ListDecoders` handshake with compatible, expected registrations before atomically and durably
replacing `current.toml` (`env_id`, `runtime_hash`). With `GATEWAY_DECODERS=off`, validate
without activating a persistent host. Removing the final distribution restores the bundled
host offline. No separate desired state, per-version tree or transaction journal is needed.

**Explicit updates.** Preview selected moving refs through uv, comparing commit SHAs rather
than package versions, including for tags. Skip pins and editables. No changed revision means
no rebuild or restart. Show dependency and revision changes; apply the entire confirmed
candidate with `uv sync --locked` or none of it. Previews expire and become invalid after a
commit or restart. No background check resolves decoder sources, even for a preview: build
hooks can execute before confirmation.

Mutations and preview generation exclude each other, affected capture, decoding imports,
redecode and conflicting host work in both directions. Pre-existing runtime `reload` and
`restart` controls remain separate: they exclude package mutations and previews, not active
captures (mid-session host exit follows [0016](0016-python-decoder-host.md) supervision).
Reject conflicts immediately, allow reads, release the guard while awaiting confirmation and
recheck on apply. Bound accepted work by internal deadlines rather than the client's
connection lifetime.

## Consequences

- Before publication, failure leaves the committed pointer intact. Restore the old host if
  handoff failed; if restoration also fails, report both errors and keep the Gateway usable.
  After publication, host crashes are ordinary supervision failures.
- Recovery follows only the committed pointer. Keep the current and previous generations;
  protect running hosts, in-progress candidates of a live Gateway and valid previews while
  collecting abandoned generations on recovery and after mutations. Parent-death tracking
  covers managed Python decoder hosts (persistent hosts and `--probe` runs); external `uv`,
  `git` and package build-backend processes are reaped on timeout by a live Gateway but are
  not tracked across a Gateway crash (`SIGKILL`), and recovery collects uncommitted candidate
  directories without tracking leftover tool processes. This is not a user-visible rollback
  history.
- Startup never fetches or rebuilds. An incompatible or damaged environment leaves external
  decoding unavailable, not its declarations lost. Explicit `prepare` adapts to the runtime
  without advancing revisions; update and removal remain available even with a broken host.
- Legacy files are neither migrated nor deleted. Editable checkouts remain user-owned and
  mutable, so a lock cannot freeze their source. See [migration and recovery](../decoders.md).
