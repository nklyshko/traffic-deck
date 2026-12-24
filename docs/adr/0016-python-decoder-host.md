# 0016 — Protocol decoders are Python packages in a gateway-managed decoder host

Status: accepted; supersedes [0004](0004-compiled-in-go-decoders.md). Protocol decoders
are Python packages or files, not compiled-in Go extensions. Go retains only connection metadata,
declarative matching and the remote-host client needed by the capture pipelines.

> _Amends [0017](0017-frozen-install.md) §1 (which stamped every first-party wheel as `0.0.0+g<sha>`) and §3 (which kept `~/.traffic-deck` shared between dev and installed builds): external decoder packages declare semantic version ranges against `trafficdeck-decoder-sdk`, so first-party wheels keep their semantic base version with `+g<commit>` build metadata and the repo tracks an explicit `VERSION`; dev builds default `TRAFFIC_DECK_HOME` to `<checkout>/.traffic-deck` (untracked) so dev and installed builds do not share declarations or mutable state._

> **Partially superseded by [0020](0020-transactional-decoder-management.md)** — external package configuration, standalone discovery, registration overrides, version-specific environments and activation (§§6.4–6.5 and related notes).

## Context

A protocol decoder today is a Go package under `gateway/decoders/<name>/`, blank-imported in
`cmd/gateway` and compiled into the binary ([0004](0004-compiled-in-go-decoders.md)). That
bought a trivial build and no IPC, and it was the right first step for one decoder written
by the gateway's own author. It does not hold for the second decoder written by anyone else:

- **A decoder cannot live outside this repository.** Adding one means editing `main.go`,
  rebuilding, and carrying the change in a fork. A decoder for a protocol someone reverse
  engineered for their own purposes has no reason to be merged here, and every reason to be
  versioned beside the work that produced it.
- **Nothing loads at runtime.** A decoder written while a capture is open cannot be tried
  against it without restarting the gateway; `redecode` exists precisely because of that gap.
- **Decoder authors already work in Python.** Protocol research and reference clients
  commonly provide Python framing and codec implementations. Every capture module in this
  repo also uses Python over `capture_sdk` ([0008](0008-independent-capture-apps.md)).
  Compression, structured payload codecs, incremental text decoding and parsing libraries
  can remain ordinary package dependencies rather than host extensions.
- **Matching is code, split by transport.** A decoder claims a raw-TCP connection through
  `Matches(StreamMeta)` and a WebSocket one through a second interface, `MatchesWS(WSMeta)`,
  registered separately; the two meta types carry different fields and the batch path has to
  fake an SNI to fill one of them. Hostname, address and byte-prefix decisions hidden in
  decoder code cannot be evaluated without running that code. A declarative descriptor
  keeps these decisions inspectable when the implementation moves out of process.

The alternatives considered, and why they lose:

- **Go `plugin`** needs an identical toolchain *and* identical versions of every shared
  package; a gateway rebuild invalidates every external decoder. Linux/macOS only, cgo.
- **Embedding CPython** (cgo) removes the one property that matters for a tool that runs
  for hours on someone's workstation — a decoder crash cannot take the capture down — and
  locks the binary to one Python ABI.
- **An embedded scripting runtime** (gopher-lua, goja, wazero) requires exposing codec
  libraries and maintaining another authoring environment. It remains a possible second
  tier for one-file, no-install decoders, not a prerequisite for package-based decoders.
- **A process per decoder, enrolled by a manifest** like a capture module. Workable and
  consistent with [0010](0010-supervisor-and-capture-modules.md), but it makes every decoder
  author own a venv, a manifest and a server, and a stream per connection with sync
  `grpcio` spends a pool thread per claimed connection for its lifetime.

The cost of the process boundary was measured, not assumed: Go → Python sync `grpcio` over a
Unix socket or TCP loopback runs at **100–500 µs per chunk and a few thousand chunks per
second per stream**, with the Python handler's scheduling, not serialisation or transport,
as the floor (100 B and 64 KB chunks cost the same per call). Representative recorded
application traffic peaked at **12 messages per second**, ~10 KB/s, leaving three orders
of magnitude of headroom for that workload; this is not a guarantee for every protocol. Unclaimed traffic, which is nearly all of it,
never crosses the boundary at all. A match decision made over RPC would cost one call per
non-HTTP connection (a browser session peaks at ~12 new connections per second), which is
affordable but unnecessary: the rules below are evaluated in Go.

Connection identity combines independently available evidence: TLS SNI, a captured HTTP
Host or Upgrade authority, a source-inferred name, the destination address and port, and
initial client bytes. Availability differs by capture source; the per-app pcap path has
only SNI today, while some sources infer names from higher layers. A protocol marker can
identify otherwise unnamed traffic. A registration chooses whether a name or marker is
sufficient independently, or both are required.

## Decision

### Architecture overview

The proposed runtime has one Go gateway and one managed Python decoder host. External
repositories supply Python packages, not additional services: every active decoder runs
in that host's selected environment. Dev builds use their own untracked checkout home
(`<checkout>/.traffic-deck`), while installed versions under `~/.traffic-deck` keep
version-isolated environments under `decoder-env/<trafficdeck-version>/` so upgrades
and rollbacks do not overwrite each other.

```mermaid
flowchart TB
    subgraph Sources["Decoder sources"]
        Builtins["Reserved built-in registry: currently empty"]
        RepoA["External repository A: Python package"]
        RepoB["External repository B: Python package"]
        Files["Local decoder files: HOME/decoders/*.py"]
    end

    Config["User config: packages, editable projects and dependencies"]
    Wheels["Selected TrafficDeck build: host, SDK and proto wheels"]
    Workspace["Explicit sync: locked, per-runtime environment generation"]
    RepoA --> Config
    RepoB --> Config
    Config --> Workspace
    Wheels --> Workspace
    Export["trafficdeck sdk export --sdk decoders"]
    AuthorSDK["Portable SDK wheel: external project development and tests"]
    Wheels -->|public SDK only| Export
    Export --> AuthorSDK
    AuthorSDK -.-> RepoA
    AuthorSDK -.-> RepoB

    subgraph Gateway["Go gateway process"]
        Supervisor["Supervisor: launch, restart, shutdown"]
        Input["Live capture / pushed flows / batch import"]
        Classify["Transport parsing, TLS decryption where needed, HTTP-first classification"]
        Matcher["Unified ConnMeta + client-byte peek; declarative matcher"]
        Native["Native HTTP handling"]
        Remote["Remote decoder adapter; conn_id + seq routing"]
        Unclaimed["Unclaimed connection: undecoded index"]
        Records["Message records, raw bytes and connection outcomes"]

        Input --> Classify
        Classify -->|HTTP| Native
        Classify -->|custom TCP or WS payloads| Matcher
        Matcher -->|claimed| Remote
        Matcher -->|no match| Unclaimed
        Native --> Records
        Unclaimed --> Records
        Remote -->|decoded messages or decoder_failed| Records
    end

    subgraph Host["Python decoder host process: one shared environment"]
        Discovery["Discovery: package entry points + local files"]
        Service["DecoderService: ListDecoders / Match / Decode / Reload"]
        Sessions["Session map: conn_id to decoder session"]
        Modules["Loaded decoder registrations from external packages and local files"]

        Discovery -->|loaded decoders and descriptors| Service
        Service -->|open / feed / close| Sessions
        Modules -->|new_session| Sessions
        Discovery --> Modules
        Sessions -->|messages or connection-scoped error| Service
    end

    Builtins --> Discovery
    Workspace -->|trafficdeck.decoders entry points| Discovery
    Files -->|DECODERS lists| Discovery
    Supervisor -.->|owns process lifecycle| Service
    Service -.->|ListDecoders: matching descriptors| Matcher
    Matcher -.->|optional Match RPC when needs_rpc| Service
    Remote <-->|one bidirectional Decode stream for all connections| Service
```

- **Loading:** the host discovers built-ins, installed packages from any number of
  repositories, and local files. `ListDecoders` gives Go their descriptors; importing
  decoder code never happens in the gateway.
- **Matching:** Go evaluates the descriptors locally after HTTP classification. Only rules
  with `needs_rpc` invoke Python's `Match`; unclaimed payloads never cross the IPC boundary.
- **Decoding:** each claimed connection gets its own Python session, but all sessions share
  one bidirectional gRPC stream over a local socket. The adapter sends `OpenConn`, ordered
  `Chunk` requests and `CloseConn`, and routes results by `conn_id` and `seq`.
- **Failures:** a decoder exception fails its connection; a host exit loses all its active
  sessions. The gateway retains bytes and already emitted messages, records the outcome,
  and supervises host recovery. Native HTTP handling does not depend on the decoder host.
- **Repository configuration:** decision 6 defines package declarations, SDK export and
  explicit environment sync. A decoder author uses the exported SDK wheel in their own
  project; the host uses its runtime's exact compatible wheel set. Gateway startup neither
  fetches Git repositories nor changes an environment.

**1. One first-party Python process, the *decoder host*, owned by the supervisor.** It is a
service in the sense of [0010 §6](0010-supervisor-and-capture-modules.md): spawned at gateway
launch (not lazily — the gateway needs every decoder's match rules before the first
connection), kept up, group-killed on shutdown, logged to `logs/decoders.log`. It is
resolved by the same executable-based install resolver as the MCP server —
`TRAFFICDECK_SERVICE_DECODERS` override, else a prepared dev host from `decoders/host/` or
the installed host, with the custom environment selection in decision 6 — and switched off
with `GATEWAY_DECODERS=off`. A gateway that cannot locate it logs that and runs with no
protocol decoders, as it does today for a missing MCP launcher.

**2. The host speaks `DecoderService`; the gateway is the client.** The same inversion as
`CaptureSourceService`: the gateway spawns, allocates the address, and dials.

```proto
// proto/traffic/v1/decoder.proto
service DecoderService {
  // Every decoder the host has loaded, with its match rules. Called once after the host
  // comes up and again after Reload; the gateway matches connections against the result
  // itself, so a connection no decoder claims never reaches the host.
  rpc ListDecoders(Empty) returns (DecoderList);

  // The escape hatch for a rule the descriptor cannot express. Called only for decoders
  // that set needs_rpc, and only for connections that pass their declarative rules.
  rpc Match(MatchRequest) returns (MatchResponse);

  // One stream per host, multiplexing every claimed connection by conn_id. Opened when
  // the first connection is claimed and held for the host's lifetime.
  rpc Decode(stream DecodeRequest) returns (stream DecodeResponse);

  // Re-scan for decoders. Adds new ones in place; reports the ones whose source changed
  // and cannot be reloaded in-process (see 7).
  rpc Reload(Empty) returns (ReloadResponse);
}

message DecoderList {
  uint32 api_version = 1;
  repeated DecoderDescriptor decoders = 2;
  repeated DiscoveryDiagnostic diagnostics = 3; // source, decoder name if known, error
}

message DecoderDescriptor {
  string name = 1;                   // short id, becomes the flow's protocol (upper-cased)
  Transport transport = 2;          // one registration per carrier (see 3)
  repeated MatchRules match = 3;     // OR'd; see 5
  repeated string ws_frames = 4;     // WS only: which frame kinds reach it; default ["binary"]
  string source = 5;                 // where it was loaded from, for the viewer and the log
}

message DecodeRequest {
  oneof op {
    OpenConn  open  = 1;  // conn_id, decoder, the ConnMeta it matched on
    Chunk     chunk = 2;  // conn_id, seq, from_client, data, ts_unix_micros
    CloseConn close = 3;  // conn_id — the host drops the session and its buffers
  }
}
message DecodeResponse {
  string conn_id = 1;
  uint64 seq = 2;                       // the chunk these messages completed on
  repeated DecodedMessage messages = 3; // from_client, payload, content_type, ts, fields
  string error = 4;                     // set once; the host has closed this conn
}
```

`DecodedMessage` is `decoders.Message` field for field ([0005](0005-message-shaped-records.md):
no opcode; a protocol's own opcode is one of its `fields`). `api_version` is the contract
version the host implements; the gateway refuses a host whose major differs from its own
and says which side to update.

**3. One connection model for every transport.** The raw-TCP and WebSocket interfaces of
[0004](0004-compiled-in-go-decoders.md) use one connection model. Each decoder registration declares one
`transport` and is identified by `(name, transport)`. A protocol may expose separate TCP
and WS registrations with the same name and its own shared session implementation; the
host never coordinates them or assumes shared state. Entry-point names are discovery
labels, not registration identities. Every call site — live TCP, live WS, the batch
stitcher, pushed flows — describes a connection the same way:

```proto
enum Transport { TCP = 0; WS = 1; }   // additive: HTTP bodies, UDP, QUIC streams later

message ConnMeta {
  Transport transport = 1;
  repeated Name names = 2;            // {name, source}: sni | host | authority | dns | cert
  string server_ip = 3;
  uint32 server_port = 4;
  string client_addr = 5;
  string path = 6;                    // WS: the Upgrade request path; "" elsewhere
  bytes  first_client_bytes = 7;      // TCP: peeked client stream; WS: first non-empty client data message (up to 64 KiB)
}
```

`names` carries every name the gateway has for the server with where it came from, in
precedence order: the SNI; the capture source's inferred name (a Host header, an
`:authority`, a DNS answer — the mitmproxy addon's `hostname.source` today); the Upgrade
authority on WS. Certificate SANs and in-gateway DNS inference for the pcap sources are
follow-ups that add entries to this list and change nothing else. The batch stitcher's
`SNI: f.Authority` fudge goes away with it.

The gateway owns TLS recognition and decryption. For recognized TLS, decoders receive
only decrypted application bytes. If the gateway cannot decrypt the stream, it remains
undecoded rather than being offered to a protocol decoder as ciphertext.

Recognition is best-effort. The native TCP path considers the record prefixes available
in both directions before committing to a transport. It does not wait for a server reply
to rule out TLS on an otherwise unrecognized client stream, or scan arbitrary payloads
for record boundaries. A capture can start inside an encrypted record. When no TLS
framing is recognized, the raw stream remains eligible for normal protocol matching;
decoders must tolerate incomplete, unrelated, malformed or encrypted input.

The same separation of responsibilities holds one layer up: a transport that hides its
content — MTProto's obfuscated2, its fake-TLS, anything keyed on a shared secret — is
undone by a capture source that *is* the endpoint the client agreed to talk to (a genuine
MTProxy module pushing the de-obfuscated stream, as the mitmproxy module does for TLS), not
by a decoder guessing at ciphertext. Such a source re-emits the stream in its plain
transport form (the inner tag an obfuscated header carried goes back in front, so a
`prefix` rule matches it like any other connection) and says what it knew in the flow's
metadata. What a proxy cannot have — an end-to-end key the client holds — stays what it is:
the decoder frames the encrypted payload and names its fields, and reads only what is
plaintext on the wire.

A `Session` is created per claimed connection with its `ConnMeta`, so a framer that wants
WebSocket message boundaries (XMPP over WS, RFC 7395: one stanza per message) has them, and
one whose application framing is shared across carriers can reuse the same session parser.
On WS the gateway feeds one frame payload per `Chunk`, `ws_frames` says which kinds
(`binary` by default; a JSON-over-text-frames protocol opts into `text` to get `fields`
columns); on TCP it feeds decrypted segments. The record's opcode column keeps its
[0005] meaning either way (`binary` for a WS frame, the decoder's name for a raw stream);
that is a property of the row, not of matching.

**4. One stream, all connections.** A stream per connection would cost a sync-`grpcio`
pool thread per claimed connection for its lifetime; one stream per host costs the same per
chunk, keeps per-connection ordering for free (one writer, one reader), and lets the host
be a single loop over a `dict[conn_id, Session]`. The price is head-of-line blocking — a
slow `feed` delays every other connection's result — which at microseconds per frame is
invisible, and which the GIL would impose anyway. The other price is that a stream failure
loses every in-flight connection's framing, so the host **must** contain a decoder's
exception to its own connection: catch it, send `error` for that `conn_id`, drop the
session, carry on. The stream dies only with the process.

The gateway keeps a concrete descriptor-backed decoder handle and a remote session per
`OpenConn`. `gateway/decoders/remote` owns the stream; its `Session.Feed(turn, wsFrame)`
returns messages and an error, and `Close()` releases connection state. Feed sends a `Chunk`
under the stream's write lock and blocks on its connection's result channel until the
matching `seq` arrives (demultiplexed by a single reader goroutine), a stream error, or
`GATEWAY_DECODER_TIMEOUT` (default 10 s) — the latter two fail the session. Synchronous first
keeps publication ordered; the `seq` in both directions permits pipelining later without
changing the proto. `Match(ConnMeta)` and `All()` operate exclusively on the host's descriptor
snapshot, using the same API for TCP and WS. There is no compiled-in registration API,
transport-specific decoder interface, or error-discarding legacy Feed fallback.

**5. Matching is declarative and evaluated in Go.** A decoder says which connections are
its own in a form the gateway can test without an RPC — so the decision that nearly every
connection is nobody's business costs nothing, and the gateway still knows a connection
*would* have been a decoder's when the host is down (see 8).

```proto
enum MatchMode { ANY = 0; ALL = 1; }
message MatchRules {
  MatchMode combine = 1;             // ANY (default) or ALL across populated identity groups
  repeated string host = 2;           // suffix on any of ConnMeta.names (label boundary)
  repeated string ip_prefix = 3;      // dotted IPv4 prefix or IPv4/IPv6 CIDR on server_ip
  repeated PrefixRule prefix = 4;     // bytes at an offset of first_client_bytes
  repeated string path_prefix = 5;    // WS only; rejected on TCP registrations
  repeated uint32 port = 6;           // AND: constrains the rules above
  bool needs_rpc = 7;                 // AND: also ask Match (which receives the ConnMeta)
  uint32 peek_bytes = 8;              // how much of first_client_bytes a code matcher needs
}
message PrefixRule { uint32 offset = 1; bytes magic = 2; bytes mask = 3; }
```

Within one `MatchRules`, values inside each identity group (`host`, `ip_prefix`, `prefix`,
`path_prefix`) are alternatives. `combine=ANY` ORs populated groups; `combine=ALL` ANDs
them. Empty groups do not participate, and no identity groups means unconstrained identity.
`port` and `needs_rpc` are always AND constraints, outside `combine`; a descriptor's `match`
entries are OR'd. The gateway filters registrations by connection transport before evaluating
rules. TCP registrations reject `path_prefix` and WS frame declarations instead of silently
ignoring them. `host` is one rule, not one per name source, because a decoder does not care how the
gateway learned a name; a decoder that must distrust inferred names is the case for a
narrowing option later, not a second rule now. `host` matches at a label boundary:
`example.test` matches `api.example.test` and not `notexample.test`.

`prefix` is how a protocol with a start-of-connection marker claims a connection that
arrived with no name — an IP-literal connect, a source that could not name the server, a
future ECH client. The gateway computes the longest declared peek over loaded TCP registrations
— the end of every `prefix` rule, and `peek_bytes` for a code matcher that has no prefix
to imply one (an MTProto `full` or obfuscated2 stream needs 64 bytes to judge) — and, for
a connection native protocol classification did not take, holds dispatch until it has
that many client bytes, the server supplies a non-native prefix, or the connection ends.
Supported native layers (transport, TLS, HTTP and WebSocket framing) are handled or checked
before any protocol decoder API is reached, including an optional `Match` RPC. The native
HTTP implementations own recognition and return `NeedMore`, `Recognized`, or `NotRecognized`;
there is no separate protocol classifier. Only `NotRecognized` from all native application
handlers permits custom matching. Recognition is independent of emitted flows and remains
binding if later native parsing fails. In particular, native HTTP/2 handling uses the same
library frame-header parser for recognition, not duplicated SETTINGS payload validation.
Recognition examines both directions: server-first HTTP/1 responses and HTTP/2 SETTINGS
must not become raw custom connections merely because client bytes have not decrypted yet.
Fragmented native prefixes remain buffered within the 64 KiB peek limit; an unresolved
`NeedMore` at EOF or the limit is indexed as undecoded without custom matching. Unclaimed
`NotRecognized` plaintext is also indexed directly, rather than fed to a fallback HTTP parser.
The batch path asks the same native handlers for their verdict even when native control
frames produced no HTTP request/response flow. WebSocket protocol decoders receive only payloads after native
upgrade and frame parsing. Thus a decoder's host rule never swallows a recognized HTTP
connection to the same host. When several decoders claim a connection the lowest name wins.

`needs_rpc` is the escape hatch for a rule the descriptor cannot express: the decoder's own
`match(conn)` is called with the full `ConnMeta`, names, addresses and peeked bytes
included. It is a pre-filter *plus* a call, never a call instead of a pre-filter, and a
decoder with empty rules and `needs_rpc` pays for one `Match` on every non-HTTP connection —
allowed, its author's choice. Matching is evaluated once per connection; no cross-connection
cache is used initially. Such a cache would need every matcher-visible field, including path,
client address, transport and registry generation, not just host and prefix. The one
behavioural difference between the two kinds of rule is what happens while the host is
down: a declarative claim is still recognised (see 8), an RPC one cannot be, so such a
connection is recorded as `unparsed`. What code matching cannot do is look past the peek
window or at the server's bytes, or claim a stream retroactively after reading a few
frames; a provisional claim released on failure is deliberately not in this design.

For example, a package can export independent registrations sharing its own session parser:

```python
RULES = (MatchRules(host=("api.example.test", "socket.example.test"),
                    prefix=(Prefix(magic=b"EXAMPLE\x00"),), combine=MatchMode.ALL),)

class ExampleTCPDecoder(Decoder):
    name = "example"
    transport = Transport.TCP
    match_rules = RULES

    def new_session(self, conn: ConnMeta) -> ExampleSession:
        return ExampleSession()

class ExampleWebSocketDecoder(Decoder):
    name = "example"
    transport = Transport.WS
    ws_frames = ("binary",)
    match_rules = RULES

    def new_session(self, conn: ConnMeta) -> ExampleSession:
        return ExampleSession()
```

Both registrations require a matching hostname **and** the prefix. Values inside the host
group remain alternatives. No-name prefix fallback is not implicit: a package that wants
it adds another rule, which is OR'd with the first. For WebSocket, when any candidate
decoder depends on `first_client_bytes` (`prefix`, `peek_bytes`, or `needs_rpc`), selection
waits for the first non-empty client data message (up to 64 KiB) and buffers earlier server
frames up to 4,096 frames or 16 MiB before replaying them once selection finishes (if the
bound is hit or the stream closes without client bytes, matching evaluates against empty
`first_client_bytes`, so prefix rules flush raw while RPC/host-only rules can still decide);
control frames pass through raw immediately. Native HTTP
classification remains prior to raw-TCP matching.

**6. The decoder SDK is exported as a wheel; external decoders are ordinary packages.**
A decoder author's project and the gateway's execution environment are different things.
The author owns the former; TrafficDeck builds the latter from the selected runtime's
first-party wheels and the configured external packages. Neither imports SDK code through
`PYTHONPATH`, reaches into an app bundle, or shares a mutable venv with another runtime.

### 6.1 Package boundaries and public contract

Three distributions have different owners and responsibilities:

| Distribution | Import package | Responsibility |
|---|---|---|
| `trafficdeck-decoder-sdk` | `trafficdeck_decoder_sdk` | Public Python types, validation and in-memory testing helpers; pure Python, no runtime dependencies. |
| `trafficdeck-decoder-host` | `trafficdeck_decoders` | Discovery, session dispatch, protobuf conversion and gRPC server; no protocol codec dependencies. |
| `trafficdeck-proto` | `traffic.v1` | Generated RPC bindings, including `decoder.proto`; the existing shared project under `proto/python`. |

The SDK and host are separate projects under `decoders/sdk/` and `decoders/host/`. The
host depends only on the SDK, proto and `grpcio`; protocol packages own their codec libraries.
External distributions register decoder classes independently through `trafficdeck.decoders`
entry points, for example `example_tcp = "example_decoder:ExampleTCPDecoder"` and
`example_ws = "example_decoder:ExampleWebSocketDecoder"`. Their implementations and protocol
regression/fuzz fixtures live in those packages, not in TrafficDeck. The SDK and host impose
no protocol codec dependencies. `make install` prepares the host and synchronizes the user's
declared external packages; it does not choose or enroll any protocol implementation.
The reserved built-in registry is empty.

The public SDK exports `Decoder`, `Session`, `Message`, `Chunk`, `MatchRules`, `Prefix`,
`ConnMeta`, `Transport` and `MatchMode`. A decoder registration declares `name`, `api_version`, `transport`,
`match_rules`, optionally `ws_frames`, and `new_session(conn)`. An optional `match(conn)
-> bool` implements the RPC escape hatch; the rule attribute is named `match_rules` so it
cannot collide with that method. A session's `feed(chunk: Chunk) -> list[Message]` receives
`from_client`, `data` and `ts_unix_micros`; WS chunks also identify `text` or `binary`.
This preserves arrival timestamps without making decoder authors depend on protobuf types.
Sessions must accept arbitrary TCP chunking and buffer incomplete frames. The host adapts
these Python objects to the existing Go message contract, rather than exposing its RPC
implementation as the authoring API.

There are two independent compatibility checks:

- **Python SDK contract:** an integer `api_version` declared by each decoder, initially 1,
  checked by the host. The SDK package uses semantic versions; a decoder declares the
  compatible package range (for example `>=1.0,<2`, or a higher minimum if it uses a newer
  feature). A breaking Python API requires a new contract major. Ordinary additive changes
  stay within the compatible major.
- **Host RPC contract:** `DecoderList.api_version` from decision 2, checked by Go. It versions
  the gateway/host wire protocol, not the SDK distribution's build or the external package.

The singular-transport registration interface finalizes the current contract version 1 and
package version 1.0.0. Earlier transport-list drafts are replaced outright: there is no
compatibility adapter, alternate interpretation or reserved legacy protobuf field.

First-party wheel versions retain their package version and add build provenance, such as
`1.0.0+g<commit>` for the SDK. A dirty dev build also incorporates a source-content digest;
a commit alone cannot identify it. The host execution environment pins its exact SDK, host
and proto artifacts. Incompatible external requirements fail resolution before activation;
TrafficDeck never substitutes an older SDK just because a decoder bundled one for tests.

### 6.2 Exporting the SDK

The shared command namespace is:

```sh
trafficdeck sdk export ./wheels --sdk decoders
```

`<dir>` is the wheel output directory itself, not an external project's root. The
`--sdk decoders` selector exports the public decoder SDK; without a selector the command
exports all public SDKs available from that TrafficDeck build. For decoders it writes:

```text
wheels/
  trafficdeck_decoder_sdk-1.0.0+g<commit>-py3-none-any.whl
  sdk-export.toml
```

The manifest records the SDK contract, package version, TrafficDeck build identity and wheel
SHA-256. It is provenance for tooling, not a signature or a substitute for trusting code.
Only public SDK artifacts are exported; decoder authors do not need the host or proto wheel
because they do not implement a gRPC service. The capture SDK selector may export proto as
its dependency; that does not turn proto into a decoder authoring dependency.

An installed binary copies its exact prebuilt SDK wheel from the prefix's `wheels/`, with
no network, `uv` or source checkout required. A dev build builds the wheel from its selected
checkout using `uv`, including dirty-source provenance; this is an explicit export/build
operation, never work hidden in gateway startup. Both follow ADR-0017's executable-based
resolution, not `cwd`. `make install` must preserve the SDK's semantic base version instead
of rewriting every first-party package to `0.0.0+g<commit>`.

Export is idempotent for identical artifacts. It refuses a conflicting existing SDK export
and leaves unrelated files untouched; exporting a new SDK into a new directory is always
safe. An author deliberately replaces the old export when upgrading, then re-locks and tests.
Public SDK packages need not be published to PyPI. Wheel export itself grants no license:
the repository currently has no declared software license, so redistribution is a release
prerequisite for the project owner to resolve. Once selected, that license must be included
in the wheel; no license text is fabricated by the implementation.

### 6.3 An external decoder repository

A repository can register any number of decoders. `trafficdeck decoders init <dir> [--transport tcp|ws|both]`
scaffolds this layout (refusing nonempty targets, exporting the SDK wheel into `wheels/`, and
generating bounded framing examples and unit tests) while keeping runtime enrollment and
activation separate. Its minimal project looks like:

```text
example-decoder/
  .gitignore                # ignores wheels/
  pyproject.toml
  uv.lock                   # optional; may remain tracked
  wheels/                   # generated locally via `trafficdeck sdk export`; Git-ignored
    trafficdeck_decoder_sdk-<version>-py3-none-any.whl
    sdk-export.toml
  src/example_decoder/__init__.py
  tests/
```

```toml
[project]
name = "example-decoder"
version = "0.1.0"
requires-python = ">=3.12"
dependencies = ["trafficdeck-decoder-sdk>=1.0,<2"]

[project.entry-points."trafficdeck.decoders"]
example_tcp = "example_decoder:ExampleTCPDecoder"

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

The author exports the SDK into the Git-ignored `wheels/` directory, then runs `uv sync`
and their unit tests in this repository's own `.venv`. The SDK's test helpers instantiate
sessions, feed directional chunks and inspect messages without a running gateway, a phone
or a capture. Build/test dependencies remain the project's to declare. `wheels/` and its
provenance manifest are generated local development artifacts and are not committed to the
decoder repository; `uv.lock` can remain tracked (or ignored). On a fresh clone, the author
re-exports the SDK (`trafficdeck sdk export ./wheels --sdk decoders`), refreshes the SDK
entry if locked (`uv lock --upgrade-package trafficdeck-decoder-sdk`), and runs `uv sync` —
with no absolute dependency on an app bundle or TrafficDeck checkout. Obtaining other
dependencies still requires an index/cache unless separately vendored.

The package's dependency on the SDK is a compatibility range, not an absolute wheel path
or a direct reference to the author's app. The explicit named flat index supplies only
`trafficdeck-decoder-sdk` for local uv development without pinning a wheel filename; it is
not a transitive installer instruction. When TrafficDeck installs the package, TrafficDeck
supplies its own exact compatible SDK wheel. The author's `uv.lock`, `.venv` and locally
exported test SDK are not copied into the host environment. Each external package owns its
codec dependencies; the SDK remains lightweight. Multiple repositories are just multiple
installed distributions, not nested venvs or separate servers.

### 6.4 Configuration and TrafficDeck-managed environments

The user-owned `$TRAFFIC_DECK_HOME/decoders.toml` declares external packages and optional
local-file dependencies, kept separate from `config.toml` so package commands never rewrite `config.toml`:

```toml
# $TRAFFIC_DECK_HOME/decoders.toml
packages = [
  "example-decoder @ git+https://example.org/team/example-decoder.git@v0.2.0",
  "other-decoders @ git+https://example.org/team/other-decoders.git@v1.0.0",
]
dependencies = []
editable = []
```

`dependencies` is for imports used by standalone files under
`$TRAFFIC_DECK_HOME/decoders/*.py`; packaged decoders declare their own dependencies.
Local development is also supported by `trafficdeck decoders add --editable /path/to/repo`,
which records the absolute checkout path in `editable`, not as a portable Git spec. The
managed uv project represents those entries as editable path sources. They are explicitly
machine-local and may change without a package update.

TrafficDeck owns the generated runtime projects; users do not run `uv add` inside them.
`trafficdeck decoders add <spec>` updates the configured package list and invokes sync;
`trafficdeck decoders sync` applies the current declarations. `trafficdeck decoders update`
is the explicit operation that refreshes previously resolved external revisions/dependencies.
These commands call `uv` and may use the network. A Git tag or branch is resolved to an exact
commit in the managed lockfile; ordinary sync preserves existing compatible resolutions,
whereas update deliberately refreshes them. No credentials are written into package specs;
private repositories use the user's Git credential setup.

Synced environments live under `$TRAFFIC_DECK_HOME/decoder-env/<trafficdeck-version>/`:

```text
$TRAFFIC_DECK_HOME/                    # ~/.traffic-deck installed, <checkout>/.traffic-deck in dev
  config.toml                          # gateway settings
  decoders.toml                        # decoder package/dependency declarations
  decoders/*.py
  decoder-env/                         # synced environments (created only when decoders.toml is non-empty)
    <trafficdeck-version>/
      active.toml                      # env_id, trafficdeck_version, desired_hash
      envs/<env-id>/
        pyproject.toml
        uv.lock
        wheels/                        # exact first-party host, SDK and proto wheels
        .venv/
```

Each TrafficDeck binary carries an explicit version (`VERSION` + commit hash, e.g.
`0.4.0+g<commit12>` for installs and `0.4.0-dev+g<commit12>[.dirty]` for dev builds), also
recorded in `$PREFIX/install.toml` and `active.toml` (dev builds additionally record the
first-party Python source digest). Resolution explicitly sources all first-party distributions
from the local wheel set and pins them; an index or external wheelhouse cannot replace them.
Development and installed builds use separate homes by default. Within one home, each clean
version keeps its own directory under `decoder-env/` so rolling back to a clean version
preserves its working environment.

**Exception: dirty decoder environments are disposable.** We support one dirty build at a
time per `TRAFFIC_DECK_HOME`. To bound disk use across repeated dirty builds, publishing a new
generation for any version (including a clean one) prunes all other dirty version directories
in that home. This covers both `.dirty` development builds and `.dirty.<digest>` frozen
installs. Pruning does not check the install prefix or whether a host is still running, and
`--no-activate` suppresses the restart, not pruning. Dirty builds that must survive another
build's sync need their own home. Recovery requires an explicit sync with the affected build.

Sync takes an interprocess lock, creates a new environment at its final path (venvs must not
be renamed), resolves and installs packages (`update` adds `--upgrade --refresh` so
same-version local `file://` sources rebuild cleanly), checks dependency consistency, and
probes discovery in a disposable process. A failed build or compatibility/import probe deletes
the staging directory, leaves `active.toml` untouched, and reports the errors. Valid package
metadata cannot prove a decoder's behavior correct; it still needs fixtures. Sync never
updates an existing environment in place. An atomic `active.toml` update selects the
successfully built environment, and superseded directories beyond the active and immediately
preceding environment are pruned to bound disk usage. Retaining two generations without
cross-process leases is an intentional trade-off: normal installs and updates activate
immediately, version upgrades are isolated under separate `<trafficdeck-version>` directories,
and running multiple unactivated syncs/updates against a single still-running host on the same
version — including an ordinary `sync`/`update` after a prior `--no-activate` preparation
before activating, which prunes the running generation prior to handoff — carries the accepted
risk that a failed activation leaves the old host pointing at a pruned directory (recoverable
by activating or restarting the decoder host into the newly prepared environment). Activation restarts that gateway's host,
and existing sessions fail as in decision 8. A running gateway receives the activation request
through its control endpoint; an offline sync (or `--no-activate` on `add`/`sync`/`update`)
only prepares the next launch. Activation verifies that the request's TrafficDeck version
matches the running gateway, so a dev CLI cannot silently switch an installed gateway's host.
Configuration changes from `add` remain visible even if sync fails, with desired and active
state reported separately; a failed sync never claims the package is running.

A fresh installation has a prebuilt host venv, following ADR-0017, with no protocol decoders
bundled. With no external customization (`decoders.toml` empty or absent), `Select` and `Sync` launch or
return that prebuilt host directly without `uv`, downloads, or writing to `$TRAFFIC_DECK_HOME`
(still probing discovery when standalone `$TRAFFIC_DECK_HOME/decoders/*.py` files exist, or before
removing `active.toml` if the user cleared their last configured decoder). Custom package
environments are prepared only by explicit add/sync/update commands; starting the gateway
executes the selected environment's Python directly, not `uv run`. `Select` never spawns
Python or unzips wheels. If configuration has changed, startup retains the current version's
last valid environment and reports that sync is pending. If `active.toml` is missing or was
built for a different TrafficDeck version, startup reports that sync is required and leaves
the decoder host stopped with an empty protocol registry until `trafficdeck decoders sync`
is run. It never silently loads an environment
built for another TrafficDeck version, never fetches newer Git code, and never modifies a
signed/frozen install. An already selected but corrupted environment for the current version
is reported as unavailable, not silently replaced. A dev gateway prepares its default host
venv via `make build` / explicit sync.

### 6.5 Discovery after environment selection

Discovery runs only inside the selected host environment, in deterministic order:

1. The host's explicit built-in registry.
2. `trafficdeck.decoders` entry points, sorted by distribution and entry-point name. Each
   entry point resolves to a decoder class with a public SDK contract version.
3. Sorted `*.py` files under `$TRAFFIC_DECK_HOME/decoders/`, each exporting a `DECODERS` list.

Across different sources, later definitions shadow earlier ones only for the same
`(name, transport)` pair, with both provenance and transport logged. Duplicate
`(name, transport)` registrations within the same source (for example, two entries in one
local file's `DECODERS` list) do not override: the first registration is retained and each
duplicate is rejected with a discovery diagnostic. A TCP override does not replace the same name's WS
registration. Listing exposes separate registrations; `--decoder name` selects both carriers.
Match and session-open requests address a registration by name plus the connection's transport.
SDK contract and descriptor validation run before registration; ordinary import errors are
connection-independent discovery diagnostics, not fatal to other decoders. `ListDecoders`
returns active descriptors and a separate diagnostics list (source, name when known, error),
rather than pretending an import error is an active decoder's `source`. The managed sync probe
intentionally fails activation on any discovery diagnostic — including errors from configured
packages or local `$TRAFFIC_DECK_HOME/decoders/*.py` files — so a broken environment never
replaces the active one; runtime startup and reload remain nonfatal and surface later errors
from editable code or local files in diagnostics. Local files with only dependencies
already present can be added with reload alone; new dependencies require a sync. Discovery
never executes `uv`, resolves repositories or installs packages.

**7. Reload adds new sources; edits require an explicit host restart.** `Reload` discovers
new sources and adds previously unregistered `(name, transport)` pairs. The host caches
successful imports even when all registrations are shadowed, because importing again can
repeat side effects. Failed imports can be retried. Reload does not fingerprint source files
or helpers: directory-wide checks flag unrelated edits and cannot reliably track Python's
dynamic dependencies. Edits are neither detected nor applied. Removed sources and new
overrides that would replace an active registration still report `stale` by name and transport.
Existing registrations remain active until restart because `importlib.reload` cannot reliably
replace classes with module-level state. `ControlService.ReloadDecoders(ReloadDecodersRequest{restart})` wraps
it: `restart=false` adds, `restart=true` restarts the host process through the supervisor
(connections open at that moment are recorded as failed, see 8). Explicit restart never runs
`uv` or resolves dependencies, and re-selects the current TrafficDeck version's already-prepared
active environment (so an offline `--no-activate` sync can be picked up by restarting);
automatic crash recovery stays pinned to the previously launched environment. CLI `restart`
passes its TrafficDeck version so a mismatched CLI build cannot restart another running gateway.
Building or updating a decoder environment happens only through the explicit `add`/`sync`/`update`
operations in decision 6. Dependency declarations, helper-module changes and removals require a restart rather than
partial module unloading. The web and TUI decoders lists offer reload/restart and show the
active runtime, pending configuration and discovery diagnostics; the MCP server exposes
`list_decoders` always and `reload_decoders` only with `MCP_READONLY=0`, like capture control
([0015](0015-agents-drive-capture-over-mcp.md)).

**8. A decoder's failure is a connection outcome, not a gateway event.** A raw-TCP connection
whose decoder errors, times out, or whose host is down when it is claimed is recorded as
undecoded with the new reason `decoder_failed`, detail = the decoder's name and the error's
first line; its raw bytes stay on the flow as they do today, and the undecoded index already
tells the viewer why. A WebSocket connection is already natively decoded (HTTP 101 + WS
frames), so a matched WebSocket decoder failure is recorded on the WebSocket flow itself
(`flow.error` = decoder name + first error line) rather than in `undecoded_connections`, with
failing and subsequent frames falling back to raw WebSocket messages. A flow that had emitted
frames before the error keeps them. The host
exiting unexpectedly after completing its initial handshake is the first case that needs
the restart policy [0010] deferred:
restart with exponential backoff (1 s → 30 s), give up after five exits in ten minutes and
log that decoders are off until `ReloadDecoders{restart}`. An exit *before* the initial
handshake intentionally does not enter the restart loop: startup exits are typically
deterministic environment or packaging failures, and retrying during boot would either
delay UI startup or race with one-shot CLI commands; instead the host stays stopped with
status `host exited during startup` until fixed and restarted explicitly. While a
previously started host is down, matching still
runs from the last descriptors — the claim is recorded as `decoder_failed` with detail
`decoder host unavailable`, not as `unparsed` — so a restart mid-capture resumes decoding on the
next connection without re-matching anything.

**9. The batch path feeds coarse chunks.** `import --engine native` and the tshark-follow
path feed a direction's reassembled bytes as it has them rather than per segment;
`Session` already promises to accept any chunking, so a 150k-segment capture becomes a few
hundred calls. Re-importing a session's `capture.pcap` + `key.log` therefore works for a
decoder added after the capture (the partial CLI `redecode` command was removed to avoid
multi-version session state). A new `trafficdeck decoders test --pcap <p> --keylog <k>
[--decoder name]` runs the native pipeline with the host and prints messages to stdout
without creating a session — the authoring loop.

**10. Trust and exposure are unchanged.** The workspace is executable trust, like
`plugins/` and a shell rc file; it is documented, not sandboxed. The host listens on a Unix
socket the gateway allocates inside a `0700` directory under `$TRAFFIC_DECK_HOME/run/` (falling
back to `os.TempDir()` and `/tmp` when the home path would exceed `sockaddr_un`'s length limit)
and passes in `DECODER_HOST_ADDR`; nothing binds a TCP port or is reachable off-host.

## Consequences

- **A decoder is a Python file, or a package on PyPI or in a git repo.** No fork, no
  rebuild, no manifest; adding one at runtime is a drop into a directory and a reload.
  Protocol-specific framing, codecs and fixtures stay with the package that owns them.
- **Matching is data, so it is cheap, cacheable and honest.** No RPC on unclaimed traffic;
  the viewer can list what each decoder claims; a connection claimed while the host is down
  is labelled as such. The cost is a small rule language — four identity rules and two
  constraints — and the peek-and-hold step in the live path for connections HTTP did not
  take. A decoder that genuinely needs code still has `needs_rpc`.
- **Obfuscated transports are capture modules, not matching rules.** A decoder for a
  protocol like MTProto declares its plain transports (`prefix` for abridged/intermediate/
  padded, `peek_bytes` + `needs_rpc` for `full`, `ip_prefix` for the fixed DC ranges a
  client ships instead of using DNS, WS by host and path); its obfuscated and fake-TLS
  variants reach it only through a proxy module that terminates them. The matching
  language stays small because it does not have to describe transport decryption.
- **One connection model, so one more transport is one more enum value.** HTTP request
  bodies (protobuf, msgpack, gRPC-web over POST) and raw UDP (dropped today as
  `undecoded.udp`) become additive work at the call sites, with no decoder changing. That is
  what the TCP/WS unification buys beyond tidiness.
- **Python becomes a runtime requirement for protocol decoders.** It already is one for the
  TUI, the MCP server and every capture source, so the set of installations that lose
  something is empty; the gateway still decodes HTTP/1.1, HTTP/2, HTTP/3 and WebSocket
  with no host at all.
- **One process, one venv, one GIL.** All decoders share the host, so decoding is
  serialised and a heavy decoder slows the others. At messenger rates this is not
  measurable. A decoder that needs isolation — a conflicting dependency set, or real
  per-byte work — is the deferred case: a standalone process speaking the same
  `DecoderService`, enrolled by a manifest `[decoder]` block, which the registry would
  treat as a second host. The proto needs nothing for it; the supervisor needs a second
  dial. Not built until something needs it.
- **Per-chunk latency is paid synchronously on claimed connections.** ~200 µs per chunk in
  the live-decode goroutine, invisible at observed rates. If a protocol ever makes it
  visible, pipelining is a change to the adapter alone.
- **`import` gets slower on captures that are mostly custom protocol** — tens of
  seconds for a 200 MB capture through Python — and remains faster than the tshark batch
  path it sits beside. Chunk coalescing (9) is what keeps it there.
- **Names on the pcap path are the SNI until the follow-ups land.** Certificate SANs (the
  live decryptor skips TLS 1.3 handshake-phase records today; reading `Certificate` needs
  the handshake secret the key-logs already carry, ~1 day) and in-gateway DNS (~2 days,
  including recording lookups as hidden flows as the mitmproxy path does) each add a `Name`
  source and nothing else. Current matching can use the names already available or an
  explicit prefix fallback where a registration permits it.
- **No unused native extension tier.** The compiled-in registry, separate TCP/WS interfaces
  and legacy compatibility helpers are removed rather than retained for hypothetical Go or
  WASM decoders. A future tier requires its own concrete use case and decision. Go's core
  HTTP/TLS/WebSocket processing and the host's declarative matcher are unchanged.
- **A public, portable SDK rather than a path into TrafficDeck.** Exported wheels let a
  decoder repository develop and test independently, without installing the host or RPC
  libraries. SDK compatibility becomes a maintained interface; the wheel export and its
  provenance are shared infrastructure with capture SDK export, not a new publication service.
- **Two decoder distributions to version, not one combined SDK/host project.** The install
  ships host, SDK and shared proto wheels plus a prebuilt default host environment. Explicit
  sync builds custom environments outside the install; starting the default empty host needs
  neither `uv` nor the network. The installer must preserve SDK semantic versions and include its wheel.
- **Isolated dev home and per-version environments.** Dev builds default to an untracked
  `<checkout>/.traffic-deck` home instead of sharing `~/.traffic-deck` with an installed copy,
  and installed builds isolate environments per TrafficDeck version under
  `decoder-env/<trafficdeck-version>/`. This costs disk space, prevents dev builds from
  interfering with an installed copy's declarations or environments, and lets installed
  upgrades roll back to an earlier version without re-syncing. All decoders within one host
  still share dependencies; incompatible packages require the deferred multi-host design, not
  automatic environment isolation per decoder.
- **Managed environments add explicit setup work.** Export, config sync, generation activation
  and runtime compatibility checks are implemented together, not as hidden startup downloads.
  Acceptance covers portable external projects, exact SDK selection, dev/install isolation,
  failed-sync rollback, concurrent sync, no-mutating startup and connection-scoped error handling.

### Deferred follow-up: module-supplied presentation defaults

Status: proposed; not implemented. Showing every decoder field as a message-table
column works for small headers but overwhelms richer protocols. Keep presentation
hints separate from captured data: hiding a column must not remove its metadata,
filterability, exportability or detail-view visibility.

- **Capture modules** suggest session-level flow-table columns through the existing
  `viewer.columns` metadata. Extend the presentation contract with optional ordered
  message-column defaults for source-specific workflows; do not reinterpret the
  existing flow-only key.
- **Protocol decoders** declare optional presentation hints in their descriptors:
  ordered default message fields and field definitions with labels and preferred
  widths. The gateway transports these as data; web and TUI viewers interpret them
  consistently. No renderer code, HTML or executable formatting crosses this interface.
- **Precedence:** explicit user choices (including an intentionally empty set), then
  capture-session defaults, then the owning decoder's defaults, then today's automatic
  field discovery. An explicit list is an allowlist, not additions to every discovered
  field. A mixed-protocol session must resolve decoder hints per flow, not globally.
- **Viewer ownership:** built-in structural columns remain viewer-defined. Users can
  reveal any available field, and new messages must not re-enable hidden columns.
  Suggested fields absent from a message render empty. Unknown optional hints are
  ignored for backward compatibility; decoders without hints retain current behavior.

This is an additive SDK/proto/viewer change, not a reason to emit less useful decoder
metadata. Persist the effective module hints with the analysis so saved/imported
sessions remain understandable without the original module installed; re-importing may
refresh hints, while preserving explicit user preferences. Acceptance tests cover
web/TUI parity, override precedence, empty selections and late-arriving fields.

### Implementation and verification notes

- The public SDK and host live under `decoders/sdk` and `decoders/host`. Protocol implementations
  and their tests live in independent packages. Generated bindings remain in the existing
  shared proto project. Proto
  message names are prefixed with `Decoder` to avoid collisions in `traffic.v1`; the sketches
  above describe their roles, while `proto/traffic/v1/decoder.proto` is authoritative.
- The Go routing layer has one `ConnMeta` model and one error-aware session contract for
  remote decoding; the original Go decoder API and compatibility helpers are removed.
  The gateway no longer contains compiled-in protocol implementations or protocol-specific
  test oracles; package maintainers own protocol correctness and regression fixtures.
- Sessions may optionally implement `close()` for cleanup. Close is acknowledged and errors
  propagate; it does not synthesize messages from an incomplete frame. Raw streams remain
  available. WS input is reassembled data-message payload, with text/binary kind preserved.
- Matching peeks at most 64 KiB. RPC queues, connection counts and outputs are bounded:
  the `Decode` stream caps input chunks at 15 MiB (`MAX_CHUNK_BYTES`) and serialized
  responses at 16 MiB (`MAX_RESPONSE_BYTES` / `remote.MaxMessageBytes`), while the host
  caps aggregate `ListDecoders`/`Reload` responses at 2 MiB (`MAX_LIST_BYTES`, 256 KiB
  per descriptor) so control clients such as `trafficdeck decoders` stay well within
  gRPC's 4 MiB default receive limit.
  A remote timeout fails the shared stream and asks the supervisor to restart the wedged
  host, because a Go deadline cannot interrupt Python executing inside a decoder.
- `trafficdeck decoders sync/update --no-activate` prepares the next-launch selection without
  contacting a live gateway. Normal activation requires the same runtime identity. Explicit
  sync bootstraps a missing development host venv; export can build its SDK using an available
  Python 3.12 without requiring the host to have been launched.
- Unit/race tests cover registry matching, streaming/error routing, host lifecycle and crash
  recovery, workspace identity/locking/rollback/idempotence, and all capture paths. Python
  tests cover discovery, SDK validation, independent registration identity, session cleanup
  and output limits. Go/Python integration tests exercise the actual RPC seam. Management
  client/UI tests cover web, TUI and MCP read-only gating.
- A local acceptance run exported an SDK, installed an independent sample project from that
  wheel, enrolled it editable into an isolated home, activated its generation through an
  isolated gateway, exercised reload/restart and decoded a synthetic pcap in both directions.
  It used approved PyPI dependencies and no external Git repository. Private real-world
  captures have not been replayed as part of this implementation verification.
- Frozen-install assembly includes host/SDK wheels, semantic SDK versions and a prebuilt host
  venv. Installer syntax and component behavior are tested, but a full fresh frozen install
  and macOS relocation/signing have not been executed for this change. Redistribution still
  requires selecting the project's license. Multi-host dependency isolation, certificate/DNS
  inference follow-ups, HTTP-body and UDP transports remain intentionally deferred.
