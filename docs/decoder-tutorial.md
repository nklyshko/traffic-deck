# Build your first decoder

Use `trafficdeck decoders init` to create a standalone Python decoder package with a
locally exported SDK wheel, a small binary protocol, and tests. You do not need protobuf, a gRPC
server, a running gateway, or a capture to develop and test it.

For the runtime model and command reference, see [Protocol decoders](decoders.md).

## 1. Create and test a project

You need a built or installed `trafficdeck`, Python 3.12 or newer, and
[uv](https://docs.astral.sh/uv/) for the development environment.

```sh
trafficdeck decoders init ./demo-decoder
cd demo-decoder
uv sync
uv run pytest
```

The first command only generates the project and exports the decoder SDK. It does **not**
install the project or its dependencies, enroll it with TrafficDeck, write TrafficDeck
configuration, start a gateway, or restart a decoder host. It does not initialize Git.
An installed TrafficDeck copies its prebuilt SDK without network access; a development
build uses the existing SDK export mechanism, which may need to build the wheel from its
checkout.

`uv sync` creates the project's `.venv` and `uv.lock`. It may download Python build and
test dependencies; an exported SDK wheel does not make the whole development environment
offline. `uv run pytest` runs the generated tests in that local environment.

### Options and safe destinations

```text
trafficdeck decoders init <directory> [--name <name>] [--transport tcp|ws|both] [--sync]
```

Flags work before or after the directory. Transport defaults to `both`, which generates
independent TCP and WS registrations sharing one runtime name and parser. `both` is a
scaffolding option, not a transport value or list in the decoder API. For example,
these are alternative ways to create a TCP-only project and immediately synchronize its
local development environment:

```sh
trafficdeck decoders init ./demo-decoder --name demo-decoder --transport tcp --sync
trafficdeck decoders init --name demo-decoder --transport tcp --sync ./demo-decoder
```

Choose **one** of those commands instead of the initial `init` command above. The target
must not exist or must be an empty directory. Symlink targets and nonempty directories
are refused, including a directory containing only `.git`. To use `.` as the target,
start in an empty directory; initialize Git afterwards if wanted.

By default, the name comes from the target directory's basename. For `.`, it comes from
the absolute directory's basename, not the literal dot. The generated distribution name
and decoder ID are normalized to lowercase hyphenated form, start with a letter, and are
at most 64 characters. Use `--name` to choose a suitable name independently of the
folder. Names that would become Python keywords or collide with reserved TrafficDeck
package names are refused. The Python module replaces hyphens with underscores.
The generated classes are `ExampleTCPDecoder` for TCP and `ExampleWebSocketDecoder`
for WS, selected by `--transport`.

For the default `demo-decoder` project, the distribution and both runtime decoder IDs
are `demo-decoder`, and the importable module is `demo_decoder`. Its two entry points are
`demo-decoder-tcp = "demo_decoder:ExampleTCPDecoder"` and
`demo-decoder-ws = "demo_decoder:ExampleWebSocketDecoder"`. Each class declares one
`transport`: `Transport.TCP` or `Transport.WS`. Their registry identities are
`(name, transport)`, so the shared runtime name does not cause a collision.

`--sync` explicitly runs `uv sync` inside the generated project. It still does not enroll
the decoder or activate a host. If synchronization fails, the generated project is kept:
fix the reported environment or dependency problem, enter that directory, then retry
`uv sync` and `uv run pytest`. You do not need to rerun `init` against a now-nonempty
project.

With uv 0.11.21, local SDK resolution fails when the project path contains `#`; the
reported wheel/index path is truncated at that character. Use a project path without
`#` if you encounter this upstream limitation. Spaces and Unicode paths are supported.

## 2. Understand the generated package

The project contains:

```text
demo-decoder/
├── pyproject.toml
├── README.md
├── .gitignore
├── wheels/
│   ├── trafficdeck_decoder_sdk-<version>-py3-none-any.whl
│   └── sdk-export.toml
├── src/
│   └── demo_decoder/
│       ├── __init__.py
│       └── decoder.py
└── tests/
    └── test_decoder.py
```

- `pyproject.toml` uses Hatchling, requires Python `>=3.12`, declares
  `trafficdeck-decoder-sdk>=1.0,<2`, and includes pytest as a development dependency.
  Its `trafficdeck.decoders` entry points make each registration discoverable when enrolled.
- The uv configuration names an explicit flat index at the relative `wheels` directory
  and binds `trafficdeck-decoder-sdk` to that index. It selects the locally exported SDK,
  not a public-index namesake, without fixing a wheel filename or depending on a
  TrafficDeck checkout or an installed app's absolute path.
- `wheels/sdk-export.toml` records SDK provenance and checksums. The wheel and manifest
  come from the same export mechanism as `trafficdeck sdk export ./wheels --sdk decoders`;
  you do not need to export again after `init`.
- `src/demo_decoder/__init__.py` exports the selected independent classes, by default
  `ExampleTCPDecoder` and `ExampleWebSocketDecoder`. `decoder.py` contains their shared
  descriptor behavior and per-connection session parser. TCP has empty `ws_frames`;
  WS explicitly selects binary-only frames, the runtime default.
- `tests/test_decoder.py` has a transport-specific registration list and exercises each
  class in memory, including descriptor validation and `decode_chunks` tests for both.
  Start with the generated README for project-specific commands.

### Keep SDK exports out of Git

`wheels/` is generated local development data and is Git-ignored by the scaffold. Do
**not** commit SDK wheels or `sdk-export.toml`. Keep your decoder source, tests, and
project configuration in Git; `uv.lock` can remain tracked. Source-only distribution
of your decoder is separate from TrafficDeck's managed runtime SDK.

On a fresh clone of the decoder repository, reconstruct the ignored SDK export before
setting up the local environment:

```sh
trafficdeck sdk export ./wheels --sdk decoders
uv lock --upgrade-package trafficdeck-decoder-sdk
uv sync
uv run pytest
```

Refreshing the SDK lock lets a tracked `uv.lock` use a different compatible SDK build
exported by the local TrafficDeck. The named index is relative to `wheels`, not tied to
the previous export's wheel filename. This recovery step is unnecessary immediately
after `init`, which already exports the SDK; the initial `uv sync` remains sufficient.

To replace an existing export with a different build, deliberately remove only the
generated `wheels/` directory, export again, refresh the SDK lock, and synchronize. Export
refuses conflicting artifacts rather than overwriting them. Do not copy wheels or the
manifest into Git to work around a missing local export. See the
[distribution note](decoders.md#distribution-note).

### The example wire format

Every application frame, in either direction, is:

```text
8-byte magic          4-byte payload length       payload
b'TDDEMO\x00\x01'     unsigned, big-endian         exactly that many bytes
```

The payload limit is **1 MiB (1,048,576 bytes)**; a zero-length payload is valid. The magic
and length occur on **every** application frame, not just at connection startup.

The session keeps separate client-to-server and server-to-client byte buffers. It waits
for incomplete headers and payloads, emits multiple frames from a single chunk, and does
not join bytes from opposite directions. Bad magic or an oversized declared payload is
an error, not an invitation to allocate an unbounded buffer or guess a new frame boundary.

Each emitted SDK `Message` contains the payload without its application header,
`from_client`, the timestamp of the chunk that completed that frame, and
`fields={"example.length": "<payload length>"}`. SDK field values are strings, including
numeric-looking values such as `"5"`.

The same application format works over raw TCP and binary WebSocket payloads. TCP read
boundaries and WebSocket data-message boundaries are not application-frame boundaries;
the parser still buffers according to the magic and length. The example does not opt
into WebSocket text, and WebSocket control frames do not enter it.

### Matching is deliberately narrow

The example declares a client-byte prefix rule for `b'TDDEMO\x00\x01'`. It is not a
match-all decoder. A server response containing the magic alone is not enough to claim
a connection.

`MatchRules` has no transport field: the decoder's singular `transport` scopes its rules.
Declarative rules are evaluated in Go, not in the Python host. To combine identities,
import `MatchMode` from `trafficdeck_decoder_sdk`:

```python
MatchRules(
    host=("example.test",),
    path_prefix=("/chat", "/stream"),
    combine=MatchMode.ALL,
)
```

`MatchMode.ANY` (0, default) accepts any populated identity group; `MatchMode.ALL` (1)
requires every populated identity group (`host`, `ip_prefix`, `prefix`, `path_prefix`).
Values inside each group are ORed under either mode: the example requires the host
and either path. With no populated identity groups, identity is unconstrained. Port
and `needs_rpc` predicates are always AND constraints; separate rules are ORed.

Native HTTP/TLS recognition runs before protocol-decoder raw-TCP matching. A protocol decoder is not
a replacement HTTP parser or TLS decryptor: encrypted application bytes require the
appropriate TLS keys first. For WebSocket, custom selection happens after the HTTP
upgrade and WebSocket framing, against application payload bytes rather than the HTTP
request or WebSocket wire header.

When a matching WebSocket decoder depends on `first_client_bytes` (`prefix`, `peek_bytes`,
or `needs_rpc`), selection waits for the first non-empty client data message (up to 64 KiB)
and buffers earlier server data frames (up to 4,096 frames or 16 MiB) before replaying them
in order; control frames always pass through raw immediately. For this prefix-only example,
make sure that first client binary message starts with the complete magic. The session can
buffer later application-frame fragments, but it cannot retroactively claim a connection
whose initial client data message did not match (or a server-only stream whose prefix rule
evaluates against empty client bytes at the buffer bound or close).

## 3. Adapt it to your protocol

Keep the selected `ExampleTCPDecoder`/`ExampleWebSocketDecoder` classes and their
independent exported entry points while changing the shared match rules, framing,
payload interpretation, and tests in `decoder.py` and `test_decoder.py`.

- Match a specific protocol identity, such as its real client prefix or a known host.
  Do not replace the safe prefix with an unrestricted rule just to make a capture match.
- Keep framing state in a session, not on the decoder object. Connections and directions
  must not share partial bytes.
- Validate lengths before waiting for or allocating payload storage. Preserve a sensible
  maximum even if your real header format differs.
- Return SDK `Message` objects with byte payloads and string-valued fields. Do not emit
  partial messages merely because a read ended.

The generated tests cover SDK descriptor validation, fragmented headers/payloads,
multiple frames, bidirectional isolation, malformed magic, oversized lengths, and empty
payloads. Transport-specific projects test the transport they declare. Run the tests
again after every framing or matching change:

```sh
uv run pytest
```

The SDK also supplies `decode_chunks` for direct session tests. For the default project,
this test demonstrates completion timestamps and the string-valued length field:

```python
from demo_decoder import ExampleTCPDecoder
from trafficdeck_decoder_sdk import Chunk, ConnMeta, Transport
from trafficdeck_decoder_sdk.testing import decode_chunks


def test_completion_timestamp():
    payload = b"hello"
    frame = b"TDDEMO\x00\x01" + len(payload).to_bytes(4, "big") + payload
    messages = decode_chunks(
        ExampleTCPDecoder(),
        [
            Chunk(True, frame[:-1], ts_unix_micros=100),
            Chunk(True, frame[-1:], ts_unix_micros=200),
        ],
        ConnMeta(transport=Transport.TCP),
    )
    assert len(messages) == 1
    assert messages[0].payload == payload
    assert messages[0].from_client is True
    assert messages[0].ts_unix_micros == 200
    assert messages[0].fields["example.length"] == "5"
```

For the WS registration (including a WS-only project), instantiate
`ExampleWebSocketDecoder`, use `ConnMeta(transport=Transport.WS)`, and set
`ws_frame="binary"` on both chunks. These helpers validate the SDK descriptor and emitted
messages and feed the session directly; they do **not** exercise gateway matching,
TLS decryption, or WebSocket wire framing.

## 4. Enroll it explicitly

Once its local tests pass, run this from the generated project directory:

```sh
trafficdeck decoders add --editable .
trafficdeck decoders list
```

`add` records the editable project in TrafficDeck configuration and synchronizes its
managed runtime environment. It can activate an existing gateway's decoder host,
interrupting that host's current decoder sessions. If no gateway is available, the
prepared environment is used on the next matching gateway launch; `add` does not launch
one for you. Enroll only code you trust: package installation and decoder imports execute
Python code, not sandboxed plugins. `decoders list` shows independent TCP and WS rows
with the same runtime name for the default project; the web, TUI, and MCP listings do too.

There are now **two separate environments**:

| Environment | Purpose | Commands |
|---|---|---|
| Project `.venv` and `uv.lock` | Your editor, build tools, and tests against the exported SDK | `uv sync`, `uv run pytest` |
| TrafficDeck-managed runtime | Enrolled decoders loaded by the Python host | `trafficdeck decoders add`, `trafficdeck decoders sync` |

TrafficDeck does not run the project `.venv` or adopt its lockfile. It supplies its exact
runtime SDK wheel within your declared compatibility range. Enrolled packages in one
host share dependencies, so incompatible package requirements cannot run together there.

For editable source changes, restart the running decoder host to load the changed code:

```sh
trafficdeck decoders restart
```

`reload` discovers additions; it is not enough for changed code or helper modules. If you
add or change dependencies, update `pyproject.toml`, run `uv sync` and the local tests,
then run `trafficdeck decoders sync` to prepare and activate the runtime dependencies.
A decoder-host restart does not restart the whole gateway.

## 5. Optionally test a capture

After enrollment, use a synthetic or authorized capture containing your protocol. For a
TLS capture, supply its matching NSS-format key log:

```sh
trafficdeck decoders test --pcap example.pcap --keylog example.keys --decoder demo-decoder
```

Those filenames are placeholders for your own local test inputs; the scaffold does not
create a capture or keys. Keep captures and key logs private and out of version control.
Omit `--keylog` for unencrypted traffic. TLS traffic must be decryptable; the SDK does not
supply TLS or application-level encryption keys.

This command uses the native decode pipeline and the enrolled managed environment,
prints decoded messages, and does not create a stored session. `--decoder` is the runtime
decoder ID, not the module, entry point, or class name. It selects both TCP and WS
registrations with that name; it restricts custom selection but does not bypass native
HTTP/TLS classification or force a prefix mismatch to succeed. Use this
step to check matching and capture integration after the fast in-memory tests pass.

For host errors, timeouts, and `decoder_failed`, see
[Failures and diagnostics](decoders.md#failures-and-diagnostics).
