# TrafficDeck

Traffic capture, protocol decoding, storage, and analysis for reverse-engineering and client fingerprinting.

## Language

### Traffic

**Connection**:
A single underlying transport channel (TCP or QUIC) within a **Session** that one or more **Flows** ride on.
_Avoid_: Socket, TCP stream, tunnel

**Flow**:
A top-level traffic entry in a **Session** — an HTTP or DNS exchange, a message-carrying **Connection** (WebSocket or one decoded by a **Protocol Decoder**), or a captured transport stream (including raw TCP or a recorded undecoded attempt).
_Avoid_: Request, transaction, entry, synthetic flow, decoder flow, custom flow

**Hidden Flow**:
A **Flow** excluded from default views until revealed — such as a DNS lookup, a `CONNECT` proxy tunnel, or a recorded undecoded connection attempt.
_Avoid_: Filtered flow, noise flow, background flow

**Message**:
A single directional payload (client-to-server or server-to-client) belonging to a **Flow**, such as a WebSocket payload or a payload decoded by a **Protocol Decoder**.
_Avoid_: Frame, message record, WS message

**Record**:
Either a **Flow** or a **Message** — the unit that annotations attach to.
_Avoid_: Item, row, entity

**Undecoded Connection**:
A transport **Connection** (or UDP conversation) in a packet capture that produced no **Flow**, indexed separately with its metadata and failure reason so missing keys, certificate pinning, or unknown protocols stay inspectable.
_Avoid_: Dropped connection, skipped stream

**Fingerprint**:
Wire-level characteristics of a client's protocol stack captured from a **Connection** — currently **TLS Fingerprint** and **HTTP/2 Fingerprint**.
_Avoid_: Signature, client profile

**TLS Fingerprint**:
A **Fingerprint** derived from a **Connection**'s TLS ClientHello (JA3, JA4, and raw handshake bytes), optionally matched to a named client.
_Avoid_: TLS profile, JA3/JA4 signature

**HTTP/2 Fingerprint**:
A **Fingerprint** derived from a **Connection**'s HTTP/2 client framing and pseudo-header order (Akamai format).
_Avoid_: H2 signature, Akamai profile

### Sessions & Storage

**Session**:
A single capture run (or import) together with its raw artifacts, decoded **Flows** and **Messages**, and annotations.
_Avoid_: Capture, recording, trace

**Bundle**:
The self-contained, portable storage unit representing one **Session** (raw capture, decoded data, and mirrored annotation definitions), suitable for export and import.
_Avoid_: Archive, dump, session folder

**Session Group**:
A single flat label on a **Session** used to cluster related **Sessions** in the session list, distinct from **Group**.
_Avoid_: Session folder, session tag

### Capture & Architecture

**Gateway**:
The central process that supervises **Capture Sources**, decodes and stores **Sessions**, and serves them to **Viewers**.
_Avoid_: Server, backend, daemon

**Viewer**:
Any client that reads or annotates **Sessions** and controls capture through the **Gateway** — including the TUI, web viewer, MCP server, or a custom UI.
_Avoid_: UI, frontend, client

**Capture Source**:
A named capture technique (such as `chrome`, `android`, or `mitmproxy`) provided by a **Plugin** that opens a **Session** and delivers traffic to the **Gateway**. One running process may serve multiple **Capture Sources**.
_Avoid_: Capture tool, capture agent, source kind

**Capture Shape**:
How traffic enters a **Session** — either raw packets (for the **Gateway** to decode) or pre-decoded **Flows**.
_Avoid_: Source shape, source kind, delivery mode

**Plugin**:
A built-in or external extension supervised by the **Gateway** that provides one or more **Capture Sources**, background services, or a **Viewer**.
_Avoid_: Module, addon, adapter

### Decoding

**Decode Engine**:
The top-level pipeline that turns a packet-shaped **Session**'s raw packets and TLS keys into **Flows** and **Messages**.
_Avoid_: Decoder, dissector

**Protocol Decoder**:
A protocol-specific framer that turns a **Connection**'s TCP byte stream or WebSocket payloads into **Messages**.
_Avoid_: Custom decoder, decoder module, plugin

**Decoder Distribution**:
An external package installed, updated or removed as a unit. Its normalized package name identifies the distribution, which can provide several **Decoder Registrations**.
_Avoid_: Decoder ID, plugin

**Decoder Environment**:
The shared set of **Decoder Distributions** and dependencies selected together for a **Gateway**.
_Avoid_: Per-decoder runtime

**Decoder Registration**:
A named **Protocol Decoder** for one carrier, identified by its name and transport together. Registrations with the same name on TCP and WebSocket are distinct even when they share an implementation.
_Avoid_: Entry-point name as registration identity

**Decoder Session**:
The framing state for one **Connection** claimed by a **Decoder Registration**, separate from the capture **Session** that groups recorded traffic.
_Avoid_: Capture session when referring to connection-local decoder state

### Annotations

**Tag**:
A flat, named, colored label attached to **Records** for classification (including the built-in Favorite tag).
_Avoid_: Label, badge

**Group**:
A named, colored, optionally hierarchical collection for organizing **Records** into workflows, investigations, or functional areas.
_Avoid_: Category, folder, collection

**Mark**:
A single color highlight applied to a **Record** within a **Session**.
_Avoid_: Highlight, color tag, flag

**Comment**:
A free-form text note attached to a **Record**.
_Avoid_: Note, annotation
