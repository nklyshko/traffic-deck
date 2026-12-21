# 0019 — Stream-owned Sessions and Session-local recording lifecycles

Status: accepted

## Context

One bidirectional `Capture` stream already owns a packet Session. Pushed Sessions instead
use `OpenSession`, any number of `PushFlows` streams and a separate `CloseSession`.
The mitmproxy addon can open a stream per batch. A stream ending tells the Gateway nothing
about whether more input is coming, and a killed addon may never call `CloseSession`.

The Gateway already serializes pushed batches within a Session: two writers cannot safely
advance the same Decoder Session between taking a snapshot and acknowledging its persistence.
Allowing multiple writers buys no parallel decoding there. It does require coordinating
first-batch initialization, queued writers, decoder teardown and close across several
registries. A write failure must become visible to a queued writer before cleanup can even
begin. Meanwhile a force-close must wait for a write in progress but never for the next
frame from a silent client.

## Decision

**1. One stream creates one Session for either Capture Shape.** The ingestion interface is
bidirectional `Capture` and administrative `ForceCloseSession`. The opening frame selects
`PCAP` or `FLOWS`, independently of the Capture Source name. This amends
[0013](0013-source-name-and-shape.md): the runtime Session keeps its shape to validate input
throughout the stream, but the shape is still not persisted. Live versus batch decoding is
a packet recording choice, not a third shape.

The source sends `Begin` and waits for `Opened` with the Gateway-assigned Session ID before
sending input. Packet Sessions accept packet and keylog chunks; pushed Sessions accept
batches of Flows, Messages and completed Flow IDs. Reject mixed shapes. A batch carries no
Session ID and cannot attach to another Session. Both shapes allow zero inputs. A pushed
Session is followable before its first Flow. The source sends `End` with final metadata,
half-closes and waits for `Closed` with the summary. A disconnect instead triggers recovery
of received input, including any end metadata already received.

Use direct, ordered writes with transport backpressure, not an application-level queue.
A completed stream write is not a persistence receipt. Do not reconnect to the Session or
replay ambiguous input: a second delivery could duplicate Messages or feed bytes twice to
a stateful Protocol Decoder.

**2. The stream handler is the ordinary writer; the Session owns the resources.** One
runtime registry serves ingestion, administrative requests and Viewer lookup, replacing
independent live registration. Its lock protects membership and lookup only. Register
startup ownership before the catalog can expose the ID to force-close. Different Sessions
do not wait on each other's ingestion locks.

The Session owns its analysis identity, recording resources, workers and terminal result.
Packet recording owns file offsets, decoder input and packet-specific final processing.
Pushed recording owns buffering, Flow completion and TCP and WebSocket Decoder Sessions
keyed by Flow ID. Finalization drains only that Session's decoders. The shared decoder host
and Capture Source processes remain Gateway-supervised, not children of an individual
Session ([0010](0010-supervisor-and-capture-modules.md), [0016](0016-python-decoder-host.md)).

Live recording retains independent synchronization for snapshots, subscriptions and
incremental persistence. Readers need not wait for an ingestion operation. Published
snapshots must remain immutable; acknowledging a flush must not discard a newer update.
Keep live decode authoritative and flush only the unwritten tail where incremental
persistence is active ([0009](0009-native-live-decode-default.md),
[0011](0011-incremental-flow-persistence.md)).

**3. One irreversible transition gives one caller responsibility for finalization.**
These are runtime phases, not new catalog statuses:

| Phase | Rule |
|---|---|
| `Starting` | Acquire resources. Startup failure cleans up without admitting input. |
| `Active` | Accept input in stream order. |
| `Stopping` | Reject new input and finish accepted work. Never return to `Active`. |
| `Finished` | The terminal outcome is immutable. |

Use short lifecycle synchronization for admission, failure reporting and phase changes.
A Session-local operation mutex excludes finalization from an accepted input operation.
Receive outside it, then check admission under synchronization before processing. A stop
request closes admission before waiting for the operation mutex. No registry or lifecycle
lock spans I/O or a worker join.

Normal completion, disconnect, malformed input, administrative close, recording failure and
shutdown converge on one termination procedure. The caller that commits the transition to
`Stopping` owns completion, **not the choice of outcome**. A flusher that fails during a
normal close must report the failure and be able to exit without waiting for its own join.
A competing administrative close during startup or finalization returns `Aborted`; an
already finalized Session returns `FailedPrecondition`. A failed or canceled administrative
lookup before stopping leaves recording intact. A departing stream cannot abandon its
responsibility merely because another caller is still attempting that lookup.

**4. Preserve useful received traffic even when the sender disappears.** Caller cancellation
can abandon work before admission. After acceptance, make a best effort to preserve useful
input independently of the RPC. Once stopping begins, the caller may stop waiting but the
Gateway must finish. Give irreversible persistence work its own bounded budget; slow file
processing must not consume it.

After accepted work settles, drain the recording, including buffered decoder output. Join
the periodic flusher before the final flush. Establish the recording outcome, publish it
once to live subscribers, then remove runtime registration. A worker ending is not a
terminal notification. Do not make publication wait on a Capture Source that may itself be
waiting for the ingestion RPC to return.

- `CLOSED` means the record was successfully finalized, even after a source crash,
  disconnect or force-close. Source health is observable separately through its lifecycle
  and logs. A transport error can still be returned to the caller.
- A Protocol Decoder failure belongs to the affected Connection. Preserve available raw
  evidence and diagnostics and continue recording where possible, as in 0016.
- A recording or persistence failure means `ERROR`. Stop admission, preserve committed
  data and record the diagnostic where possible. Do not retry indefinitely or claim success
  after losing a required write.
- A summary lookup failure after commit does not undo the commit. Recovery must preserve
  an existing durable outcome and committed counts rather than infer failure from an RPC
  error. If the catalog cannot be updated, report the failure rather than promising a
  durable transition.

**5. Recovery without a runtime owner is manual.** After a Gateway crash, an open catalog
Session may have only files and committed rows. `ForceCloseSession` coordinates through the
same registry to exclude competing recovery, then finalizes what remains without inventing
live decoder state. Do not resume ingestion or run recovery automatically at startup.

## Consequences

This is a coordinated breaking change to the Gateway and Capture Sources, including the
mitmproxy addon. Remove `OpenSession`, `PushFlows` and ordinary `CloseSession` without a
legacy adapter. Existing Session bundles remain readable. Merely making the addon use a
persistent `PushFlows` stream would leave the Gateway responsible for competing writers and
would still require a separate close. A second bidirectional RPC could enforce the payload
type on the wire, but would duplicate the same opening, completion and recovery contract.
We accept explicit shape validation instead.

Stream ownership removes the need for per-Session push gates, global decoder collections
and separate writer accounting. It does not make persistence synchronous with decoding or
eliminate the need to coordinate force-close. A per-Session actor would add another queue
and cancellation handoff to an already sequential stream handler. Use ordinary Go
synchronization and concrete recording implementations, not a generic lifecycle framework.

Regression coverage moves from accepting competing writers to enforcing stream ownership.
Keep the distinctions that motivated the design: blocked receive versus accepted write,
cancellation before versus after stopping, failure during close versus failed reporting
after commit, and a slow Session versus unrelated Sessions. Capture SDK and Android worker
supervision are separate decisions.
