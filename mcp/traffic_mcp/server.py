"""trafficdeck-mcp: an MCP server exposing recorded traffic sessions to LLM/agent
clients. Backed by the gateway's ViewerService over gRPC — it does not
touch SQLite directly, so it works locally or against a remote gateway.

Run:  GATEWAY_ADDR=127.0.0.1:7331 uv run trafficdeck-mcp
(streamable HTTP by default; MCP_TRANSPORT=stdio for stdio — see main)
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import time
from datetime import datetime
from typing import TYPE_CHECKING, Literal, TypedDict

import grpc
from google.protobuf.json_format import MessageToDict
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.utilities import func_metadata as _func_metadata
from pydantic import ConfigDict, model_validator

from traffic_mcp.client import GatewayClient, control_pb2, viewer_pb2
from traffic_mcp.filter import FILTER_SYNTAX, MSG_FILTER_SYNTAX, flow_url

if TYPE_CHECKING:  # annotations only (they are lazy here); no runtime import
    from traffic.v1 import common_pb2


# Shapes of the dicts the tools return. Documentation for readers and type checkers: the
# tools themselves stay annotated `-> dict`, so the schemas MCP clients see are unchanged.

class Annotations(TypedDict):
    """Annotation fields shared by flows and messages."""
    favorite: bool
    mark_color: str | None
    tags: list[str]          # tag names (an id when the name is unknown)
    groups: list[str]        # group names (likewise)
    comments: list[str]      # comment bodies


class SessionInfo(TypedDict):
    """One session as list_sessions returns it."""
    id: str
    label: str
    group: str | None
    source: str | None
    status: str              # open | decoding | closed | error | unspecified
    created_at_unix_ms: int
    closed_at_unix_ms: int | None
    flow_count: int          # every flow recorded, hidden ones included
    pcap_bytes: int
    keylog_bytes: int
    metadata: dict[str, str] | None   # see docs/metadata-keys.md


class FlowSummary(Annotations):
    """One flow as the listing tools return it (get_flow adds headers and bodies)."""
    id: str
    ts_unix_micros: int
    method: str
    url: str
    status: int | None
    error: str | None
    duration_ms: float | None
    protocol: str
    content_type: str | None
    request_bytes: int
    tls_decrypted: bool
    has_messages: bool
    message_count: int
    connection_id: str | None     # tcp stream number, or quic:<n> for HTTP/3
    undecoded_reason: str | None  # conn.outcome for an undecoded connection, else None
    hidden_reason: str | None     # why the gateway hides it by default, else None
    metadata: dict[str, str] | None  # the source's flow metadata; see docs/metadata-keys.md
    http2_fingerprint: str | None
    ja3: str | None
    ja4: str | None
    tls_client_hello: str | None
    redirect_location: str | None
    redirected_from_id: str | None


class _StrictArgModel(_func_metadata.ArgModelBase):
    """A tool-argument model that rejects unknown parameters instead of dropping them.

    FastMCP builds each tool's argument model on pydantic's default `extra="ignore"`, so a
    caller that invents a plausible parameter name — `status_code=403` where `search` takes
    `status`/`status_in` — has it silently discarded and gets back a page of *unfiltered*
    flows that looks like a real answer. Wrong results are worse than an error, especially
    for an agent that has no way to notice. Forbidding extras also stamps
    `additionalProperties: false` on the published tool schemas, so a strict client can
    catch the mistake before the call is made.
    """

    model_config = ConfigDict(arbitrary_types_allowed=True, extra="forbid")

    @model_validator(mode="before")
    @classmethod
    def _reject_unknown_args(cls, data):
        # Runs ahead of the extra="forbid" check purely to name the parameters that *are*
        # accepted: "extra inputs are not permitted" alone doesn't tell a caller what to
        # use instead, and the whole point is that they get it right on the retry.
        if isinstance(data, dict):
            unknown = [k for k in data if k not in cls.model_fields]
            if unknown:
                raise ValueError(
                    f"unknown parameter(s) {', '.join(sorted(unknown))} — this tool takes: "
                    f"{', '.join(cls.model_fields)}")
        return data


# func_metadata() reads this name at call time, so the swap has to land before the tools
# below are declared.
_func_metadata.ArgModelBase = _StrictArgModel

mcp = FastMCP("trafficdeck-mcp", host=os.environ.get("MCP_HOST", "127.0.0.1"),
              port=int(os.environ.get("MCP_PORT", "8765")))

_STATUS = {0: "unspecified", 1: "open", 2: "decoding", 3: "closed", 4: "error"}

# Why there is nothing to wait for, per non-open session status (see wait_for_flows). The
# distinction worth drawing is "this capture is over, read it" against "this one is not
# live yet, come back" — the gateway reports both as a terminal stream event.
_NOT_CAPTURING = {
    "closed": "this session has closed — it is not capturing, so no new flows can arrive; "
              "read what it recorded with network_timeline or search",
    "error": "this session ended in an error — no new flows can arrive; what it managed to "
             "record is still readable with network_timeline or search",
    "decoding": "this session is being decoded (a pcap import), not captured live, so it "
                "emits no flow events — poll list_sessions until its status is closed, "
                "then read it with network_timeline",
    "?": "this session is not capturing, so no new flows can arrive",
}


def _env_flag(name: str, default: bool) -> bool:
    """Parse a boolean env var; unset -> default. Off values: 0/false/no/off/"" (any case)."""
    v = os.environ.get(name)
    if v is None:
        return default
    return v.strip().lower() not in ("0", "false", "no", "off", "")


# Read-only by default: the mutating tools (rename_session, set_session_group) and the
# capture-control tools (start_capture, stop_capture, which launch processes) are only
# exposed when MCP_READONLY is explicitly disabled (e.g. MCP_READONLY=0), so an agent
# can inspect recorded traffic but can't rename, regroup or drive captures unless the
# operator opts in.
READONLY = _env_flag("MCP_READONLY", True)


def _write_tool():
    """Like @mcp.tool(), but registers the tool only when the server is writable — in the
    default read-only mode the decorated function is left unregistered (a no-op decorator)
    so it never appears in the tool list."""
    return (lambda fn: fn) if READONLY else mcp.tool()

# Cap inline text returned to the model so a huge body can't blow the context.
_PREVIEW_MAX = 4096
_BODY_MAX = 256 * 1024

_client: GatewayClient | None = None


def client() -> GatewayClient:
    global _client
    if _client is None:
        _client = GatewayClient(os.environ.get("GATEWAY_ADDR", "127.0.0.1:7331"))
    return _client


async def _resolve_session_row(session_id: str):
    """The session a full id or unique prefix names, as its catalog row — so a caller that
    needs more than the id (wait_for_flows wants the status) doesn't pay a second
    list_sessions for it. A mistyped/short id fails loudly instead of silently returning
    an empty result."""
    sessions = await client().list_sessions()
    for s in sessions:
        if s.id == session_id:
            return s
    matches = [s for s in sessions if s.id.startswith(session_id)]
    if len(matches) == 1:
        return matches[0]
    if not matches:
        raise ValueError(f"no session matching {session_id!r} ({len(sessions)} sessions — call list_sessions)")
    raise ValueError(f"ambiguous session prefix {session_id!r}: matches {len(matches)} "
                     f"({[m.id for m in matches[:5]]})")


async def _resolve_session(session_id: str) -> str:
    """Resolve a full or prefix session id to the full id."""
    return (await _resolve_session_row(session_id)).id


async def _name_maps() -> tuple[dict, dict]:
    """tag-id→name and group-id→name, for resolving annotation filters/labels."""
    try:
        tags = await client().list_tags()
        groups = await client().list_groups()
    except Exception:  # noqa: BLE001 (older gateway without ControlService reads)
        return {}, {}
    return ({t.id: t.name for t in tags}, {g.id: g.name for g in groups})


# --- serialization -------------------------------------------------------

def _session_dict(s: common_pb2.Session) -> SessionInfo:
    return {
        "id": s.id,
        "label": s.label,
        "group": s.group or None,
        "source": s.source or None,
        "status": _STATUS.get(s.status, "?"),
        "created_at_unix_ms": s.created_at_unix_ms,
        "closed_at_unix_ms": s.closed_at_unix_ms or None,
        "flow_count": s.flow_count,
        "pcap_bytes": s.pcap_bytes,
        "keylog_bytes": s.keylog_bytes,
        # How the capture was configured (browser.*, android.*, mitmproxy.*, capture.*) plus
        # the viewer hints — whatever the source declared. Omitted when a session has none,
        # which is every session recorded before the sources reported their options.
        "metadata": dict(s.metadata) or None,
    }


def _annotations(rec: common_pb2.Flow | common_pb2.Message, tagnames: dict[str, str],
                 groupnames: dict[str, str]) -> Annotations:
    """Annotation fields shared by flows and messages (both are record_id-keyed records):
    favorite, color mark, tag/group names, and comment bodies."""
    return {
        "favorite": rec.favorite,
        "mark_color": rec.mark_color or None,
        "tags": [tagnames.get(t, t) for t in rec.tag_ids],
        "groups": [groupnames.get(g, g) for g in rec.group_ids],
        "comments": [c.body for c in rec.comments],
    }


# What the gateway hides unless asked, said once for every tool that reports a count of it.
_HIDDEN_NOTE = ("matching flows left out as hidden by default — DNS lookups, proxy "
                "tunnels (CONNECT) and connections nothing decoded: a client that rejected the TLS handshake (likely certificate "
                "pinning), one closed before any request, UDP no decoder reads. Pass "
                "include_hidden=true to see them; `hidden_reason` on each says why")


def _note_hidden(out: dict, hidden: int) -> None:
    if hidden:
        out["hidden_matched"] = hidden
        out["hidden_note"] = _HIDDEN_NOTE


def _flow_summary(f: common_pb2.Flow, tagnames: dict[str, str],
                  groupnames: dict[str, str]) -> FlowSummary:
    return {
        "id": f.id,
        "ts_unix_micros": f.ts_unix_micros,
        "method": f.method,
        "url": flow_url(f),
        "status": f.status or None,
        "error": f.error or None,
        "duration_ms": round(f.duration_micros / 1000, 1) if f.duration_micros else None,
        "protocol": f.protocol,
        "content_type": f.content_type or None,
        "request_bytes": f.request_bytes,
        "tls_decrypted": f.tls_decrypted,
        "has_messages": f.has_messages,
        "message_count": f.message_count,
        "connection_id": f.connection_id or None,
        # Why a connection is recorded without decoded traffic (tls_rejected — likely
        # certificate pinning —, no_request, udp_undecoded, tcp_passthrough); None for a
        # decoded flow. The same value is conn.outcome in `metadata`.
        "undecoded_reason": f.metadata.get("conn.outcome") or None,
        # Why the gateway hides it by default (dns, proxy_tunnel, tls_rejected, no_request,
        # udp_undecoded); None for a flow it shows. The gateway decides, from the rule it
        # filters by.
        "hidden_reason": f.hidden_reason or None,
        "metadata": dict(f.metadata) or None,
        **_annotations(f, tagnames, groupnames),
        "http2_fingerprint": f.http2_fingerprint or None,
        "ja3": f.ja3 or None,
        "ja4": f.ja4 or None,
        "tls_client_hello": f.tls_client_hello or None,
        "redirect_location": f.redirect_location or None,
        "redirected_from_id": f.redirected_from_id or None,
    }


def _headers(hs) -> list[dict]:
    return [{"name": h.name, "value": h.value} for h in hs]


def _set_cookie(c) -> dict:
    """A response cookie with its Set-Cookie attributes (only the ones present)."""
    d = {"name": c.name, "value": c.value}
    if c.domain:
        d["domain"] = c.domain
    if c.path:
        d["path"] = c.path
    if c.expires:
        d["expires"] = c.expires
    if c.max_age:
        d["max_age"] = c.max_age
    if c.secure:
        d["secure"] = True
    if c.http_only:
        d["http_only"] = True
    if c.same_site:
        d["same_site"] = c.same_site
    return d


def _short_type(ct: str) -> str:
    """Compact content-type for timeline rows: 'application/json; charset=…' → 'json'."""
    if not ct:
        return ""
    main = ct.split(";")[0].strip()
    return main.split("/")[-1] or main


def _body_ref(body) -> dict | None:
    """Body metadata only (content-type + size) — no bytes. Fetch bytes via get_body."""
    if body is None or body.size == 0:
        return None
    d = {"content_type": body.content_type or None, "size": body.size}
    if body.content_encoding:
        d["content_encoding"] = body.content_encoding
    return d


def _cursor_str(c) -> str:
    """A page cursor as an opaque token for the caller to hand back. It is a position in
    the session's timeline, not an offset — a live session grows while it is read, so an
    offset would shift rows under a paging caller."""
    return f"{c.ts_micros}:{c.frame_number}"


def _parse_cursor(token: str):
    """Turn a cursor token back into a FlowCursor, or None if absent/unparseable."""
    if not token:
        return None
    try:
        ts, _, frame = token.partition(":")
        return viewer_pb2.FlowCursor(ts_micros=int(ts), frame_number=int(frame))
    except (TypeError, ValueError):
        raise ValueError(f"bad cursor {token!r} — pass back the `next_cursor` from a "
                         f"previous page, or omit it to start at the beginning") from None


def _body_meta(body) -> dict | None:
    """Body metadata + an inline text/preview (full bytes via get_body)."""
    if body is None or body.size == 0:
        return None
    meta = {"content_type": body.content_type or None, "size": body.size}
    if body.content_encoding:
        # The encoding the bytes had on the wire. They are stored decoded from it where
        # the gateway supports the encoding, so on a readable body this is provenance;
        # on one that reads as binary (a chain like "gzip, br", or a decode that failed)
        # it is the reason. `size` always counts the stored bytes.
        meta["content_encoding"] = body.content_encoding
    if body.WhichOneof("content") != "inline":
        meta["note"] = "large body — fetch with get_body"
        return meta
    data = body.inline
    try:
        text = data.decode("utf-8")
        meta["text"] = text[:_PREVIEW_MAX]
        meta["truncated"] = len(text) > _PREVIEW_MAX
    except UnicodeDecodeError:
        meta["binary"] = True
        meta["hex_preview"] = data[:64].hex()
    return meta


def _flow_detail(f, tagnames: dict, groupnames: dict) -> dict:
    d = _flow_summary(f, tagnames, groupnames)
    # Connection-level params (kept out of the list summary to keep it lean).
    d["src_addr"] = f.src_addr or None
    d["dst_addr"] = f.dst_addr or None
    d["user_agent"] = f.user_agent or None
    d["stream_id"] = f.stream_id or None
    if f.proxy.addr:
        d["proxy"] = {"addr": f.proxy.addr, "type": f.proxy.type,
                      "username": f.proxy.username or None, "password": f.proxy.password or None}
    d["request_headers"] = _headers(f.request_headers)
    d["response_headers"] = _headers(f.response_headers)
    d["request_cookies"] = [{"name": c.name, "value": c.value} for c in f.request_cookies]
    d["response_cookies"] = [_set_cookie(c) for c in f.response_cookies]
    d["request_body"] = _body_meta(f.request_body)
    d["response_body"] = _body_meta(f.response_body)
    # Raw ClientHello(s): note their presence + the HelloRetryRequest flag here; fetch the
    # bytes (hex) with get_client_hellos. More than one only after a HelloRetryRequest.
    if f.client_hellos:
        d["client_hello_count"] = len(f.client_hellos)
    if f.tls_hrr:
        d["tls_hrr"] = True
    return d


def _bytes_payload(data: bytes, *, as_hex: bool = False, start: int = 0) -> dict:
    """Encode fetched body/payload bytes for the model. A window of up to _BODY_MAX bytes
    starting at `start` is returned as UTF-8 text when decodable, else base64; pass
    `as_hex` for a hex dump (for protocol/byte inspection). `byte_offset`+`returned` vs
    `size` show where the window sits, so large payloads can be paged."""
    total = len(data)
    start = max(0, start)
    window = data[start:start + _BODY_MAX]
    out: dict = {"size": total, "byte_offset": start, "returned": len(window),
                 "truncated": start + len(window) < total}
    if as_hex:
        out["encoding"] = "hex"
        out["hex"] = window.hex()
        return out
    try:
        out["encoding"] = "utf-8"
        out["text"] = window.decode("utf-8")
    except UnicodeDecodeError:
        out["encoding"] = "base64"
        out["base64"] = base64.b64encode(window).decode("ascii")
    return out


# --- search criteria -----------------------------------------------------

def _parse_status_set(spec: str) -> set[int] | None:
    """Parse a status-code *set* — "401,403" (codes), "400-499" (range), "4xx"/"40x"
    (wildcard class) — into the codes it covers, or None for an empty spec. Parts are
    separated by commas and/or spaces and unioned, so "4xx,500-503" is one criterion."""
    if not (spec or "").strip():
        return None
    out: set[int] = set()
    for part in re.split(r"[,\s]+", spec.strip()):
        if not part:
            continue
        if m := re.fullmatch(r"(\d{3})-(\d{3})", part):
            lo, hi = int(m[1]), int(m[2])
            if lo > hi:
                raise ValueError(f"bad status range {part!r}: {lo} > {hi}")
            out |= set(range(lo, hi + 1))
        elif m := re.fullmatch(r"(\d{1,2})(x{1,2})", part, re.IGNORECASE):
            if len(m[1]) + len(m[2]) != 3:
                raise ValueError(f"bad status class {part!r} — 3 characters, e.g. 4xx or 40x")
            lo = int(m[1].ljust(3, "0"))
            out |= set(range(lo, lo + 10 ** len(m[2])))
        elif re.fullmatch(r"\d{3}", part):
            out.add(int(part))
        else:
            raise ValueError(f"bad status spec {part!r} — use a code (403), a set (401,403), "
                             f"a range (400-499) or a class (4xx)")
    return out


def _parse_time(v: str) -> int | None:
    """Parse a time bound to unix micros; "" -> None (unbounded).

    Accepts an ISO-8601 timestamp ("2026-07-27T06:08:00", "2026-07-27T06:08:00Z",
    "2026-07-27"), a bare clock time meaning today ("06:08", "06:08:30"), a relative
    offset back from now ("-15m", "-2h", "-90s", "-1d"), or a unix epoch number in
    seconds / milliseconds / microseconds (told apart by magnitude). Clock times and
    ISO timestamps without an offset are read as *local* time — the same wall clock as
    an application log you are correlating against.
    """
    s = (v or "").strip()
    if not s:
        return None
    if m := re.fullmatch(r"-\s*(\d+)\s*([smhd])", s, re.IGNORECASE):
        mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}[m[2].lower()]
        return int((time.time() - int(m[1]) * mult) * 1_000_000)
    if re.fullmatch(r"\d+(\.\d+)?", s):
        n = float(s)
        if n < 1e11:        # plausible only as seconds (1e11 s is the year 5138)
            n *= 1e6
        elif n < 1e14:      # milliseconds
            n *= 1e3
        return int(n)       # already microseconds
    if m := re.fullmatch(r"(\d{1,2}):(\d{2})(?::(\d{2}))?", s):
        now = datetime.now()
        dt = now.replace(hour=int(m[1]), minute=int(m[2]), second=int(m[3] or 0), microsecond=0)
    else:
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            raise ValueError(f"bad time {s!r} — use ISO-8601 (2026-07-27T06:08), a clock time "
                             f"today (06:08), a relative offset (-15m) or a unix epoch number")
    if dt.tzinfo is None:
        dt = dt.astimezone()  # naive -> local time
    return int(dt.timestamp() * 1_000_000)


def _snippet(hay: str, needle: str, ctx: int = 60) -> str | None:
    """The first case-insensitive occurrence of `needle` in `hay` with up to `ctx`
    characters of surrounding context (whitespace collapsed, elided ends marked "…"),
    or None when it doesn't occur — the match preview carried by a search hit."""
    i = hay.lower().find(needle.lower())
    if i < 0:
        return None
    start, end = max(0, i - ctx), min(len(hay), i + len(needle) + ctx)
    text = re.sub(r"\s+", " ", hay[start:end]).strip()
    return ("…" if start else "") + text + ("…" if end < len(hay) else "")


_LIMIT_MAX = 500


def _header_text(hs) -> str:
    """Headers as "name: value" lines — the haystack for *_header_contains."""
    return "\n".join(f"{h.name}: {h.value}" for h in hs)


def _rx(text: str) -> str:
    """A substring criterion as a regex term argument. Escaped, because these criteria are
    substrings — a dot in a domain must not match any character — and the DSL is
    case-insensitive already, so no flag is needed. Whitespace is written as \\x{..}: the
    gateway splits an expression on whitespace (strings.Fields), escaped or not, so a
    re.escape'd space would cut the term in two."""
    return "".join(f"\\x{{{ord(c):x}}}" if c.isspace() else re.escape(c) for c in text)


def _criteria_filter(*, domain="", method="", content_type="", status=0, status_set=None,
                     path_contains="", url_contains="", has_response=None,
                     request_header_contains="", response_header_contains="",
                     request_body_contains="", response_body_contains="") -> str:
    """Build a DSL expression from the structured criteria the gateway can evaluate.

    Everything expressible goes here so the scan narrows in the gateway rather than in
    this process. What is left over (`has_messages`) is applied per page by _matches_post."""
    terms: list[str] = []
    if domain:
        terms += ["~d", _rx(domain)]
    if method:
        terms += ["~m", f"^{_rx(method)}$"]          # method is exact, not a substring
    if content_type:
        terms += ["~t", _rx(content_type)]
    if status:
        terms += ["~c", f"^{status}$"]
    elif status_set:
        # A code set becomes one alternation; RE2 handles a few hundred branches without
        # trouble, and pushing it down means fewer pages walked.
        terms += ["~c", "^(" + "|".join(str(c) for c in sorted(status_set)) + ")$"]
    if path_contains:
        terms += ["~u", _rx(path_contains)]
    if url_contains:
        terms += ["~u", _rx(url_contains)]
    if has_response is True:
        terms += ["~s"]
    elif has_response is False:
        terms += ["~q"]
    if request_header_contains:
        terms += ["~hq", _rx(request_header_contains)]
    if response_header_contains:
        terms += ["~hs", _rx(response_header_contains)]
    if request_body_contains:
        terms += ["~bq", _rx(request_body_contains)]
    if response_body_contains:
        terms += ["~bs", _rx(response_body_contains)]
    return " ".join(terms)


def _matches_post(f, *, has_messages=None) -> bool:
    """The criteria with no DSL term, applied to a page the gateway already narrowed."""
    return has_messages is None or bool(f.has_messages) == has_messages


async def _match_previews(sid: str, flow_id: str, req_header: str, resp_header: str,
                          req_body: str, resp_body: str) -> dict:
    """Snippets showing where a content criterion matched, for a row already known to
    match. Fetched per returned row rather than per candidate examined — the match itself
    happened in the gateway, so this is bounded by the page, not by the scan."""
    if not (req_header or resp_header or req_body or resp_body):
        return {}
    try:
        f = await client().get_flow(sid, flow_id)
    except grpc.aio.AioRpcError:
        return {}
    out = {}
    for field, needle, hay in (
        ("request_header", req_header, _header_text(f.request_headers)),
        ("response_header", resp_header, _header_text(f.response_headers)),
    ):
        if needle and (hit := _snippet(hay, needle)):
            out[field] = hit
    for field, needle, side in (("request_body", req_body, "request"),
                                ("response_body", resp_body, "response")):
        if not needle:
            continue
        # The flow detail already carries small bodies inline; only a body stored out of
        # line costs a second fetch.
        body = f.response_body if side == "response" else f.request_body
        data = bytes(body.inline)
        if not data and body.size:
            try:
                data = await client().get_body(sid, flow_id, side)
            except grpc.aio.AioRpcError:
                continue
        # The whole body, as the gateway matched it: a marker deep in a large page is
        # the common case, not an edge one.
        if hit := _snippet(data.decode("utf-8", "replace"), needle):
            out[field] = hit
            # What get_body's `byte_offset` takes. ASCII-only folding, so a non-ASCII
            # needle may find no offset even though the snippet did.
            if (at := data.lower().find(needle.encode().lower())) >= 0:
                out[f"{field}_byte_offset"] = at
    return out


def _url_previews(f, crit: dict) -> dict:
    """Match previews for the substring criteria that match a flow summary — so a hit
    from a loose url/path filter shows *what* matched without a get_flow round trip."""
    prev = {}
    for field, hay in (("url", flow_url(f)), ("path", f.path or "")):
        if needle := crit[f"{field}_contains"]:
            if (hit := _snippet(hay, needle)) is not None:
                prev[field] = hit
    return prev


#: The filter terms that read a body (`~b`, `~bq`, `~bs`), for deciding whether a result
#: needs the undecodable-body caveat. Word-bounded so `~bq` is not seen inside `~bqx`.
_BODY_TERM = re.compile(r"(?:^|\s)~b[qs]?(?:\s|$)")

#: Content-encodings the gateway undoes when it stores a body, so one of these labels means
#: the stored bytes are plain and a body search can read them. Mirrors `attemptsFor` in
#: gateway/internal/decode/contentencoding.go — keep the two in step.
_DECODED_ENCODINGS = ("gzip", "br", "deflate", "zstd")


async def _unsearchable_bodies(sid: str) -> dict[str, int]:
    """Bodies in this session still held compressed, counted per encoding — the ones a body
    search cannot honestly match.

    A body search is a regex over the stored bytes, so a body nothing could decompress is
    matched as binary noise: it reports *no match* for text that is sitting right there.
    That silence is the thing worth naming, which is what this is for.

    What is left after the gateway's own decoding is a chain ("gzip, br" — chains are
    recorded verbatim and never unwrapped) or an encoding newer than the gateway build.
    Under-reports one case: a decode that was attempted and refused (a corrupt or
    mislabelled stream) leaves a decodable label on compressed bytes, and the label alone
    cannot tell that from a success.

    Best-effort against the gateway: an older one has no SQL endpoint, and a diagnostic
    must never be the reason a search fails. A malformed answer is *not* tolerated — that
    would be a bug here, and swallowing it would hide it."""
    holes = ",".join("?" * len(_DECODED_ENCODINGS))
    sql = ("SELECT enc, COUNT(*) AS n FROM ("
           "  SELECT req_content_encoding AS enc FROM flows WHERE req_content_encoding != ''"
           "  UNION ALL "
           "  SELECT resp_content_encoding AS enc FROM flows WHERE resp_content_encoding != ''"
           f") WHERE enc NOT IN ({holes}) GROUP BY enc ORDER BY n DESC")
    try:
        res = await client().query_sql(sid, sql, list(_DECODED_ENCODINGS), limit=20)
    except grpc.aio.AioRpcError:
        return {}
    out: dict[str, int] = {}
    for raw in res.rows_json:
        row = json.loads(raw)
        enc, n = (row["enc"], row["n"]) if isinstance(row, dict) else (row[0], row[1])
        out[str(enc)] = int(n)
    return out


async def _body_search_caveat(sid: str) -> dict:
    """The `unsearchable_bodies` key for a result whose criteria read a body, or {}."""
    holes = await _unsearchable_bodies(sid)
    if not holes:
        return {}
    total = sum(holes.values())
    return {"unsearchable_bodies": holes,
            "unsearchable_bodies_note":
                f"{total} body/bodies in this session are stored still-compressed in an "
                f"encoding nothing here can undo, so a body search reads them as binary "
                f"and cannot match them — a miss on those is 'unknown', not 'absent'. "
                f"Match on headers or the URL instead, or re-capture once the encoding is "
                f"supported."}


def _timeline_row(seq: int, f, t0: int) -> dict:
    """One compact DevTools-Network-style row (ordered by time)."""
    path = (f.path or "") + (f"?{f.query}" if f.query else "")
    # Relative ms from the first timestamped request; null when a flow has no
    # timestamp (e.g. a decoder that didn't stamp the Upgrade flow).
    t_ms = round((f.ts_unix_micros - t0) / 1000, 1) if f.ts_unix_micros > 0 else None
    return {
        "seq": seq,
        "id": f.id,
        "t_ms": t_ms,
        "method": f.method or ("MSG" if f.has_messages else ""),
        "status": f.status or None,
        "error": f.error or None,
        "domain": f.authority,
        "path": path[:120],
        "content_subtype": _short_type(f.content_type),
        "request_bytes": f.request_bytes,
        "protocol": f.protocol,
        "has_messages": f.has_messages or None,
        "message_count": f.message_count or None,
    }


# --- tools ---------------------------------------------------------------

@mcp.tool()
async def gateway_status() -> dict:
    """Health-check the gateway and size up what it holds — the first call to make when a
    tool errors or before planning work over a capture.

    Returns whether the gateway answered and at which address, the totals across every
    session (sessions, flows, pcap/keylog bytes), which sessions are still capturing
    (`capturing` — those grow under you, and `wait_for_flows` waits on them), and whether
    this server is read-only. An unreachable gateway comes back `reachable: false` with
    the reason instead of raising, since "is it up" is the question being asked."""
    addr = os.environ.get("GATEWAY_ADDR", "127.0.0.1:7331")
    try:
        sessions = await client().list_sessions()
    except grpc.aio.AioRpcError as e:
        return {"reachable": False, "gateway_addr": addr,
                "error": f"{e.code().name}: {e.details()}",
                "note": "the gateway is down or GATEWAY_ADDR points elsewhere — "
                        "start it with `make run` (or `./trafficdeck`)"}
    by_status: dict[str, int] = {}
    for s in sessions:
        st = _STATUS.get(s.status, "?")
        by_status[st] = by_status.get(st, 0) + 1
    return {
        "reachable": True,
        "gateway_addr": addr,
        "readonly": READONLY,
        "sessions": len(sessions),
        "sessions_by_status": by_status,
        "total_flows": sum(s.flow_count for s in sessions),
        "total_pcap_bytes": sum(s.pcap_bytes for s in sessions),
        "total_keylog_bytes": sum(s.keylog_bytes for s in sessions),
        "capturing": [{"id": s.id, "label": s.label, "flow_count": s.flow_count}
                      for s in sessions if _STATUS.get(s.status) == "open"],
    }


def _decoder_list_dict(result) -> dict:
    data = MessageToDict(result, preserving_proto_field_name=True,
                         always_print_fields_with_no_presence=True)
    # MCP exposes effective v1 defaults, not the wire placeholders.
    for entry in data["decoders"] + data["diagnostics"]:
        if entry.get("transport") == "DECODER_TRANSPORT_UNSPECIFIED":
            entry["transport"] = "DECODER_TRANSPORT_TCP"
        for rule in entry.get("match", []):
            if rule["combine"] == "DECODER_MATCH_MODE_UNSPECIFIED":
                rule["combine"] = "DECODER_MATCH_MODE_ANY"
    return data


@mcp.tool()
async def list_decoders() -> dict:
    """List protocol decoders, match rules, sources and discovery diagnostics, plus the
    gateway TrafficDeck version, running state and pending-config status.
    This only inspects the host; it does not install packages or start it."""
    return _decoder_list_dict(await client().list_decoders())


@_write_tool()
async def reload_decoders(restart: bool = False, version: str = "",
                          activate: bool = False) -> dict:
    """Re-scan for new decoder names; changed modules need restart=True. Restart loses
    active decoder connections and selects the active prepared environment for this
    TrafficDeck version, without syncing or installing dependencies. activate=True
    verifies and activates an already prepared environment; version must identify the
    target gateway's TrafficDeck version. Returns the updated decoder list and
    diagnostics. Requires MCP_READONLY=0."""
    return _decoder_list_dict(await client().reload_decoders(
        restart=restart, version=version, activate=activate))


@mcp.tool()
async def list_sessions() -> list[dict]:
    """List all recorded capture sessions (id, label, group, status, flow count, sizes).

    `flow_count` is every flow recorded, hidden ones included (DNS lookups, proxy tunnels,
    connections nothing decoded), so a session's filter_flows `total` can be smaller.
    `session_overview` gives one session's hidden count and what went undecoded."""
    return [_session_dict(s) for s in await client().list_sessions()]


@mcp.tool()
async def list_session_groups() -> dict:
    """Sessions organized by their group label. Returns {"groups": [{group, sessions:[…]}]}
    with grouped sessions first (alphabetical) and ungrouped last (group=null)."""
    sessions = [_session_dict(s) for s in await client().list_sessions()]
    by_group: dict = {}
    for s in sessions:
        by_group.setdefault(s["group"], []).append(s)
    ordered = sorted(by_group.keys(), key=lambda g: (g is None, (g or "").lower()))
    return {"groups": [{"group": g, "sessions": by_group[g]} for g in ordered]}


@_write_tool()
async def set_session_group(session_id: str, group: str) -> dict:
    """Assign a session to a free-text group (organize the session list); "" clears it."""
    sid = await _resolve_session(session_id)
    await client().set_session_group(sid, group)
    return {"session_id": sid, "group": group or None}


@_write_tool()
async def rename_session(session_id: str, label: str) -> dict:
    """Rename a session (set its label)."""
    sid = await _resolve_session(session_id)
    await client().set_session_label(sid, label)
    return {"session_id": sid, "label": label}


# --- capture control -----------------------------------------------------
#
# Starting a capture launches real processes on the operator's machine (a browser, a packet
# capture), which is why these live behind the same MCP_READONLY gate as the session edits
# rather than being always on.
#
# The loop they complete: list_capture_sources -> start_capture -> (drive the traffic) ->
# wait_for_flows -> stop_capture -> read it with network_timeline/search. For a source that
# takes a `url`, "drive the traffic" is a parameter, so the loop needs nothing outside this
# server; anything more than that needs a tool that can control the browser, and the one the
# gateway launches cannot be attached to yet (see ADR-0015).

#: Default auto-stop for an agent-started capture, in seconds. Nothing in the gateway closes
#: an abandoned live session, so a caller that starts a capture and then fails leaves a
#: browser running and the session open indefinitely. Sources that offer a `duration` option
#: already auto-stop, so the default is applied with the source's own mechanism rather than a
#: new one. Five minutes is longer than the interactions this is for and short enough that a
#: forgotten capture is a nuisance, not a leak.
_DEFAULT_DURATION_SECONDS = 300

_PARAM_TYPES = {
    control_pb2.PARAM_TYPE_STRING: "string",
    control_pb2.PARAM_TYPE_PATH: "path",
    control_pb2.PARAM_TYPE_BOOL: "bool",
    control_pb2.PARAM_TYPE_INT: "int",
    control_pb2.PARAM_TYPE_CHOICE: "choice",
}


def _param_dict(p) -> dict:
    out = {"key": p.key, "label": p.label,
           "type": _PARAM_TYPES.get(p.type, "unspecified"),
           "required": p.required, "default": p.default or None}
    if p.choices:
        out["choices"] = [{"value": c.value, "label": c.label} for c in p.choices]
    return out


def _descriptor_dict(desc) -> dict:
    return {
        "params": [_param_dict(p) for p in desc.params],
        "provision_required": desc.readiness == control_pb2.READINESS_PROVISION_REQUIRED,
        "message": desc.message or None,
    }


@_write_tool()
async def list_capture_sources() -> list[dict]:
    """The capture sources this gateway can start right now — call this before
    `start_capture`.

    Each entry is `{name, label, keep_warm}`; `name` is what `start_capture` takes. The
    list is what will actually work, not what is configured: a source the user has to start
    by hand (a privileged one, e.g. macOS per-process capture) is left out while its daemon
    is not running, so an absent source means "not running", not "not installed".

    `keep_warm` marks a source holding a resource across captures (an Android emulator) —
    its first start is slow and later ones are not."""
    return [{"name": s.name, "label": s.label or s.name, "keep_warm": s.keep_warm}
            for s in await client().list_capture_sources()]


@_write_tool()
async def describe_capture_source(source: str, params: dict[str, str] | None = None) -> dict:
    """The options a source takes, for the answers given so far. Only needed to choose
    something specific — **every option has a default**, so `start_capture(source)` works
    with no params at all.

    The form **cascades**: answering one option can change which options come back next
    (pick a browser binary and its profiles are listed; pick "an existing profile" and a
    which-one option appears). Pass the answers accumulated so far in `params` and call
    again until nothing new appears.

    Returns `{params: [{key, label, type, required, default, choices}], provision_required,
    message}`. `key` is the params key to send to `start_capture`, and values are always
    strings — for a `bool`, `"true"` is on and `""` is off. `provision_required` means the
    source must build something expensive (an emulator) before it can list the rest; the
    `message` says what, and starting a capture is what triggers it.

    The first call for a source starts it, which on a cold environment can take a minute."""
    desc = await client().describe_capture_source(source, params or {})
    return _descriptor_dict(desc)


@_write_tool()
async def start_capture(source: str, label: str = "agent",
                        params: dict[str, str] | None = None,
                        duration_seconds: int = _DEFAULT_DURATION_SECONDS) -> dict:
    """Start a live capture and return its session id, which the read tools then take.

    `source` is a name from `list_capture_sources`. `params` is optional — every source
    defaults every option (a browser source opens a fresh temporary profile), so
    `start_capture("chrome")` is a valid call. Use `describe_capture_source` to choose a
    specific profile or binary, and note a browser source takes `url`, which is the simplest
    way to make a capture produce traffic without driving the browser from outside.

    `duration_seconds` auto-stops the capture, defaulting to five minutes: nothing closes an
    abandoned session, so a capture whose caller stops calling would otherwise hold a browser
    open indefinitely. It is applied only when the source offers that option (a proxy source
    does not), and `duration_seconds=0` opts out — the returned `auto_stop_seconds` says
    which happened. Stopping early with `stop_capture` is always allowed.

    Then: produce the traffic, `wait_for_flows` to block until it is decoded, and
    `stop_capture` to end it. A start can legitimately fail — a browser already running on
    the profile hands off instead of recording, and a source the user must start by hand may
    not be up; both come back as a message saying what to do about it."""
    params = dict(params or {})
    auto_stop = 0
    # > 0 rather than truthy: a caller that computed a duration and got zero or less means
    # "no auto-stop", and passing a negative one through would make the source stop the
    # capture the instant it started.
    if duration_seconds > 0 and not params.get("duration"):
        # Only when the source actually declares it: setting a params key a source does not
        # read would silently do nothing, and claiming an auto-stop that will not happen is
        # worse than admitting there is none.
        desc = await client().describe_capture_source(source, params)
        if any(p.key == "duration" for p in desc.params):
            params["duration"] = str(int(duration_seconds))
            auto_stop = int(duration_seconds)
    elif params.get("duration"):
        auto_stop = int(float(params["duration"]))

    sid = await client().start_capture(source, label, params)
    out = {
        "session_id": sid,
        "source": source,
        "label": label,
        # What ran, not what was asked for: the source resolves its own defaults, and only
        # the keys here were actually sent.
        "params_sent": params,
        "auto_stop_seconds": auto_stop or None,
    }
    if not auto_stop:
        out["note"] = ("this capture has no auto-stop — call stop_capture when done, or it "
                       "stays open until something closes it")
    return out


@_write_tool()
async def stop_capture(session_id: str) -> dict:
    """Stop a capture this gateway started, and return the finished session.

    The source tears the capture down and the session is closed before this returns, so the
    `flow_count` and `pcap_bytes` on the result are final — read the traffic with
    `network_timeline`, `search` or `sqlite_query` afterwards.

    Only captures the gateway started can be stopped here; one started from a command line
    has to be stopped where it was started. Accepts a session id prefix."""
    sid = await _resolve_session(session_id)
    return _session_dict(await client().stop_capture(sid))


@mcp.tool()
async def network_timeline(session_id: str, limit: int = 200, cursor: str = "",
                           include_hidden: bool = False) -> dict:
    """The request sequence for a session, like the Chrome DevTools Network tab.

    One compact row per flow ordered by time: relative start (t_ms = ms from the first
    request), method, status, domain, path, content_subtype ('json', 'html'), request
    bytes, protocol, has_messages and message_count. Use `search`/`filter_flows` to narrow
    and `get_flow` for full detail.

    Paged by cursor, not offset: pass the returned `next_cursor` back to continue, or omit
    it to start at the beginning. `total` is the session's flow count. (t_ms is relative to
    the first request *on the current page*, since earlier pages are not fetched.)

    DNS lookups, proxy tunnels and connections nothing decoded are left out unless
    `include_hidden`;
    `hidden_matched` says how many there are.
    """
    sid = await _resolve_session(session_id)
    limit = max(1, min(limit, _LIMIT_MAX))
    page = await client().query_flows(sid, "", limit, after=_parse_cursor(cursor),
                                      include_hidden=include_hidden)
    flows = list(page.flows)
    stamped = [f.ts_unix_micros for f in flows if f.ts_unix_micros > 0]
    t0 = min(stamped) if stamped else 0
    rows = [_timeline_row(i, f, t0) for i, f in enumerate(flows)]
    out = {"session_id": sid, "total": page.matched, "count": len(rows), "flows": rows}
    _note_hidden(out, page.hidden_matched)
    if page.HasField("next"):
        out["next_cursor"] = _cursor_str(page.next)
    return out


@mcp.tool()
async def wait_for_flows(session_id: str, filter: str = "", count: int = 1,
                         timeout_seconds: int = 30, include_hidden: bool = False) -> dict:
    """Block until new flows are decoded on a capturing session, then return them —
    how to drive a capture instead of polling it. Fire the traffic (open the page, hit
    the app), call this, and read what arrived.

    Only flows decoded *after* the call count as new, so there is no baseline to pass and
    nothing already in the session comes back. Returns as soon as `count` flows have
    arrived (default 1), or at `timeout_seconds` (default 30, max 300) with whatever did
    — `timed_out` says which, and `flows` is a list of summaries either way.

    `session_id` is required (a prefix works): only a session that is still capturing has
    anything to wait for, and `gateway_status` lists those under `capturing`. A session
    that is not capturing returns at once — `status` says which state it is in, with a
    `note` telling a closed capture apart from a pcap import that is still decoding — so
    this never spends the timeout on a session that cannot produce a flow.

    `filter` waits for a *particular* request, in the same DSL as `filter_flows`: with one
    set, only matching flows count, and a flow that only starts matching once its response
    arrives counts then — so `~c 200` waits for a success and `~u /api/login ~s` waits for
    that endpoint to answer. An expression the gateway rejects comes back with the syntax
    reference.

    DNS lookups, proxy tunnels and connections nothing decoded do not count unless
    `include_hidden`.

    `session_closed` means the capture ended (before or during the wait) and nothing more
    will arrive. `missed_events` means the gateway had to drop events to keep up and the
    result is incomplete — re-read the tail with `network_timeline` instead of trusting
    `count`."""
    session = await _resolve_session_row(session_id)
    sid, status = session.id, _STATUS.get(session.status, "?")
    count = max(1, count)
    timeout = max(1, min(timeout_seconds, 300))

    # Only an open session has a live decode behind it, so anything else is answered from
    # the catalog rather than by subscribing to a stream that would end immediately. The
    # gateway reports every one of these as a terminal event, which reads as "the capture
    # ended" — true for a closed one, misleading for an import still being decoded.
    if status != "open":
        out = {"session_id": sid, "status": status, "count": 0, "flows": [],
               "timed_out": False, "waited_ms": 0,
               "note": _NOT_CAPTURING.get(status, _NOT_CAPTURING["?"])}
        if status != "decoding":
            out["session_closed"] = True
        return out

    tagnames, groupnames = await _name_maps()

    flows: list[dict] = []
    closed = False
    live_events = 0  # a repeated "subscription live" event is the gateway's resync marker
    started = time.monotonic()
    call = client().stream_flows(sid, filter, include_hidden=include_hidden)
    try:
        async with asyncio.timeout(timeout):
            async for ev in call:
                kind = ev.WhichOneof("event")
                if kind == "flow_added":
                    flows.append(_flow_summary(ev.flow_added, tagnames, groupnames))
                    if len(flows) >= count:
                        break
                elif kind == "session_event":
                    if _STATUS.get(ev.session_event.status) != "open":
                        closed = True
                        break
                    live_events += 1
    except TimeoutError:
        pass
    except grpc.aio.AioRpcError as e:
        if e.code() is grpc.StatusCode.INVALID_ARGUMENT:
            raise ValueError(f"{e.details()}\n\n{FILTER_SYNTAX}") from None
        raise
    finally:
        call.cancel()

    out = {"session_id": sid, "status": status, "count": len(flows), "flows": flows,
           "timed_out": len(flows) < count and not closed,
           "waited_ms": round((time.monotonic() - started) * 1000)}
    if closed:
        out["session_closed"] = True
        out["note"] = "the capture ended — no more flows will arrive on this session"
    elif out["timed_out"] and not flows:
        # Waiting was the only way to learn this: the session is open, so it *might* have
        # produced a flow. Name the three reasons it didn't, since "0 flows" alone sends a
        # caller back to wait again — including the one status can't show, an open session
        # with no live decode behind it (an upload-on-close capture, or live decode off).
        out["note"] = (f"nothing arrived in {timeout}s — the capture may simply be idle, "
                       f"the filter may match nothing, or this session has no live decode "
                       f"(it uploads on close, so its flows appear only once it closes)")
    if live_events > 1:
        out["missed_events"] = True
        out["note"] = ("the gateway dropped events to keep up, so these are not all of "
                       "them — read the tail with network_timeline")
    return out


@mcp.tool()
async def search(session_id: str = "", domain: str = "", method: str = "",
                 content_type: str = "", status: int = 0, status_in: str = "",
                 path_contains: str = "", url_contains: str = "",
                 request_header_contains: str = "", response_header_contains: str = "",
                 request_body_contains: str = "", response_body_contains: str = "",
                 since: str = "", until: str = "", has_messages: bool | None = None,
                 has_response: bool | None = None, limit: int = 100, cursor: str = "",
                 max_scan: int = 400, include_hidden: bool = False) -> dict:
    """Combined structured search over flows — every criterion you pass is ANDed in
    one query, e.g. domain="api.oneme.ru" + status_in="4xx" + response_body_contains="BanShadow".

    Metadata criteria (matched on the flow summary, no extra fetch):
      `domain`, `content_type`, `path_contains`, `url_contains` — case-insensitive
      substrings; `method` — exact (case-insensitive); `status` — one exact code
      (0 = any); `status_in` — a code *set*: "401,403", "400-499", "4xx", "4xx,500-503";
      `has_messages`/`has_response` — tri-state (omit = any).

    Time window: `since`/`until` bound the request timestamp, each an ISO-8601 stamp
    ("2026-07-27T06:08"), a clock time today ("06:08"), a relative offset back from now
    ("-15m", "-2h"), or a unix epoch number (s/ms/µs). Bare clock times and offset-less
    ISO stamps are local time. Flows with no timestamp are excluded by a window.

    Content criteria — `request_header_contains`, `response_header_contains`,
    `request_body_contains`, `response_body_contains` — are case-insensitive substrings
    over the headers ("name: value" lines) and the whole body (decompressed, however
    large), so a Set-Cookie name, a script URL in HTML or a JSON key can be found
    directly instead of paging through get_flow/get_body. Each one reads every candidate
    it reaches, so narrow with the metadata criteria first: only `max_scan` candidates
    (default 400) are examined and the result reports `scanned`/`scan_limited`. Scanning
    stops as soon as the requested page is full; `next_cursor` resumes after the last row
    returned.

    These criteria only say "contains". For "does NOT contain" — which loads of a page
    lack a marker — use filter_flows with a negated term, e.g.
    `~d ok.ru ~u /video/ !~bs autoplay_layer`.

    Every hit carries `match_preview` — {field: matched substring in context} for the
    substring criteria — so you can see *why* it matched without a get_flow. A body hit
    also carries `<field>_byte_offset`, where the match is, for get_body(byte_offset=…).

    DNS lookups, proxy tunnels (CONNECT) and connections nothing decoded (rejected TLS —
    likely pinning —, no
    request, undecoded UDP) are left out unless `include_hidden`; `hidden_matched` counts
    the ones the criteria matched.

    Leave `session_id` empty to search across every session (each result carries its
    `session_id`/`session_label`). Returns time-ordered flow summaries (no headers/bodies
    — use get_flow / get_body / get_flow_headers for those):
    {count, total, complete, scanned, scan_limited, flows:[…]}, plus `next_cursor` when
    there is more to read. `total` is the number of matches found; `complete` says whether
    every candidate was examined (so `total` is exact and an absent `next_cursor` means the
    end). Paged by cursor, not offset: pass the returned `next_cursor` back as `cursor` to
    continue (limit default 100, max 500).
    """
    limit = max(1, min(limit, _LIMIT_MAX))
    max_scan = max(1, max_scan)
    tagnames, groupnames = await _name_maps()
    status_set = _parse_status_set(status_in)  # raises ValueError on a bad spec
    since_us, until_us = _parse_time(since), _parse_time(until)

    expr = _criteria_filter(domain=domain, method=method, content_type=content_type,
                            status=status, status_set=status_set,
                            path_contains=path_contains, url_contains=url_contains,
                            has_response=has_response,
                            request_header_contains=request_header_contains,
                            response_header_contains=response_header_contains,
                            request_body_contains=request_body_contains,
                            response_body_contains=response_body_contains)
    # `has_messages` has no term, so it is the one criterion still applied to each page here.
    post = {"has_messages": has_messages}

    sessions = ([(await _resolve_session(session_id), None)] if session_id
                else [(s.id, s.label) for s in await client().list_sessions()])

    # A continuation names the session it stopped in as well as the position, since a
    # cross-session search walks several: resume there and skip what came before.
    resume_sid, resume_at = "", None
    if cursor:
        resume_sid, _, pos = cursor.partition("|")
        resume_at = _parse_cursor(pos)
        skip = [i for i, (sid, _) in enumerate(sessions) if sid == resume_sid]
        sessions = sessions[skip[0]:] if skip else sessions

    matched: list[tuple[str, str | None, object]] = []
    scanned = 0
    hidden = 0
    complete = True
    for sid, label in sessions:
        page_at = resume_at if sid == resume_sid else None
        while True:
            if len(matched) >= limit or scanned >= max_scan:
                # Stopped early: whether anything is left is unknown, which the caller is
                # told rather than left to infer from a short page.
                complete = False
                break
            try:
                page = await client().query_flows(
                    sid, expr, min(limit * 2, _LIMIT_MAX), after=page_at,
                    since_micros=since_us, until_micros=until_us,
                    include_hidden=include_hidden)
            except grpc.aio.AioRpcError as e:
                # For an explicit session_id, surface the error (incl. FAILED_PRECONDITION
                # "re-import this session"). When scanning every session, skip outdated or
                # missing bundles but still propagate genuine faults.
                if session_id or e.code() not in (
                    grpc.StatusCode.FAILED_PRECONDITION, grpc.StatusCode.NOT_FOUND
                ):
                    raise
                break
            scanned += page.scanned
            if page_at is None:
                # Each page counts every hidden match in the scan from its cursor on, so
                # only a session's first page gives its count without overlap.
                hidden += page.hidden_matched
            for f in page.flows:
                if _matches_post(f, **post):
                    matched.append((sid, label, f))
            if not page.HasField("next"):
                break
            page_at = page.next
        if len(matched) >= limit or scanned >= max_scan:
            if sessions[-1] != (sid, label):
                complete = False
            break

    rows = []
    # Previews are built only for the rows being returned, not for every candidate: the
    # match already happened in the gateway, so this is at most `limit` fetches where the
    # old content search paid one per candidate examined.
    page_rows = matched[:limit]
    previews = await asyncio.gather(*(
        _match_previews(sid, f.id, request_header_contains, response_header_contains,
                        request_body_contains, response_body_contains)
        for sid, _, f in page_rows)) if any(
            (request_header_contains, response_header_contains,
             request_body_contains, response_body_contains)) else [{}] * len(page_rows)

    crit = dict(path_contains=path_contains, url_contains=url_contains)
    for (sid, label, f), preview in zip(page_rows, previews):
        row = _flow_summary(f, tagnames, groupnames)
        row["session_id"] = sid
        if label is not None:
            row["session_label"] = label
        if merged := _url_previews(f, crit) | preview:
            row["match_preview"] = merged
        rows.append(row)

    out = {"count": len(rows), "total": len(matched), "complete": complete,
           "flows": rows, "scanned": scanned}
    _note_hidden(out, hidden)
    if len(matched) > limit or not complete:
        if page_rows:
            last_sid, _, last_f = page_rows[-1]
            out["next_cursor"] = f"{last_sid}|{last_f.ts_unix_micros}:{last_f.frame_number}"
    # Always reported, not only when true: a caller has to be able to tell "few results"
    # from "stopped looking", and an absent key reads as the former.
    out["scan_limited"] = scanned >= max_scan and not complete
    if out["scan_limited"]:
        out["note"] = (f"stopped after scanning {scanned} flows — narrow the criteria, "
                       f"add a since/until window, or raise max_scan")
    # A body criterion over a session holding undecodable bodies cannot give a complete
    # answer, and saying nothing makes a partial answer look whole. Only when one session
    # is named: across a whole gateway this would be a query per session for a footnote.
    if (request_body_contains or response_body_contains) and session_id:
        out |= await _body_search_caveat(await _resolve_session(session_id))
    return out


@mcp.tool()
async def filter_flows(session_id: str, filter: str = "", limit: int = 100,
                       cursor: str = "", include_hidden: bool = False) -> dict:
    """Search a session's flows with a mitmproxy-style filter expression.

    SYNTAX: terms are separated by SPACES and ANDed automatically. There are NO boolean
    operators — `&`, `|`, `and`, `or` and parentheses are not supported, and a stray one
    is silently treated as another regex matched against the URL. `!` before a term
    negates it. Arguments are unquoted regexes (quotes would be matched literally, and
    `.` matches any character, so escape dots).

    Terms taking a <regex>: ~m method, ~d domain (the host alone, no scheme/path),
    ~u full URL (scheme://domain/path?query), ~c status code, ~t content-type,
    ~conn connection, ~stream HTTP/2 stream, ~proto protocol (HTTP/1.1, HTTP/2, HTTP/3,
    TCP, UDP, DNS, or a decoder's, e.g. MAX), ~mark <color>, ~tag <name>, ~group <name>,
    ~comment <text>, ~meta <key>=<regex>, the header terms ~h (either direction),
    ~hq (request headers), ~hs (response headers) — matched against "name: value" lines
    — and the body terms ~b (either direction), ~bq (request body), ~bs (response body).
    Terms taking NO argument: ~s has a response, ~q has no response, ~fav favorited.

    Terms are evaluated cheapest-first (columns, then headers, then bodies), so keep the
    narrowing terms in the same expression as a ~h/~b rather than filtering afterwards.
    A bare regex with no ~term matches the URL — so a lone `200` matches URLs containing
    "200" and does NOT filter by status; `~c 200` does.

    Regexes are RE2: lookarounds and backreferences are refused rather than reinterpreted.

    Correct:   ~d vseinstrumenti\\.ru ~u /product/ ~c 200
    Incorrect: ~u vseinstrumenti.ru & ~s 200   (`&` is not an operator; `~s` takes no
               argument, so `200` became a URL regex — use `~c 200`)

    Paged by cursor, not offset: pass the returned `next_cursor` back to continue.
    Returns {total, count, next_cursor, flows:[…]} — flow summaries, no headers/bodies
    (use get_flow for those). `total` is how many flows match, and is a lower bound when
    `count_capped` is set, because counting stops at the scan budget. A filter that
    matches nothing comes back with `filter_syntax` and `session_flow_count`, and anything
    suspicious in the expression is reported in `hints` whether or not it matched.
    For status sets, time windows and header content prefer the structured `search` tool.

    HIDDEN BY DEFAULT: DNS lookups, proxy tunnels (CONNECT, a browser capture's record of
    the tunnel its requests went through), and connections a capture saw but nothing
    decoded — a
    client that rejected the TLS handshake (likely certificate pinning), one closed before
    any request, UDP no decoder reads. They are left out unless `include_hidden`, and
    `hidden_matched` counts the ones the filter matched, so an empty result can be told
    from "the app talked, but nothing could be read". With include_hidden, find them by
    `~meta conn.outcome=tls_rejected` (or no_request, udp_undecoded), `~proto DNS` or
    `~m CONNECT`.
    """
    limit = max(1, min(limit, _LIMIT_MAX))
    sid = await _resolve_session(session_id)
    tagnames, groupnames = await _name_maps()
    try:
        page = await client().query_flows(sid, filter, limit, after=_parse_cursor(cursor),
                                          include_hidden=include_hidden)
    except grpc.aio.AioRpcError as e:
        if e.code() is grpc.StatusCode.INVALID_ARGUMENT:
            # A rejected filter is the one moment the caller is certain to re-read: hand
            # back the whole reference with the error rather than just the bad token.
            raise ValueError(f"{e.details()}\n\n{FILTER_SYNTAX}") from None
        raise

    out = {"session_id": sid, "total": page.matched, "count": len(page.flows),
           "flows": [_flow_summary(f, tagnames, groupnames) for f in page.flows]}
    _note_hidden(out, page.hidden_matched)
    if page.count_capped:
        # The count stopped at the scan budget, so `total` is a floor, not the answer.
        out["count_capped"] = True
        out["scanned"] = page.scanned
    if page.HasField("next"):
        out["next_cursor"] = _cursor_str(page.next)
    # Terms the grammar accepts but that plainly mean something else (`&`, a bare status
    # code, quoted arguments) still match *something*, so report them even on a hit. The
    # hints come from the gateway, which owns the language.
    if page.hints:
        out["hints"] = list(page.hints)
    if not page.flows and filter:
        # Nothing matched: say whether the session was empty to begin with, and include
        # the syntax so a caller that guessed the dialect wrong can fix it in one step.
        empty = await client().query_flows(sid, "", 1)
        out["session_flow_count"] = empty.matched
        out["filter_syntax"] = FILTER_SYNTAX
        if page.hidden_matched and not include_hidden:
            # Not a filter problem: what it matched is hidden. Said first, since the
            # usual advice (widen the regex) would send the caller the wrong way.
            out.setdefault("hints", []).insert(0, (
                f"{page.hidden_matched} hidden flows match — pass include_hidden=true"))
        elif not empty.matched:
            # An empty session is the answer, not a filter problem — say so first, ahead
            # of any advice about the expression.
            out.setdefault("hints", []).insert(0, "the session has no flows at all")
        elif not out.get("hints"):
            out.setdefault("hints", []).append(
                "nothing matched — try one term at a time, or widen the regex")
    # A body term over bodies nothing could decompress has no honest answer, so the miss
    # has to be reported as unknown rather than as absence. Checked whether or not anything
    # matched: a partial hit is as misleading as none.
    if _BODY_TERM.search(filter):
        out |= await _body_search_caveat(sid)
    return out


# --- what a capture saw but could not decode -------------------------------
#
# A packet capture (Chrome, Android, any interface-wide pcap) keeps connections that
# produced no flow out of the flow list — most are other programs' — but indexes them, so
# a missing request can be told apart from one that went somewhere the decoder could not
# follow: certificate pinning, a key-log secret that never arrived, a protocol nothing
# parses. A mitmproxy capture records its own as hidden flows instead (filter_flows
# include_hidden=true).

_UNDECODED_NOTE = (
    "Connections the capture carried that produced no flow. On an interface-wide capture "
    "most belong to other programs; one can still be the app under test — pinned TLS (no "
    "key-log secret, or a handshake that did not complete), or a protocol nothing parses "
    "(unparsed). Compare its sni and ja4 with the app's own flows (filter_flows returns "
    "their ja4), and read it with get_connection_bytes.")


def _undecoded_row(c) -> dict:
    return {
        "connection_id": c.connection_id, "transport": c.transport, "reason": c.reason,
        "detail": c.detail or None, "sni": c.sni or None, "server": c.server,
        "client": c.client, "ja4": c.ja4 or None,
        "bytes_up": c.bytes_up, "bytes_down": c.bytes_down,
        "first_ts_unix_micros": c.first_ts_micros,
        "duration_ms": round((c.last_ts_micros - c.first_ts_micros) / 1000, 1),
    }


@mcp.tool()
async def list_undecoded_connections(session_id: str, reason: str = "", host: str = "",
                                     limit: int = 50, offset: int = 0) -> dict:
    """The connections a packet capture carried that produced no flow, largest first.

    Each row: connection_id (the same id a flow's `connection_id` carries; pass it to
    get_connection_bytes), transport, reason — no_key (TLS handshake
    complete but no key-log secret: certificate pinning, or a program that does not write
    the key log), handshake_incomplete, unsupported (detail names the version/suite),
    unparsed (bytes in hand, no parser recognised them), udp (not QUIC) — plus sni, server,
    client, ja4 (the ClientHello fingerprint), bytes each way, start and duration.

    `reason` keeps one reason; `host` a case-insensitive substring of the SNI or server.
    Paged by offset (limit default 50). `by_reason` counts the whole session. `indexed`
    false means the session was decoded without this index (a tshark import, or recorded
    before it existed) — an empty list there is not "nothing went undecoded".

    For a mitmproxy capture, undecoded connections are flows instead, each with an
    `undecoded_reason`: filter_flows with include_hidden=true and `~meta conn.outcome=.`."""
    sid = await _resolve_session(session_id)
    resp = await client().list_undecoded(sid, reason, host, max(1, min(limit, _LIMIT_MAX)),
                                         max(0, offset))
    out = {"session_id": sid, "indexed": resp.indexed, "total": resp.total,
           "count": len(resp.connections), "by_reason": dict(resp.by_reason),
           "connections": [_undecoded_row(c) for c in resp.connections]}
    if resp.total > offset + len(resp.connections):
        out["next_offset"] = offset + len(resp.connections)
    if resp.connections:
        out["note"] = _UNDECODED_NOTE
    return out


@mcp.tool()
async def get_connection_bytes(session_id: str, connection_id: str,
                               sender: Literal["client", "server"] = "server",
                               byte_offset: int = 0, as_hex: bool = False) -> dict:
    """One undecoded connection's bytes, read back from the session's capture.pcap on
    demand — TCP reassembled by sequence number, UDP datagrams back to back.
    `sender` picks the direction: the bytes the client sent, or the bytes the server sent
    (default). A window of up to 256 KiB from `byte_offset` comes back as text, base64, or
    hex with `as_hex`; `size` is that direction's length.

    `tls` is what the handshake says in the clear: the ClientHello's SNI, ALPN and JA4,
    the ServerHello's version and cipher, and — TLS 1.2 only — the server certificate's
    subject and names. Past the handshake a TLS connection without its secret is
    ciphertext; readable payload comes from plaintext protocols (reason `unparsed`).
    `gaps` counts holes the capture left in the stream."""
    sid = await _resolve_session(session_id)
    try:
        resp = await client().get_connection_bytes(sid, connection_id, sender,
                                                   max(0, byte_offset), _BODY_MAX)
    except grpc.aio.AioRpcError as e:
        if e.code() in (grpc.StatusCode.NOT_FOUND, grpc.StatusCode.FAILED_PRECONDITION):
            raise ValueError(e.details()) from None
        raise
    out = _bytes_payload(bytes(resp.data), as_hex=as_hex)
    out["size"], out["byte_offset"] = resp.total, resp.byte_offset
    out["truncated"] = resp.byte_offset + len(resp.data) < resp.total or resp.truncated
    out |= {"session_id": sid, "connection_id": connection_id, "sender": sender}
    if resp.truncated:
        out["note"] = "the read stopped at its cap: size is a floor"
    if resp.gaps:
        out["gaps"] = resp.gaps
    if resp.tls:
        out["tls"] = list(resp.tls)
    return out


@mcp.tool()
async def session_overview(session_id: str) -> dict:
    """One session at a glance, including what it saw but could not decode — the first
    call before concluding a request is "not in the capture".

    Returns the session row, how many flows it holds, how many are hidden by default (DNS
    lookups and undecoded connections from a mitmproxy capture, proxy tunnels from a
    browser one), and — for a packet
    capture — an `undecoded` section: counts by reason and the top hosts by bytes, with a
    note on what they may be. Drill in with list_undecoded_connections /
    get_connection_bytes, or filter_flows include_hidden=true for a mitmproxy capture."""
    session = await _resolve_session_row(session_id)
    sid = session.id
    out = {"session": _session_dict(session)}
    page = await client().query_flows(sid, "", 1)
    out["flows"] = page.matched
    if page.hidden_matched:
        out["hidden_flows"] = page.hidden_matched
        out["hidden_note"] = _HIDDEN_NOTE
    try:
        resp = await client().list_undecoded(sid, limit=2000)
    except grpc.aio.AioRpcError as e:
        if e.code() is not grpc.StatusCode.UNIMPLEMENTED:
            raise
        return out  # a gateway older than the index
    if resp.indexed:
        hosts: dict[str, dict] = {}
        for c in resp.connections:
            h = hosts.setdefault(c.sni or c.server, {"host": c.sni or c.server, "connections": 0,
                                                     "bytes": 0, "reasons": set()})
            h["connections"] += 1
            h["bytes"] += c.bytes_up + c.bytes_down
            h["reasons"].add(c.reason)
        top = sorted(hosts.values(), key=lambda h: -h["bytes"])[:15]
        out["undecoded"] = {
            "total": resp.total, "by_reason": dict(resp.by_reason),
            "top_hosts": [h | {"reasons": sorted(h["reasons"])} for h in top],
        }
        if resp.total:
            out["undecoded"]["note"] = _UNDECODED_NOTE
    return out


@mcp.tool()
async def get_flow(session_id: str, flow_id: str) -> dict:
    """Full detail for one flow: headers (wire order), body previews, annotations."""
    f = await client().get_flow(await _resolve_session(session_id), flow_id)
    tagnames, groupnames = await _name_maps()
    return _flow_detail(f, tagnames, groupnames)


def _cmp(a, b) -> dict:
    return {"a": a or None, "b": b or None, "equal": (a or "") == (b or "")}


def _compare_flows(fa, fb) -> dict:
    """Diff two flows' request/connection parameters (pure; no RPC). See compare_flows."""
    params = {
        "method": _cmp(fa.method, fb.method),
        "url": _cmp(flow_url(fa), flow_url(fb)),
        "status": {"a": fa.status or None, "b": fb.status or None, "equal": fa.status == fb.status},
        "protocol": _cmp(fa.protocol, fb.protocol),
        "user_agent": _cmp(fa.user_agent, fb.user_agent),
        "ja3": _cmp(fa.ja3, fb.ja3),
        "ja4": _cmp(fa.ja4, fb.ja4),
        "http2_fingerprint": _cmp(fa.http2_fingerprint, fb.http2_fingerprint),
        "tls_client_hello": _cmp(fa.tls_client_hello, fb.tls_client_hello),
    }

    def order(hs):
        return [h.name.lower() for h in hs]

    req_order = {"a": order(fa.request_headers), "b": order(fb.request_headers),
                 "equal": order(fa.request_headers) == order(fb.request_headers)}
    resp_order = {"a": order(fa.response_headers), "b": order(fb.response_headers),
                  "equal": order(fa.response_headers) == order(fb.response_headers)}

    differences = [k for k, v in params.items() if not v["equal"]]
    if not req_order["equal"]:
        differences.append("request_header_order")
    if not resp_order["equal"]:
        differences.append("response_header_order")

    return {
        "params": params,
        "request_header_order": req_order,
        "response_header_order": resp_order,
        "differences": differences,
        "identical": not differences,
    }


@mcp.tool()
async def compare_flows(session_a: str, flow_a: str, session_b: str, flow_b: str) -> dict:
    """Compare two flows' request/connection parameters — across different sessions or
    within one (pass the same session id) — for fingerprint / anti-bot analysis.

    Returns per-parameter {a, b, equal} for the request line and the connection
    fingerprints (JA3, JA4, HTTP/2 fingerprint, ClientHello, user-agent), the request/
    response header name order (an anti-bot signal on its own), and a `differences` list
    naming every parameter that differs (empty ⇒ the two are identical)."""
    sa = await _resolve_session(session_a)
    sb = await _resolve_session(session_b)
    fa = await client().get_flow(sa, flow_a)
    fb = await client().get_flow(sb, flow_b)
    out = _compare_flows(fa, fb)
    out["a"] = {"session_id": sa, "flow_id": flow_a, "url": flow_url(fa)}
    out["b"] = {"session_id": sb, "flow_id": flow_b, "url": flow_url(fb)}
    return out


@mcp.tool()
async def get_body(session_id: str, flow_id: str,
                   side: Literal["request", "response"] = "response",
                   as_hex: bool = False, byte_offset: int = 0) -> dict:
    """Fetch a flow's request or response body (`side`, default the response). Returns
    UTF-8 text when decodable, else base64; pass `as_hex=True` for a hex dump (byte
    inspection). A window of up to 256 KiB from `byte_offset` is returned (page large
    bodies with `byte_offset`). Bodies are stored decompressed and whole, on a session
    still capturing too.

    For a custom-protocol flow (a decoded raw-TCP connection), this returns the original
    *undecoded* bytes: side="request" = the raw client->server stream, side="response" =
    the raw server->client stream — the bytes that were fed to the decoder."""
    try:
        data = await client().get_body(await _resolve_session(session_id), flow_id, side)
    except grpc.aio.AioRpcError as e:
        if e.code() == grpc.StatusCode.NOT_FOUND:
            return {"size": 0, "note": "no body"}
        if e.code() == grpc.StatusCode.FAILED_PRECONDITION:
            # The bundle can't be read as it stands (an outdated schema, say): report the
            # gateway's own reason instead of an empty body that reads as "no body".
            return {"size": 0, "note": e.details() or "body not available"}
        raise
    return _bytes_payload(data, as_hex=as_hex, start=byte_offset)


@mcp.tool()
async def grep_bodies(session_id: str, pattern: str, filter: str = "",
                      side: Literal["request", "response"] = "response",
                      max_hits: int = 3, context: int = 80,
                      limit: int = 50, cursor: str = "", include_hidden: bool = False) -> dict:
    """Run a regex over the bodies of the flows a filter selects and report, for EVERY
    one of them, how often it occurs — including the flows where it does not. That is the
    question search cannot answer in one call: "which of these 40 page loads lack the
    marker", "how many times does the token appear in each response", "where in this
    1 MB page is it".

    `pattern` is a case-insensitive regex over the raw (decompressed) body bytes.
    `filter` is the filter_flows expression choosing the flows — narrow it with
    metadata (`~d ok.ru ~u /video/ ~t html`), since each selected body is read in full.
    `side="request"` greps request bodies instead of responses.

    Returns {count, with_hits, without_hits:[ids], flows:[…]}; each flow is
    {id, url, status, size, count, hits:[{byte_offset, text}]}, where `byte_offset` is what
    get_body(byte_offset=…) takes and `text` is up to `context` bytes either side. Only the
    first `max_hits` hits are listed; `count` is always the full number. Paged by cursor
    like filter_flows (limit default 50, max 500).

    Fails as a whole, naming the flow, when a selected body cannot be read — a damaged
    session, a gateway gone mid-call — rather than reporting that flow as a miss."""
    sid = await _resolve_session(session_id)
    try:
        rx = re.compile(pattern.encode(), re.I)
    except re.error as e:
        raise ValueError(f"bad pattern {pattern!r}: {e}") from None
    limit = max(1, min(limit, _LIMIT_MAX))
    max_hits, context = max(0, min(max_hits, 50)), max(0, min(context, 2000))
    try:
        page = await client().query_flows(sid, filter, limit, after=_parse_cursor(cursor),
                                          include_hidden=include_hidden)
    except grpc.aio.AioRpcError as e:
        if e.code() is grpc.StatusCode.INVALID_ARGUMENT:
            raise ValueError(f"{e.details()}\n\n{FILTER_SYNTAX}") from None
        raise

    # Bounded: a page of multi-megabyte bodies is a lot to hold at once.
    gate = asyncio.Semaphore(8)

    async def grep(f) -> dict:
        # Fetched unconditionally: a stored page's summaries carry no body metadata, so
        # "no size" there says nothing about whether the flow has a body.
        row = {"id": f.id, "url": flow_url(f), "status": f.status, "size": 0, "count": 0}
        async with gate:
            try:
                data = await client().get_body(sid, f.id, side)
            except grpc.aio.AioRpcError as e:
                if e.code() is grpc.StatusCode.NOT_FOUND:
                    return row  # no body
                raise ValueError(f"cannot read the body of flow {f.id}: "
                                 f"{e.details() or e.code().name}") from None
        row["size"] = len(data)
        hits = list(rx.finditer(data))
        row["count"] = len(hits)
        row["hits"] = [{"byte_offset": m.start(),
                        "text": re.sub(r"\s+", " ", data[max(0, m.start() - context):
                                                          m.end() + context]
                                       .decode("utf-8", "replace"))}
                       for m in hits[:max_hits]]
        return row

    rows = await asyncio.gather(*(grep(f) for f in page.flows))
    out = {"session_id": sid, "pattern": pattern, "count": len(rows),
           "with_hits": sum(1 for r in rows if r["count"]),
           "without_hits": [r["id"] for r in rows if not r["count"]], "flows": rows}
    if page.HasField("next"):
        out["next_cursor"] = _cursor_str(page.next)
    # Bodies still held compressed read as noise to the regex, so a miss there is unknown
    # too — the same caveat a body search carries.
    return out | await _body_search_caveat(sid)


@mcp.tool()
async def save_body(session_id: str, flow_id: str,
                    side: Literal["request", "response"] = "response") -> dict:
    """Write a flow's whole request or response body (`side`, default the response) to a
    file and return its path — for a body
    you want to hand to another program (a parser under test, diff, a fixture) rather than
    read: get_body pages it 256 KiB at a time through the conversation.

    The file goes into a new temporary directory created for this call, so nothing
    existing is overwritten; move it where it belongs. The path is on the machine this
    MCP server runs on. Returns {path, size}."""
    import tempfile

    try:
        data = await client().get_body(await _resolve_session(session_id), flow_id, side)
    except grpc.aio.AioRpcError as e:
        if e.code() == grpc.StatusCode.NOT_FOUND:
            return {"size": 0, "note": "no body"}
        raise
    # basename only: flow_id reaches here from the caller, and a flow pushed by any
    # client can carry an id with "/" or ".." (or an absolute path, which os.path.join
    # would honour outright), which would otherwise let the write escape the fresh temp
    # dir the docstring promises it stays in.
    name = os.path.basename(f"{flow_id}.{side}")
    path = os.path.join(tempfile.mkdtemp(prefix="trafficdeck-body-"), name)
    with open(path, "wb") as fh:
        fh.write(data)
    return {"path": path, "size": len(data)}


@mcp.tool()
async def list_messages(session_id: str, flow_id: str, limit: int = 100,
                        offset: int = 0, filter: str = "") -> dict:
    """A flow's message timeline, in order: WebSocket frames for an Upgrade flow, or the
    messages a custom decoder framed out of a raw TCP/TLS connection. Each message has its
    sender (client|server), opcode, size and a text/hex preview. Paginated — `total` is
    the message count; page with `offset`/`limit` (default 100; offset counts messages).
    Large payloads carry a note; fetch them in full with get_message_body using the
    message `id`.

    `filter` narrows the timeline server-side, which is how to work with a chatty
    connection instead of paging through it. It is the MESSAGE dialect, not the flow one:

      ~b <re> payload · ~op <re> opcode · ~from <re> client|server ·
      ~meta <key>=<re> decoder header field · ~mark/~tag/~group/~comment <re> · ~fav ·
      a bare regex matches the payload

    Flow terms (~m, ~c, ~d, ~h, ~u …) do not exist here and are rejected by name — the
    full reference comes back with that error. `total` is how many messages match.

    Each message carries its annotations (favorite, mark_color, tags, groups, comments) —
    messages are annotatable records just like flows.

    When a custom decoder handled the connection, a message's payload is the decoded form
    and `has_raw` is true when the decoder supplied per-message raw bytes — fetch those
    original undecoded bytes with get_message_body(message_id, raw=True). Such a message
    also carries `fields`: what the decoder read out of its header (e.g. MAX's `max.cmd`,
    `max.seq`, `max.opcode`), which ~meta filters on."""
    sid = await _resolve_session(session_id)
    tagnames, groupnames = await _name_maps()
    try:
        msgs, hints = await client().list_messages(sid, flow_id, filter)
    except grpc.aio.AioRpcError as e:
        if e.code() is grpc.StatusCode.INVALID_ARGUMENT:
            # A rejected filter is the one moment the caller is certain to re-read: hand
            # back the whole reference with the error rather than just the bad token.
            raise ValueError(f"{e.details()}\n\n{MSG_FILTER_SYNTAX}") from None
        raise
    total = len(msgs)
    out = []
    for m in msgs[offset:offset + limit]:
        size = m.payload.size if m.payload else 0
        item = {
            "id": m.id,
            "ts_unix_micros": m.ts_unix_micros,
            "sender": "client" if m.from_client else "server",  # what ~from matches
            "opcode": m.opcode,
            "size": size,
            **_annotations(m, tagnames, groupnames),
        }
        if m.metadata:
            # Whatever the custom decoder pulled out of this frame's header — a command
            # code, a sequence number, a protocol opcode. Opaque key/value pairs, like a
            # flow's source metadata: filter them with ~meta <key>=<regex>.
            item["fields"] = dict(m.metadata)
        if m.raw and m.raw.size:
            item["has_raw"] = True  # original undecoded bytes; fetch with get_message_body(raw=True)
        if m.payload and m.payload.WhichOneof("content") == "inline":
            data = m.payload.inline
            try:
                item["text"] = data.decode("utf-8")[:_PREVIEW_MAX]
            except UnicodeDecodeError:
                item["hex_preview"] = data[:64].hex()
        elif size:
            item["note"] = "large payload — fetch with get_message_body"
        out.append(item)
    resp = {"session_id": sid, "flow_id": flow_id, "total": total,
            "count": len(out), "messages": out}
    if hints:
        resp["hints"] = hints
    if not msgs and filter:
        # Nothing matched: say whether the flow had frames to begin with, and include the
        # syntax so a caller that guessed the dialect wrong can fix it in one step.
        all_msgs, _ = await client().list_messages(sid, flow_id)
        resp["flow_message_count"] = len(all_msgs)
        resp["filter_syntax"] = MSG_FILTER_SYNTAX
    return resp


@mcp.tool()
async def get_message_body(session_id: str, message_id: str,
                           as_hex: bool = False, byte_offset: int = 0,
                           raw: bool = False) -> dict:
    """Fetch one message's full payload by message `id` (from list_messages).
    Returns UTF-8 text when decodable, else base64; pass `as_hex=True` for a hex dump
    (byte inspection). Page large payloads with `byte_offset`.

    Pass `raw=True` to fetch the original *undecoded* bytes instead of the decoded
    payload — available when a custom decoder supplied per-message raw bytes (those
    messages have `has_raw` in list_messages)."""
    try:
        data = await client().get_message_body(await _resolve_session(session_id), message_id, raw=raw)
    except grpc.aio.AioRpcError as e:
        if e.code() == grpc.StatusCode.NOT_FOUND:
            return {"size": 0, "note": "no raw bytes" if raw else "no payload"}
        raise
    return _bytes_payload(data, as_hex=as_hex, start=byte_offset)


@mcp.tool()
async def get_flow_headers(session_id: str, flow_id: str) -> dict:
    """A flow's request and response headers and cookies, *without* bodies.

    Returns the request (method, url, protocol, headers in wire order, cookies) and the
    response (status, protocol, headers, Set-Cookies), each with body metadata only
    ({content_type, size}) — no body bytes. Fetch actual bytes with get_body.
    """
    f = await client().get_flow(await _resolve_session(session_id), flow_id)
    out = {
        "request": {
            "method": f.method or "GET",
            "url": flow_url(f),
            "protocol": f.protocol,
            "headers": _headers(f.request_headers),
            "cookies": [{"name": c.name, "value": c.value} for c in f.request_cookies],
            "body": _body_ref(f.request_body),
        },
        "response": {
            "status": f.status or None,
            "protocol": f.protocol,
            "headers": _headers(f.response_headers),
            "cookies": [_set_cookie(c) for c in f.response_cookies],
            "body": _body_ref(f.response_body),
        },
    }
    if f.has_messages:
        out["messages"] = {"message_count": f.message_count}
    return out


@mcp.tool()
async def get_client_hellos(session_id: str, flow_id: str) -> dict:
    """A flow's raw TLS ClientHello handshake message(s) as hex, in wire order.

    Each entry is one ClientHello (handshake header + body) exactly as captured —
    suitable for replay/fingerprinting. There is more than one entry only when the server
    sent a HelloRetryRequest (`tls_hrr`), which makes the client resend a ClientHello.
    `client_hellos` is empty for plaintext connections and pushed/proxy sources (which
    don't expose the raw handshake).
    """
    f = await client().get_flow(await _resolve_session(session_id), flow_id)
    return {
        "flow_id": f.id,
        "tls_hrr": f.tls_hrr,
        "client_hellos": [ch.hex() for ch in f.client_hellos],
    }


@mcp.tool()
async def sqlite_query(sql: str, session_id: str = "", params: list[str] | None = None,
                       limit: int = 200, timeout_seconds: int = 10) -> dict:
    """Run one read-only SQL statement against a session's SQLite bundle — the escape
    hatch for questions the other tools don't ask: aggregates, joins, distributions.

    Each session is its own `flows.sqlite`; `session_id` picks it (a prefix works) and an
    empty `session_id` queries the global catalog instead (`sessions`, `tags`, `groups`).
    Call `sqlite_schema` for the tables and columns — guessing them wastes a round trip.

    Reach for this when the question is "how many / which distinct / grouped by":

      SELECT authority, COUNT(*) n, SUM(status >= 400) errs FROM flows
        GROUP BY authority ORDER BY n DESC
      SELECT name, COUNT(*) FROM flow_headers WHERE response = 0 GROUP BY name
      SELECT status, COUNT(*) FROM flows GROUP BY status ORDER BY 2 DESC

    Prefer `search`/`filter_flows` for "which flows match" — they page by cursor, read
    every body (spilled ones too), return annotations, and merge in a live capture's
    newest flows, none of which this does.

    Two things this reads are the bundle *as written to disk*: a session still capturing
    is missing its unflushed tail (flows are persisted incrementally, so counts here run
    slightly behind `search` on an open session), and a body is only inline in `blobs`
    when it was small — `blobs.bytes` NULL means it spilled to a file, so fetch bodies
    with `get_body`, not from here. Bodies hang off `flows.req_body_ref`/`resp_body_ref`
    → `blobs.sha256`.

    Writes are refused by SQLite itself (the connection is opened read-only), so a DELETE
    or UPDATE errors rather than touching the capture. Put values in `params` bound to `?`
    placeholders rather than pasting them into the SQL — a text param compares correctly
    against a numeric column. At most `limit` rows come back (default 200, max 2000) with
    `truncated` when more matched; the query is abandoned after `timeout_seconds`.
    """
    sid = await _resolve_session(session_id) if session_id else ""
    try:
        res = await client().query_sql(sid, sql, params or [], limit=limit,
                                       timeout_millis=max(1, timeout_seconds) * 1000)
    except grpc.aio.AioRpcError as e:
        if e.code() is grpc.StatusCode.UNIMPLEMENTED:
            raise ValueError("this gateway is too old for sqlite_query — rebuild it "
                             "(`make build`)") from None
        # INVALID_ARGUMENT carries SQLite's own message (bad syntax, unknown column); it
        # names the token, so it is the whole answer to "why did that fail".
        raise ValueError(e.details()) from None
    out = {
        "session_id": sid or None,
        "database": "catalog" if not sid else "session bundle",
        "columns": list(res.columns),
        "row_count": len(res.rows_json),
        "truncated": res.truncated,
        "elapsed_ms": round(res.elapsed_micros / 1000, 1),
        "rows": [json.loads(r) for r in res.rows_json],
    }
    if sid and _READS_BLOB_BYTES.search(sql):
        out |= await _files_caveat(sid)
    return out


#: A statement that reads blob content. Loose on purpose — a false positive costs one
#: COUNT and a footnote, a false negative a silent wrong answer.
_READS_BLOB_BYTES = re.compile(r"\bbytes\b", re.I)


async def _files_caveat(sid: str) -> dict:
    """Bodies over the inline limit live in files with `blobs.bytes` NULL, so SQL over
    bytes cannot see them — and those are the large pages a content question is usually
    about. Best-effort: a diagnostic must never be why a query fails."""
    try:
        res = await client().query_sql(
            sid, "SELECT COUNT(*) AS n FROM blobs WHERE bytes IS NULL", [], limit=1)
        n = int(json.loads(res.rows_json[0])["n"]) if res.rows_json else 0
    except grpc.aio.AioRpcError:
        return {}
    if not n:
        return {}
    return {"bodies_stored_as_files": n,
            "bodies_stored_as_files_note":
                f"{n} blob(s) in this session are stored as files, with blobs.bytes NULL, "
                f"so this query cannot see their content — a miss on them is 'unknown', "
                f"not 'absent'. For content use search(response_body_contains=…) or "
                f"filter_flows with ~bs / !~bs, which read every body."}


@mcp.tool()
async def sqlite_schema(session_id: str = "") -> dict:
    """The tables, indexes and views `sqlite_query` can read, with their CREATE
    statements — so the columns are known rather than guessed. Empty `session_id` gives
    the catalog's schema; any session id gives a bundle's (they all share one)."""
    return await sqlite_query(
        "SELECT type, name, sql FROM sqlite_master WHERE sql IS NOT NULL "
        "ORDER BY type, name", session_id, limit=_LIMIT_MAX)


def main() -> None:
    # MCP_TRANSPORT: streamable-http (default), sse, or stdio. The HTTP transports bind
    # MCP_HOST:MCP_PORT (default 127.0.0.1:8765) and serve at /mcp; set stdio to speak
    # the protocol over stdin/stdout instead.
    # MCP_READONLY (default on): see READONLY for what MCP_READONLY=0 adds.
    transport = os.environ.get("MCP_TRANSPORT", "streamable-http")
    try:
        mcp.run(transport=transport)
    except KeyboardInterrupt:
        # Ctrl+C is how a server is stopped, not a crash. The shutdown itself is already
        # graceful — uvicorn handles the signal, drains connections and runs the ASGI
        # lifespan shutdown — and only then re-raises the signal it swallowed, so that
        # whoever embedded it sees the interrupt they asked for. Nothing was catching it
        # here, so a clean stop ended in a traceback and a nonzero exit.
        pass


if __name__ == "__main__":
    main()
