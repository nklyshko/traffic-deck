"""Unit tests for the MCP server's pure (non-RPC) logic: structured-search matching,
timeline rows, and body/payload serialization. Real protobuf Flow/Body messages are
built from the generated stubs, so these exercise the same objects the tools see."""

from __future__ import annotations

import json
import os

import grpc
import pytest
import traffic_mcp.server as S
from traffic.v1 import common_pb2 as cp
from traffic.v1 import control_pb2 as cp2
from traffic.v1 import viewer_pb2 as vp


def _flow(**kw):
    return cp.Flow(**kw)


# --- read-only mode -------------------------------------------------------

def test_env_flag_defaults_and_off_values(monkeypatch):
    monkeypatch.delenv("MCP_READONLY", raising=False)
    assert S._env_flag("MCP_READONLY", True) is True     # unset -> default
    assert S._env_flag("MCP_READONLY", False) is False
    for off in ("0", "false", "FALSE", "no", "off", "", "  Off "):
        monkeypatch.setenv("MCP_READONLY", off)
        assert S._env_flag("MCP_READONLY", True) is False
    for on in ("1", "true", "yes", "on"):
        monkeypatch.setenv("MCP_READONLY", on)
        assert S._env_flag("MCP_READONLY", False) is True


def test_write_tools_hidden_in_readonly_mode():
    # Read-only is the default, so the mutating tools are not registered while the
    # read-only inspection tools are. (Registration happens at import against S.READONLY.)
    import asyncio

    names = {t.name for t in asyncio.run(S.mcp.list_tools())}
    assert S.READONLY is True
    assert "list_sessions" in names and "get_flow" in names
    assert "list_decoders" in names
    assert "reload_decoders" not in names
    assert "rename_session" not in names
    assert "set_session_group" not in names
    # Capture control is behind the same gate: these start real processes on the
    # operator's machine (a browser, a packet capture), so a read-only server must not
    # even advertise them.
    for t in ("list_capture_sources", "describe_capture_source", "start_capture",
              "stop_capture"):
        assert t not in names


def test_capture_tools_appear_once_writes_are_enabled():
    # Registration happens at import, so the writable variant needs its own interpreter.
    # Worth the subprocess: "the agent cannot start a capture at all" is the failure this
    # whole surface exists to prevent.
    import json
    import subprocess
    import sys

    src = ("import asyncio, traffic_mcp.server as S;"
           "print(json.dumps(sorted(t.name for t in asyncio.run(S.mcp.list_tools()))))")
    out = subprocess.run([sys.executable, "-c", "import json;" + src],
                         capture_output=True, text=True, check=True,
                         env={**os.environ, "MCP_READONLY": "0"})
    names = set(json.loads(out.stdout))
    assert {"list_capture_sources", "describe_capture_source", "start_capture",
            "stop_capture", "rename_session", "list_decoders", "reload_decoders"} <= names


def test_decoder_tools_preserve_descriptors_diagnostics_and_version(monkeypatch):
    import asyncio
    from traffic.v1 import decoder_pb2 as dp

    result = dp.DecoderList(
        api_version=1, running=True, version="0.4.0+gaaa",
        status="configuration changed; sync required",
        decoders=[dp.DecoderDescriptor(name="xmpp", source="local:xmpp.py",
                    match=[dp.DecoderMatchRules(host=["example.test"], needs_rpc=True)]),
                  dp.DecoderDescriptor(name="xmpp", source="local:xmpp.py",
                    transport=dp.DECODER_TRANSPORT_WS,
                    match=[dp.DecoderMatchRules(host=["example.test"], path_prefix=["/chat"],
                                               combine=dp.DECODER_MATCH_MODE_ALL)],
                    ws_frames=["binary"])],
        diagnostics=[dp.DecoderDiagnostic(source="local:bad.py", error="import failed")])

    class Fake:
        async def list_decoders(self):
            return result

        async def reload_decoders(self, **kwargs):
            self.request = kwargs
            return result

    fake = Fake()
    monkeypatch.setattr(S, "client", lambda: fake)
    out = asyncio.run(S.list_decoders())
    assert out["version"] == "0.4.0+gaaa" and out["running"] is True
    assert "sync required" in out["status"]
    assert [d["name"] for d in out["decoders"]] == ["xmpp", "xmpp"]
    assert out["decoders"][0]["transport"] == "DECODER_TRANSPORT_TCP"
    assert out["decoders"][1]["transport"] == "DECODER_TRANSPORT_WS"
    assert "transports" not in out["decoders"][0]
    assert out["decoders"][0]["match"][0]["needs_rpc"] is True
    assert out["decoders"][0]["match"][0]["combine"] == "DECODER_MATCH_MODE_ANY"
    assert "transport" not in out["diagnostics"][0]
    assert out["decoders"][1]["match"][0]["combine"] == "DECODER_MATCH_MODE_ALL"
    assert out["diagnostics"][0]["error"] == "import failed"
    assert asyncio.run(S.reload_decoders(True, "0.4.0+gaaa", True)) == out
    assert fake.request == {"restart": True, "version": "0.4.0+gaaa", "activate": True}


def test_decoder_tool_does_not_hide_gateway_errors(monkeypatch):
    import asyncio

    class Fake:
        async def reload_decoders(self, **kwargs):
            raise RuntimeError("host unavailable")

    monkeypatch.setattr(S, "client", lambda: Fake())
    with pytest.raises(RuntimeError, match="host unavailable"):
        asyncio.run(S.reload_decoders())


# --- capture control ------------------------------------------------------

def _descriptor(*params):
    return cp2.SourceDescriptor(params=params, readiness=cp2.READINESS_READY)


def _duration_param():
    return cp2.Param(key="duration", label="Auto-stop after (seconds)",
                     type=cp2.PARAM_TYPE_INT)


class _CaptureClient:
    """Records what the tools send to the gateway, and answers as a source would."""

    def __init__(self, descriptor=None, session=None) -> None:
        self._descriptor = descriptor if descriptor is not None else _descriptor()
        self._session = session or cp.Session(id="sess-1")
        self.described: list[dict] = []
        self.started: list[tuple] = []
        self.stopped: list[str] = []

    async def list_capture_sources(self):
        return [cp2.CaptureSourceInfo(name="chrome", label="Chrome"),
                cp2.CaptureSourceInfo(name="android", label="Android", keep_warm=True)]

    async def describe_capture_source(self, source, params=None):
        self.described.append(dict(params or {}))
        return self._descriptor

    async def start_capture(self, source, label="", params=None):
        self.started.append((source, label, dict(params or {})))
        return self._session.id

    async def stop_capture(self, session_id):
        self.stopped.append(session_id)
        return self._session


def _wire(monkeypatch, fake):
    async def _resolve(sid):
        return "sess-1"

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    return fake


def test_list_capture_sources_reports_what_can_run(monkeypatch):
    import asyncio

    _wire(monkeypatch, _CaptureClient())
    assert asyncio.run(S.list_capture_sources()) == [
        {"name": "chrome", "label": "Chrome", "keep_warm": False},
        {"name": "android", "label": "Android", "keep_warm": True},
    ]


def test_describe_capture_source_flattens_the_form(monkeypatch):
    import asyncio

    desc = _descriptor(
        cp2.Param(key="profile_kind", label="Profile", type=cp2.PARAM_TYPE_CHOICE,
                  default="temp", required=True,
                  choices=[cp2.Choice(value="temp", label="A fresh temporary profile")]),
        cp2.Param(key="incognito", label="Incognito window", type=cp2.PARAM_TYPE_BOOL),
    )
    fake = _wire(monkeypatch, _CaptureClient(descriptor=desc))

    out = asyncio.run(S.describe_capture_source("chrome", {"chrome": "/bin/chrome"}))
    assert fake.described == [{"chrome": "/bin/chrome"}], "answers so far must be passed on"
    assert out == {
        "params": [
            {"key": "profile_kind", "label": "Profile", "type": "choice", "required": True,
             "default": "temp",
             "choices": [{"value": "temp", "label": "A fresh temporary profile"}]},
            # An unanswered bool has no default, and "" (off) must not read as a value.
            {"key": "incognito", "label": "Incognito window", "type": "bool",
             "required": False, "default": None},
        ],
        "provision_required": False,
        "message": None,
    }


def test_start_capture_auto_stops_by_default(monkeypatch):
    import asyncio

    fake = _wire(monkeypatch, _CaptureClient(descriptor=_descriptor(_duration_param())))

    out = asyncio.run(S.start_capture("chrome"))
    assert fake.started == [("chrome", "agent", {"duration": "300"})]
    assert out["session_id"] == "sess-1"
    assert out["auto_stop_seconds"] == 300
    assert out["params_sent"] == {"duration": "300"}
    assert "note" not in out, "there is an auto-stop; nothing to warn about"


def test_start_capture_does_not_claim_an_auto_stop_the_source_cannot_honour(monkeypatch):
    # A proxy source has no duration option. Setting the key anyway would be read by
    # nobody, and reporting an auto-stop that will never fire is worse than admitting
    # there is none — the caller has to know it owns the stop.
    import asyncio

    fake = _wire(monkeypatch, _CaptureClient(descriptor=_descriptor()))

    out = asyncio.run(S.start_capture("mitmproxy"))
    assert fake.started == [("mitmproxy", "agent", {})]
    assert out["auto_stop_seconds"] is None
    assert "stop_capture" in out["note"]


def test_start_capture_keeps_an_explicit_duration_without_describing(monkeypatch):
    import asyncio

    fake = _wire(monkeypatch, _CaptureClient(descriptor=_descriptor(_duration_param())))

    out = asyncio.run(S.start_capture("chrome", label="login", params={"duration": "20"}))
    assert fake.described == [], "the caller already decided; no need to ask the source"
    assert fake.started == [("chrome", "login", {"duration": "20"})]
    assert out["auto_stop_seconds"] == 20


def test_start_capture_zero_duration_opts_out(monkeypatch):
    import asyncio

    fake = _wire(monkeypatch, _CaptureClient(descriptor=_descriptor(_duration_param())))

    out = asyncio.run(S.start_capture("chrome", duration_seconds=0))
    assert fake.described == []
    assert fake.started == [("chrome", "agent", {})]
    assert out["auto_stop_seconds"] is None
    assert "note" in out


def test_stop_capture_returns_the_finished_session(monkeypatch):
    # The counts have to be final on return: the whole point of answering with the session
    # is that the caller learns what it recorded without a second round trip.
    import asyncio

    done = cp.Session(id="sess-1", label="agent", source="chrome",
                      status=cp.SESSION_STATUS_CLOSED, flow_count=42, pcap_bytes=1024)
    fake = _wire(monkeypatch, _CaptureClient(session=done))

    out = asyncio.run(S.stop_capture("sess"))
    assert fake.stopped == ["sess-1"], "a prefix is resolved before stopping"
    assert out["status"] == "closed"
    assert out["flow_count"] == 42
    assert out["pcap_bytes"] == 1024


# --- argument validation --------------------------------------------------

def test_unknown_tool_argument_is_rejected_not_ignored():
    # An invented parameter must not be dropped: `status_code=403` used to sail through as
    # an *unfiltered* search, so the caller got 200s back while believing they had asked
    # for 403s. It has to fail, and the failure has to name the real parameters.
    import asyncio

    with pytest.raises(Exception) as e:
        asyncio.run(S.mcp.call_tool("search", {"session_id": "abc", "status_code": 403}))
    msg = str(e.value)
    assert "status_code" in msg and "status_in" in msg

    # Every tool's published schema closes the door too, so a strict client catches it
    # before the call.
    tools = asyncio.run(S.mcp.list_tools())
    assert all(t.inputSchema.get("additionalProperties") is False for t in tools)


# --- shutdown -------------------------------------------------------------

def test_ctrl_c_exits_quietly(monkeypatch):
    # uvicorn re-raises the signal it handled once it has shut down gracefully, which
    # arrives here as a KeyboardInterrupt out of mcp.run(). A stop is not a crash: main()
    # returns normally (exit 0) instead of letting it reach the interpreter's traceback.
    def boom(**kw):
        raise KeyboardInterrupt

    monkeypatch.setattr(S.mcp, "run", boom)
    S.main()

    # Anything else still propagates — only the interrupt is expected.
    monkeypatch.setattr(S.mcp, "run", lambda **kw: (_ for _ in ()).throw(RuntimeError("bind failed")))
    with pytest.raises(RuntimeError):
        S.main()


# --- search criteria -----------------------------------------------------
# search hands its structured criteria to the gateway as one filter expression; these pin
# that translation, which is what decides what a search finds.

def test_search_criteria_become_one_gateway_filter():
    assert S._criteria_filter(domain="api.oneme.ru", method="post", content_type="json") == \
        r"~d api\.oneme\.ru ~m ^post$ ~t json"  # method exact, the rest substrings
    assert S._criteria_filter(status=200, has_response=True) == "~c ^200$ ~s"
    assert S._criteria_filter(has_response=False) == "~q"
    assert S._criteria_filter(status_set={403, 401}) == "~c ^(401|403)$"
    assert S._criteria_filter() == ""


def test_search_criteria_are_escaped_as_literal_substrings():
    # A space would split the expression into terms; regex metacharacters would match more.
    f = S._criteria_filter(url_contains="a b?c=1", response_body_contains="x.y(\t")
    assert f == r"~u a\x{20}b\?c=1 ~bs x\.y\(\x{9}"
    assert len(f.split()) == 4  # the gateway splits on whitespace: still two terms


def test_has_messages_is_matched_on_the_page_the_gateway_returns():
    msg_flow, plain = _flow(has_messages=True), _flow(has_messages=False)
    assert S._matches_post(msg_flow, has_messages=True) and not S._matches_post(plain, has_messages=True)
    assert S._matches_post(plain, has_messages=False) and not S._matches_post(msg_flow, has_messages=False)
    assert S._matches_post(msg_flow) and S._matches_post(plain)  # tri-state: None = either


# --- status sets ----------------------------------------------------------

def test_parse_status_set_codes_ranges_classes():
    assert S._parse_status_set("") is None
    assert S._parse_status_set("   ") is None
    assert S._parse_status_set("403") == {403}
    assert S._parse_status_set("401,403") == {401, 403}
    assert S._parse_status_set("401 403") == {401, 403}
    assert S._parse_status_set("4xx") == set(range(400, 500))
    assert S._parse_status_set("40x") == set(range(400, 410))
    assert S._parse_status_set("400-404") == {400, 401, 402, 403, 404}
    # Parts are unioned into one criterion.
    assert S._parse_status_set("4xx,500-503") == set(range(400, 500)) | {500, 501, 502, 503}


def test_parse_status_set_rejects_nonsense():
    for bad in ("4x", "xx", "40", "abc", "499-400", "4xxx"):
        try:
            S._parse_status_set(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} should not parse")


def test_a_status_set_becomes_one_anchored_alternation():
    # Anchored, so a set never matches a longer code and a response-less flow (status 0)
    # matches none of it.
    assert S._criteria_filter(status_set=S._parse_status_set("401,403")) == "~c ^(401|403)$"
    assert S._criteria_filter(status_set=S._parse_status_set("20x")) == \
        "~c ^(" + "|".join(str(c) for c in range(200, 210)) + ")$"


# --- time window ----------------------------------------------------------

def test_parse_time_epoch_scales_and_empty():
    assert S._parse_time("") is None
    secs = 1_774_000_000
    assert S._parse_time(str(secs)) == secs * 1_000_000
    assert S._parse_time(str(secs * 1_000)) == secs * 1_000_000
    assert S._parse_time(str(secs * 1_000_000)) == secs * 1_000_000


def test_parse_time_iso_clock_and_relative():
    from datetime import datetime, timezone

    # An offset-bearing ISO stamp is absolute.
    assert S._parse_time("2026-07-27T06:08:00Z") == int(
        datetime(2026, 7, 27, 6, 8, tzinfo=timezone.utc).timestamp() * 1_000_000)
    # A naive stamp is local time.
    assert S._parse_time("2026-07-27T06:08") == int(
        datetime(2026, 7, 27, 6, 8).astimezone().timestamp() * 1_000_000)
    # A bare clock time means today, local.
    today = datetime.now().replace(hour=6, minute=8, second=0, microsecond=0)
    assert S._parse_time("06:08") == int(today.astimezone().timestamp() * 1_000_000)
    # A relative offset counts back from now.
    import time as _t
    now = int(_t.time() * 1_000_000)
    assert abs(S._parse_time("-15m") - (now - 15 * 60 * 1_000_000)) < 2_000_000


def test_parse_time_rejects_garbage():
    for bad in ("yesterday", "2026-13-45", "6pm"):
        try:
            S._parse_time(bad)
        except ValueError:
            continue
        raise AssertionError(f"{bad!r} should not parse")


def test_search_hands_its_time_window_to_the_gateway(monkeypatch):
    # The window is applied by the gateway (since_micros/until_micros), inclusively there.
    seen = {}
    fake = _SearchClient({"s1": _seq(3, status=200)})
    real = fake.query_flows

    async def spy(*a, **kw):
        seen.update(since=kw.get("since_micros"), until=kw.get("until_micros"))
        return await real(*a, **kw)

    fake.query_flows = spy
    _run_search(monkeypatch, fake, since="1774000000", until="1774000060")
    assert seen == {"since": 1_774_000_000_000_000, "until": 1_774_000_060_000_000}


# --- match previews -------------------------------------------------------

def test_snippet_context_and_miss():
    hay = "x" * 100 + "Set-Cookie: spid=abc123; Path=/" + "y" * 100
    s = S._snippet(hay, "spid=")
    assert "spid=abc123" in s
    assert s.startswith("…") and s.endswith("…")   # both ends elided
    assert len(s) < len(hay)
    assert S._snippet(hay, "nope") is None
    # Whitespace is collapsed so a preview stays one line.
    assert S._snippet("a\n\n  b needle c", "needle") == "a b needle c"


def test_url_previews_only_for_matching_criteria():
    f = _flow(scheme="https", authority="api.oneme.ru", path="/v3/items", query="a=1")
    prev = S._url_previews(f, {"url_contains": "v3/items", "path_contains": "/v3"})
    assert prev == {"url": "https://api.oneme.ru/v3/items?a=1", "path": "/v3/items"}
    assert S._url_previews(f, {"url_contains": "", "path_contains": ""}) == {}


# --- timeline -------------------------------------------------------------

def test_timeline_row_relative_time():
    t0 = 1_000_000  # micros
    f = _flow(id="x", method="GET", authority="h", path="/p", query="q=1",
              status=200, content_type="text/html", protocol="HTTP/2",
              ts_unix_micros=1_500_000)
    row = S._timeline_row(3, f, t0)
    assert row["seq"] == 3
    assert row["t_ms"] == 500.0          # (1.5s - 1.0s) -> 500ms
    assert row["path"] == "/p?q=1"
    assert row["content_subtype"] == "html"


def test_timeline_row_unstamped_flow_has_null_time():
    f = _flow(id="ws", authority="h", has_messages=True, message_count=70,
              protocol="MAX", ts_unix_micros=0)
    row = S._timeline_row(0, f, 0)
    assert row["t_ms"] is None
    assert row["method"] == "MSG"        # falls back to message-stream marker
    assert row["has_messages"] is True and row["message_count"] == 70


# --- serialization helpers ------------------------------------------------

def test_short_type():
    assert S._short_type("application/json; charset=utf-8") == "json"
    assert S._short_type("text/html") == "html"
    assert S._short_type("") == ""


def test_body_ref_metadata_only():
    body = cp.Body(size=342, content_type="application/json", inline=b'{"a":1}')
    ref = S._body_ref(body)
    assert ref == {"content_type": "application/json", "size": 342}
    assert "inline" not in ref and "text" not in ref  # no body bytes
    assert S._body_ref(cp.Body(size=0)) is None


def test_body_metadata_reports_wire_content_encoding():
    """A body decoded from the wire says so, so the model can tell a readable body that
    arrived gzipped from one sent plain — and, when the gateway cannot decode an encoding,
    why the bytes look binary. A plain body carries no such key at all."""
    gz = cp.Body(size=42, content_type="text/html", inline=b"<html>hi</html>",
                 content_encoding="gzip")
    assert S._body_ref(gz)["content_encoding"] == "gzip"
    assert S._body_meta(gz)["content_encoding"] == "gzip"

    plain = cp.Body(size=5, content_type="text/plain", inline=b"plain")
    assert "content_encoding" not in S._body_ref(plain)
    assert "content_encoding" not in S._body_meta(plain)


def test_bytes_payload_text_and_binary():
    text = S._bytes_payload(b'{"success":true}')
    assert text["encoding"] == "utf-8" and text["text"] == '{"success":true}'
    assert text["truncated"] is False
    binary = S._bytes_payload(b"\xff\xfe\x00\x01")
    assert binary["encoding"] == "base64" and "base64" in binary


def test_bytes_payload_hex_and_offset():
    data = b"\x0a\x00\x01\x02\x03\x04\x05"
    h = S._bytes_payload(data, as_hex=True)
    assert h["encoding"] == "hex" and h["hex"] == "0a000102030405"
    assert h["size"] == 7 and h["byte_offset"] == 0 and h["returned"] == 7
    w = S._bytes_payload(data, as_hex=True, start=2)
    assert w["hex"] == "0102030405" and w["byte_offset"] == 2 and w["size"] == 7


# --- message annotations --------------------------------------------------

def test_annotations_shared_by_flows_and_messages():
    tagnames = {"t1": "auth"}
    groupnames = {"g1": "login"}
    # A message carries the same annotation fields as a flow (record_id-keyed store).
    m = cp.Message(id="m1", mark_color="red", favorite=True, tag_ids=["t1"], group_ids=["g1"])
    m.comments.append(cp.Comment(id="c1", record_id="m1", body="look"))
    a = S._annotations(m, tagnames, groupnames)
    assert a == {
        "favorite": True,
        "mark_color": "red",
        "tags": ["auth"],
        "groups": ["login"],
        "comments": ["look"],
    }
    # Same helper resolves a flow identically.
    f = _flow(id="f1", mark_color="blue", tag_ids=["t1"])
    assert S._annotations(f, tagnames, groupnames)["mark_color"] == "blue"
    assert S._annotations(f, tagnames, groupnames)["tags"] == ["auth"]


def test_list_messages_includes_annotations(monkeypatch):
    import asyncio

    m = cp.Message(id="m1", from_client=True, opcode="text", ts_unix_micros=5,
                     mark_color="red", tag_ids=["t1"])
    m.comments.append(cp.Comment(id="c1", record_id="m1", body="note"))
    m.payload.CopyFrom(cp.Body(size=2, inline=b"hi"))

    class FakeClient:
        def __init__(self):
            self.filters = []

        async def list_messages(self, sid, fid, filter_expr=""):
            self.filters.append(filter_expr)
            # The gateway owns the language; stand in for it with the one term the test
            # needs, and report a stray operator the way it does.
            msgs = [m] if filter_expr in ("", "~op text") else []
            return msgs, (["`&` is not an operator"] if "&" in filter_expr else [])

    fake = FakeClient()

    async def _resolve(sid):
        return sid

    async def _names():
        return {"t1": "auth"}, {}

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    monkeypatch.setattr(S, "_name_maps", _names)

    out = asyncio.run(S.list_messages("s", "f"))
    item = out["messages"][0]
    assert item["mark_color"] == "red"
    assert item["tags"] == ["auth"]
    assert item["comments"] == ["note"]
    assert item["sender"] == "client"  # who sent it: what the ~from filter matches

    # The filter reaches the gateway as typed, and narrows what comes back.
    out = asyncio.run(S.list_messages("s", "f", filter="~op text"))
    assert fake.filters[-1] == "~op text" and out["total"] == 1

    # A filter that matches nothing says whether the flow had frames at all, and hands
    # back the message dialect — the flow one would send the caller further astray.
    out = asyncio.run(S.list_messages("s", "f", filter="~op binary"))
    assert out["total"] == 0
    assert out["flow_message_count"] == 1
    assert "~op <re>" in out["filter_syntax"]


# --- ClientHello export ---------------------------------------------------

def test_flow_detail_notes_client_hellos_and_hrr():
    f = _flow(id="f1", tls_hrr=True)
    f.client_hellos.extend([b"\x01\x00\x00\x02\x03\x03", b"\x01\x00\x00\x01\x03"])
    d = S._flow_detail(f, {}, {})
    assert d["client_hello_count"] == 2
    assert d["tls_hrr"] is True

    # A plaintext flow carries neither key (kept lean).
    plain = S._flow_detail(_flow(id="f2"), {}, {})
    assert "client_hello_count" not in plain and "tls_hrr" not in plain


def test_get_client_hellos_tool(monkeypatch):
    import asyncio

    f = _flow(id="f1", tls_hrr=True)
    f.client_hellos.extend([b"\x01\x00\x00\x02\x03\x03", b"\x01\x00\x00\x01\x03"])

    class FakeClient:
        async def get_flow(self, sid, fid):
            assert (sid, fid) == ("s1", "f1")
            return f

    async def _resolve(sid):
        return "s1"

    monkeypatch.setattr(S, "client", lambda: FakeClient())
    monkeypatch.setattr(S, "_resolve_session", _resolve)

    out = asyncio.run(S.get_client_hellos("s1", "f1"))
    assert out == {
        "flow_id": "f1",
        "tls_hrr": True,
        "client_hellos": ["010000020303", "0100000103"],
    }


def test_get_client_hellos_empty_for_plaintext(monkeypatch):
    import asyncio

    class FakeClient:
        async def get_flow(self, sid, fid):
            return _flow(id="p")

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "client", lambda: FakeClient())
    monkeypatch.setattr(S, "_resolve_session", _resolve)

    out = asyncio.run(S.get_client_hellos("s", "p"))
    assert out == {"flow_id": "p", "tls_hrr": False, "client_hellos": []}


# --- body fetch -----------------------------------------------------------

def _rpc_error(code, details):
    import grpc
    return grpc.aio.AioRpcError(code, grpc.aio.Metadata(), grpc.aio.Metadata(), details=details)


def _with_body(monkeypatch, result):
    """Point the tools at a client whose get_body returns bytes — or raises."""
    class FakeClient:
        async def get_body(self, sid, fid, side):
            if isinstance(result, Exception):
                raise result
            return result

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "client", lambda: FakeClient())
    monkeypatch.setattr(S, "_resolve_session", _resolve)


def test_get_body_returns_the_whole_body(monkeypatch):
    import asyncio

    _with_body(monkeypatch, b'{"k":1}')
    whole = asyncio.run(S.get_body("s", "f"))
    assert whole["text"] == '{"k":1}' and whole["size"] == 7 and "note" not in whole


def test_get_body_error_mapping(monkeypatch):
    """A body-less flow reads as "no body"; a bundle the gateway refuses to read reports
    its reason rather than looking body-less; real faults propagate."""
    import asyncio

    import grpc

    _with_body(monkeypatch, _rpc_error(grpc.StatusCode.NOT_FOUND, "body not found"))
    assert asyncio.run(S.get_body("s", "f")) == {"size": 0, "note": "no body"}

    msg = "session bundle schema is outdated — re-import this session"
    _with_body(monkeypatch, _rpc_error(grpc.StatusCode.FAILED_PRECONDITION, msg))
    assert asyncio.run(S.get_body("s", "f")) == {"size": 0, "note": msg}

    _with_body(monkeypatch, _rpc_error(grpc.StatusCode.INTERNAL, "boom"))
    try:
        asyncio.run(S.get_body("s", "f"))
    except grpc.aio.AioRpcError:
        pass
    else:
        raise AssertionError("INTERNAL should propagate")


# --- search tool: paging + content search ---------------------------------

class _Sess:
    def __init__(self, sid, label):
        self.id, self.label = sid, label


class _SearchClient:
    """Serves flow summaries per session, plus details for the content-search fetches.
    `details` maps flow id -> a Flow with headers/bodies; `bodies` maps
    (flow_id, response) -> bytes for out-of-line bodies fetched via get_body."""

    def __init__(self, flows, details=None, bodies=None):
        self.flows, self.details, self.bodies = flows, details or {}, bodies or {}
        self.get_flow_calls, self.get_body_calls = [], []

    async def list_sessions(self):
        return [_Sess(sid, f"label-{sid}") for sid in self.flows]

    async def list_flows(self, sid):
        return list(self.flows[sid])

    async def query_flows(self, sid, filter_expr="", limit=100, after=None,
                          before=None, last=False, since_micros=0, until_micros=0,
                          include_hidden=False):
        """Stands in for the gateway's filtering and paging with the handful of terms
        these tests exercise, so filter_flows is driven the way the server drives it:
        cursors rather than offsets, and hints supplied by whoever owns the language."""
        import re as _re
        rows = sorted(self.flows[sid], key=lambda f: (f.ts_unix_micros, f.frame_number))
        if since_micros:
            rows = [f for f in rows if f.ts_unix_micros >= since_micros]
        if until_micros:
            rows = [f for f in rows if f.ts_unix_micros <= until_micros]

        def matches(f):
            toks = filter_expr.split()
            i = 0
            while i < len(toks):
                t = toks[i]
                if t in ("~h", "~hq", "~hs", "~b", "~bq", "~bs") and i + 1 < len(toks):
                    # Header and body terms are the gateway's job; the fake reads the same
                    # detail/body fixtures the old client-side search used.
                    det = self.details.get(f.id)
                    hays = []
                    if t in ("~h", "~hq") and det is not None:
                        hays.append("\n".join(f"{h.name}: {h.value}"
                                               for h in det.request_headers))
                    if t in ("~h", "~hs") and det is not None:
                        hays.append("\n".join(f"{h.name}: {h.value}"
                                               for h in det.response_headers))
                    if t in ("~b", "~bq"):
                        hays.append(self._body_text(f.id, "request"))
                    if t in ("~b", "~bs"):
                        hays.append(self._body_text(f.id, "response"))
                    if not any(_re.search(toks[i + 1], h or "", _re.I) for h in hays):
                        return False
                    i += 2
                elif t == "~s":
                    if not f.status:
                        return False
                    i += 1
                elif t == "~q":
                    if f.status:
                        return False
                    i += 1
                elif t in ("~m", "~d", "~c", "~u") and i + 1 < len(toks):
                    hay = {"~m": f.method, "~d": f.authority,
                           "~c": str(f.status or ""),
                           "~u": f"https://{f.authority}{f.path}"
                                 + (f"?{f.query}" if f.query else "")}[t]
                    if not _re.search(toks[i + 1], hay or "", _re.I):
                        return False
                    i += 2
                else:
                    url = (f"https://{f.authority}{f.path}"
                           + (f"?{f.query}" if f.query else ""))
                    if not _re.search(t, url, _re.I):
                        return False
                    i += 1
            return True

        toks = filter_expr.split()
        for i, t in enumerate(toks):
            if t in ("~m", "~d", "~c", "~u", "~t") and i + 1 >= len(toks):
                raise grpc.aio.AioRpcError(
                    grpc.StatusCode.INVALID_ARGUMENT, None, None,
                    details=f"{t} needs an argument")
        examined = len(rows)
        rows = [f for f in rows if matches(f)] if filter_expr else rows
        key = lambda f: (f.ts_unix_micros, f.frame_number)
        if after is not None:
            rows = [f for f in rows if key(f) > (after.ts_micros, after.frame_number)]
        # The gateway hides a flow it gives a hidden_reason unless asked, counting it
        # instead; fixtures set the reason as the gateway would.
        is_hidden = lambda f: bool(f.hidden_reason)
        hidden = 0 if include_hidden else sum(1 for f in rows if is_hidden(f))
        if not include_hidden:
            rows = [f for f in rows if not is_hidden(f)]
        matched = len(rows)
        window = rows[:limit]
        page = vp.FlowPage(flows=window, matched=matched, scanned=examined, hidden_matched=hidden)
        if len(rows) > limit:
            last_row = window[-1]
            page.next.ts_micros = last_row.ts_unix_micros
            page.next.frame_number = last_row.frame_number
        # The gateway computes these; the shapes the tests assert on are what matter.
        # Only *bare* tokens draw hints — the argument of `~c 200` is not a stray status.
        bare, toks2, k = [], filter_expr.split(), 0
        while k < len(toks2):
            t2 = toks2[k].lstrip("!")
            if t2 in ("~m", "~d", "~c", "~u", "~t"):
                k += 2
            elif t2 in ("~s", "~q", "~fav"):
                k += 1
            else:
                bare.append(t2)
                k += 1
        for tok in bare:
            if _re.fullmatch(r"\d{3}", tok):
                page.hints.append(f"a bare `{tok}` matches the URL, not the status — "
                                  f"use `~c {tok}`. (~s/~q take no argument.)")
        if "&" in bare:
            page.hints.append("`&` is not an operator — terms are ANDed automatically, "
                              "so it was matched as a regex against the URL. Just drop it.")
        for tok in filter_expr.split():
            if len(tok) > 1 and tok[0] == tok[-1] and tok[0] in "\'\"":
                page.hints.append(f"{tok} is quoted — arguments are not quote-parsed, so "
                                  f"the quotes match literally.")
        return page

    def _body_text(self, fid, side):
        """Body bytes as text, from the inline copy or the out-of-line fixture."""
        det = self.details.get(fid)
        if det is not None:
            body = det.response_body if side == "response" else det.request_body
            if body.inline:
                return body.inline.decode("utf-8", "replace")
        raw = self.bodies.get((fid, side))
        return raw.decode("utf-8", "replace") if raw else ""

    async def get_flow(self, sid, fid):
        self.get_flow_calls.append(fid)
        return self.details.get(fid, _flow(id=fid))

    async def get_body(self, sid, fid, side):
        self.get_body_calls.append((fid, side))
        return self.bodies.get((fid, side), b"")


def _run_search(monkeypatch, fake, **kw):
    import asyncio

    async def _names():
        return {}, {}

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_name_maps", _names)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    return asyncio.run(S.search(**kw))


def _seq(n, **kw):
    return [_flow(id=f"f{i}", authority="h", path=f"/{i}", scheme="https",
                  ts_unix_micros=(i + 1) * 1_000_000, **kw) for i in range(n)]


def test_search_pages_by_cursor(monkeypatch):
    """Paging is by cursor now: an offset over a growing session shifts rows under the
    caller, and computing one still meant fetching everything before it."""
    fake = _SearchClient({"s1": _seq(5, status=200)})

    first = _run_search(monkeypatch, fake, limit=2)
    # `total` is what has matched *so far*: search stops once it can fill the page rather
    # than walking the session for an exact count, and `complete` says looking stopped.
    assert first["count"] == 2 and first["total"] >= 2
    assert [f["id"] for f in first["flows"]] == ["f0", "f1"]
    assert first["next_cursor"]

    seen = [f["id"] for f in first["flows"]]
    cursor = first["next_cursor"]
    while cursor:
        page = _run_search(monkeypatch, fake, limit=2, cursor=cursor)
        seen += [f["id"] for f in page["flows"]]
        cursor = page.get("next_cursor")
    # The walk covers the session exactly once.
    assert seen == ["f0", "f1", "f2", "f3", "f4"]


def test_search_status_set_and_time_window(monkeypatch):
    flows = [_flow(id="a", authority="h", status=403, ts_unix_micros=1_000_000),
             _flow(id="b", authority="h", status=401, ts_unix_micros=2_000_000),
             _flow(id="c", authority="h", status=200, ts_unix_micros=3_000_000)]
    fake = _SearchClient({"s1": flows})

    out = _run_search(monkeypatch, fake, status_in="4xx")
    assert [f["id"] for f in out["flows"]] == ["a", "b"] and out["total"] == 2

    # ANDed with a time window (epoch micros bounds).
    out = _run_search(monkeypatch, fake, status_in="401,403", since="2", until="3")
    assert [f["id"] for f in out["flows"]] == ["b"]


def test_search_across_sessions_labels_each_hit(monkeypatch):
    fake = _SearchClient({"s1": [_flow(id="a", authority="h", status=200)],
                          "s2": [_flow(id="b", authority="h", status=200)]})
    out = _run_search(monkeypatch, fake)
    assert {(f["session_id"], f["session_label"]) for f in out["flows"]} == {
        ("s1", "label-s1"), ("s2", "label-s2")}


def _detail(fid, *, resp_headers=(), body=None, body_ref=False):
    f = _flow(id=fid)
    for name, value in resp_headers:
        f.response_headers.append(cp.Header(name=name, value=value))
    if body is not None:
        b = cp.Body(size=len(body), content_type="text/html")
        if body_ref:
            b.object_ref = "sha"        # stored out of line -> needs a get_body fetch
        else:
            b.inline = body
        f.response_body.CopyFrom(b)
    return f


def test_search_response_body_contains_returns_preview(monkeypatch):
    summaries = _seq(3, status=200)
    details = {
        "f0": _detail("f0", body=b"<html>nothing here</html>"),
        "f1": _detail("f1", body=b"<html>" + b"x" * 200 + b'{"__NUXT_DATA__":1}</html>'),
        "f2": _detail("f2", body=b"<html>also nothing</html>"),
    }
    fake = _SearchClient({"s1": summaries}, details)

    out = _run_search(monkeypatch, fake, response_body_contains="__NUXT_DATA__")
    assert [f["id"] for f in out["flows"]] == ["f1"]
    assert "__NUXT_DATA__" in out["flows"][0]["match_preview"]["response_body"]
    assert out["scanned"] == 3 and out["scan_limited"] is False and out["complete"] is True


def test_search_response_header_contains_skips_body_fetch(monkeypatch):
    summaries = _seq(2, status=403)
    details = {
        "f0": _detail("f0", resp_headers=[("server", "nginx")],
                      body=b"body", body_ref=True),
        "f1": _detail("f1", resp_headers=[("set-cookie", "spid=abc123; Path=/")],
                      body=b"body", body_ref=True),
    }
    fake = _SearchClient({"s1": summaries}, details)

    out = _run_search(monkeypatch, fake, response_header_contains="spid=")
    assert [f["id"] for f in out["flows"]] == ["f1"]
    assert out["flows"][0]["match_preview"]["response_header"] == "set-cookie: spid=abc123; Path=/"
    # Headers come with the flow detail — no body was pulled over the wire.
    assert fake.get_body_calls == []


def test_search_fetches_an_out_of_line_body_to_match_it(monkeypatch):
    fake = _SearchClient({"s1": _seq(1, status=200)},
                         {"f0": _detail("f0", body=b"placeholder", body_ref=True)},
                         {("f0", "response"): b"...servicepipe.tech/script.js..."})
    out = _run_search(monkeypatch, fake, response_body_contains="servicepipe.tech")
    assert [f["id"] for f in out["flows"]] == ["f0"]
    assert fake.get_body_calls == [("f0", "response")]


def test_search_preview_finds_a_match_deep_in_a_large_body(monkeypatch):
    """The gateway matches the whole body, so the preview must look there too: a page's
    marker past the first 128 KiB used to come back with no body preview at all."""
    body = b"x" * (200 * 1024) + b"autoplay_layer_movie_author_link" + b"y" * 100
    fake = _SearchClient({"s1": _seq(1, status=200)},
                         {"f0": _detail("f0", body=b"placeholder", body_ref=True)},
                         {("f0", "response"): body})
    out = _run_search(monkeypatch, fake, response_body_contains="author_link")
    prev = out["flows"][0]["match_preview"]
    assert "autoplay_layer_movie_author_link" in prev["response_body"]
    # Where it is, so get_body(byte_offset=…) can read around it without paging from 0.
    assert prev["response_body_byte_offset"] == 200 * 1024 + len("autoplay_layer_movie_")


def test_search_content_scan_is_bounded_by_max_scan(monkeypatch):
    """max_scan now bounds how much the search asks for, not how much it fetches itself:
    content matching happens in the gateway, so `scanned` is rows the gateway examined and
    the budget stops further pages being requested."""
    fake = _SearchClient({"s1": _seq(20, status=403)},
                         {f"f{i}": _detail(f"f{i}", body=b"no match") for i in range(20)})
    out = _run_search(monkeypatch, fake, response_body_contains="BanShadow", max_scan=8)
    # Nothing matched, and the search genuinely looked at the whole (small) session rather
    # than stopping early — so it must not claim it was truncated. Telling "found nothing"
    # apart from "stopped looking" is the point of reporting these at all.
    assert out["flows"] == []
    assert out["complete"] is True and out["scan_limited"] is False
    assert out["scanned"] >= len(fake.flows["s1"])


def test_search_stops_once_the_page_is_full(monkeypatch):
    """A search must not walk a whole session to fill a small page — it stops once it has
    the page and says the result is incomplete, so `total` reads as a floor."""
    fake = _SearchClient({"s1": _seq(40, status=200)},
                         {f"f{i}": _detail(f"f{i}", body=b"hit: BanShadow") for i in range(40)})
    out = _run_search(monkeypatch, fake, response_body_contains="banshadow", limit=2)
    assert [f["id"] for f in out["flows"]] == ["f0", "f1"]
    assert out["complete"] is False and out["next_cursor"]
    assert out["total"] < 40                      # stopped, rather than counting them all


def test_search_unreadable_flow_is_not_a_match_and_does_not_abort(monkeypatch):
    import grpc

    class Flaky(_SearchClient):
        async def get_flow(self, sid, fid):
            if fid == "f0":
                raise _rpc_error(grpc.StatusCode.NOT_FOUND, "flow not found")
            return await super().get_flow(sid, fid)

    fake = Flaky({"s1": _seq(2, status=200)},
                 {"f1": _detail("f1", body=b"BanShadow")})
    out = _run_search(monkeypatch, fake, response_body_contains="BanShadow")
    assert [f["id"] for f in out["flows"]] == ["f1"]


def test_search_limit_is_clamped(monkeypatch):
    fake = _SearchClient({"s1": _seq(3, status=200)})
    out = _run_search(monkeypatch, fake, limit=10_000)
    assert out["count"] == 3          # clamped to _LIMIT_MAX, still under it here
    assert _run_search(monkeypatch, fake, limit=0)["count"] == 1


def test_search_rejects_a_bad_status_spec(monkeypatch):
    fake = _SearchClient({"s1": _seq(1)})
    try:
        _run_search(monkeypatch, fake, status_in="4x")
    except ValueError as e:
        assert "status" in str(e)
    else:
        raise AssertionError("a bad status spec should raise")


def test_filter_flows_pages_and_reports_total(monkeypatch):
    import asyncio

    fake = _SearchClient({"s1": _seq(5, status=200)})

    async def _names():
        return {}, {}

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_name_maps", _names)
    monkeypatch.setattr(S, "_resolve_session", _resolve)

    out = asyncio.run(S.filter_flows("s1", "~c 200", limit=2))
    assert out["total"] == 5 and out["count"] == 2 and out["next_cursor"]
    assert [f["id"] for f in out["flows"]] == ["f0", "f1"]
    # Walk to the end by cursor rather than jumping to an offset — a live session grows
    # while it is read, so an offset would shift rows under the caller.
    page, cursor = out, out["next_cursor"]
    while cursor:
        page = asyncio.run(S.filter_flows("s1", "~c 200", limit=2, cursor=cursor))
        cursor = page.get("next_cursor")
    assert page["count"] == 1 and "next_cursor" not in page
    # A filter that matched carries no recovery payload.
    assert "filter_syntax" not in out and "hints" not in out


# --- grep_bodies ------------------------------------------------------------

def _pages(bodies: dict[str, bytes]):
    """Summaries as a stored session's page has them — with no body metadata at all, so
    nothing can be inferred from one — plus the bodies get_body serves."""
    flows = [_flow(id=fid, authority="ok.ru", path="/video/1", scheme="https", status=200,
                   ts_unix_micros=(i + 1) * 1_000_000) for i, fid in enumerate(bodies)]
    return _SearchClient({"s1": flows}, bodies={(k, "response"): v for k, v in bodies.items()})


def _run_grep(monkeypatch, fake, **kw):
    import asyncio

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    monkeypatch.setattr(S, "_body_search_caveat", lambda sid: asyncio.sleep(0, {}))
    return asyncio.run(S.grep_bodies(session_id="s1", **kw))


def test_grep_bodies_counts_every_flow_including_the_ones_without_a_hit(monkeypatch):
    """The question it exists for: which of these page loads lack the marker. A flow with
    no hit is part of the answer, not filtered away."""
    page = b"x" * 140_000 + b'<a class="autoplay_layer_movie_author_link" href="/eremin">'
    fake = _pages({"f0": page, "f1": b"<html>client-rendered</html>", "f2": page + page})
    out = _run_grep(monkeypatch, fake, pattern="author_link")

    by_id = {r["id"]: r for r in out["flows"]}
    assert [by_id[k]["count"] for k in ("f0", "f1", "f2")] == [1, 0, 2]
    assert out["with_hits"] == 2 and out["without_hits"] == ["f1"]
    hit = by_id["f0"]["hits"][0]
    # The byte_offset get_body takes, and the text around it.
    assert hit["byte_offset"] == page.index(b"author_link")
    assert "eremin" in hit["text"]
    assert by_id["f0"]["size"] == len(page)


def test_grep_bodies_caps_hits_but_not_the_count(monkeypatch):
    fake = _pages({"f0": b"ab " * 10})
    out = _run_grep(monkeypatch, fake, pattern="ab", max_hits=2, context=1)
    row = out["flows"][0]
    assert row["count"] == 10 and len(row["hits"]) == 2


def test_grep_bodies_fails_on_an_unreadable_body(monkeypatch):
    """A body file gone from a damaged session is not "no hit"; a flow with no body is."""
    fake = _pages({"f0": b"<html>author_link", "f1": b"", "f2": b"x"})

    async def get_body(sid, fid, side):
        if fid == "f1":
            raise grpc.aio.AioRpcError(grpc.StatusCode.NOT_FOUND, None, None, details="no")
        if fid == "f2":
            raise grpc.aio.AioRpcError(grpc.StatusCode.INTERNAL, None, None,
                                       details="get body: open blobs/ab12: no such file")
        return b"<html>author_link"

    fake.get_body = get_body
    with pytest.raises(ValueError, match="flow f2.*no such file"):
        _run_grep(monkeypatch, fake, pattern="author_link")

    del fake.bodies[("f2", "response")]
    fake.flows["s1"] = fake.flows["s1"][:2]
    out = _run_grep(monkeypatch, fake, pattern="author_link")
    assert out["without_hits"] == ["f1"]


def test_grep_bodies_rejects_a_bad_regex(monkeypatch):
    with pytest.raises(ValueError, match="pattern"):
        _run_grep(monkeypatch, _pages({"f0": b"x"}), pattern="(")


def test_save_body_writes_the_whole_body_to_a_fresh_file(monkeypatch):
    import asyncio
    import os

    body = b"<html>" + b"x" * (2 << 20) + b"</html>"
    fake = _pages({"f0": body})
    monkeypatch.setattr(S, "client", lambda: fake)

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "_resolve_session", _resolve)
    out = asyncio.run(S.save_body("s1", "f0"))
    try:
        with open(out["path"], "rb") as fh:
            assert fh.read() == body
        assert out["size"] == len(body)
        # Each call gets its own directory: nothing existing can be overwritten.
        again = asyncio.run(S.save_body("s1", "f0"))
        assert os.path.dirname(again["path"]) != os.path.dirname(out["path"])
    finally:
        for p in (out["path"], again["path"]):
            os.remove(p)
            os.rmdir(os.path.dirname(p))


def test_save_body_without_a_body_writes_nothing(monkeypatch):
    import asyncio

    class Fake:
        async def get_body(self, sid, fid, side):
            raise grpc.aio.AioRpcError(grpc.StatusCode.NOT_FOUND, None, None, details="x")

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "client", lambda: Fake())
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    assert asyncio.run(S.save_body("s1", "f0")) == {"size": 0, "note": "no body"}


# --- filter syntax diagnostics -------------------------------------------

def _run_filter_flows(monkeypatch, flows, expr):
    import asyncio

    fake = _SearchClient({"s1": flows})

    async def _names():
        return {}, {}

    async def _resolve(sid):
        return sid

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_name_maps", _names)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    return asyncio.run(S.filter_flows("s1", expr))


def test_filter_flows_empty_result_returns_the_syntax_reference(monkeypatch):
    out = _run_filter_flows(monkeypatch, _seq(5, status=200), "~d nosuchhost\\.example")
    assert out["total"] == 0
    assert out["session_flow_count"] == 5          # the session itself wasn't empty
    assert "no boolean operators" in " ".join(out["filter_syntax"].lower().split())
    assert out["hints"]                            # a nudge on how to narrow down


def test_filter_flows_empty_session_says_so_rather_than_blaming_the_filter(monkeypatch):
    out = _run_filter_flows(monkeypatch, [], "~c 200")
    assert out["session_flow_count"] == 0
    assert "no flows at all" in out["hints"][0]


def test_filter_flows_flags_ampersand_as_a_non_operator(monkeypatch):
    """The mistake that motivated this: `&` parses fine (as a URL regex), so without a
    hint the caller just sees an empty result and retries the same shape."""
    out = _run_filter_flows(monkeypatch, _seq(3, status=200), "~d h & ~s 200")
    joined = " ".join(out["hints"])
    assert "`&` is not an operator" in joined
    assert "~c 200" in joined                      # the bare 200 is called out too


def test_filter_flows_hints_fire_even_when_the_filter_matched(monkeypatch):
    """`&` degrades into a URL regex, so a query string containing "&" still matches —
    a silently wrong result, which is exactly when the hint matters most."""
    flows = [_flow(id="f0", authority="h", path="/p", query="a=1&b=2", scheme="https")]
    out = _run_filter_flows(monkeypatch, flows, "~d h & ~q")
    assert out["total"] == 1                       # matched, wrongly
    assert any("not an operator" in h for h in out["hints"])
    assert "filter_syntax" not in out              # only attached on an empty result


def test_filter_flows_flags_quoted_arguments(monkeypatch):
    out = _run_filter_flows(monkeypatch, _seq(3, status=200), "~d 'h'")
    assert any("quoted" in h for h in out["hints"])


def test_filter_flows_bad_expression_error_carries_the_syntax(monkeypatch):
    try:
        _run_filter_flows(monkeypatch, _seq(1, status=200), "~d")
    except ValueError as e:
        assert "~d needs an argument" in str(e)
        assert "Terms taking NO argument" in str(e)
    else:
        raise AssertionError("a term missing its argument should raise")


# --- compare_flows --------------------------------------------------------

def _hdr(name, value):
    return cp.Header(name=name, value=value)


def test_compare_flows_diff_and_identical():
    a = _flow(method="GET", scheme="https", authority="ex.com", path="/", status=200,
              ja4="t13d1516h2_abc_def", http2_fingerprint="1:65536|0|0|m,a,s,p",
              user_agent="UA/1",
              request_headers=[_hdr("user-agent", "UA/1"), _hdr("accept", "*/*")])
    b = _flow(method="GET", scheme="https", authority="ex.com", path="/", status=200,
              ja4="t13d1517h2_xyz_ghi", http2_fingerprint="1:65536|0|0|m,a,s,p",
              user_agent="UA/2",
              request_headers=[_hdr("accept", "*/*"), _hdr("user-agent", "UA/2")])

    d = S._compare_flows(a, b)
    assert d["params"]["ja4"]["equal"] is False
    assert d["params"]["http2_fingerprint"]["equal"] is True
    assert d["params"]["user_agent"]["equal"] is False
    # Header name order differs (ua/accept swapped).
    assert d["request_header_order"]["equal"] is False
    assert set(d["differences"]) == {"ja4", "user_agent", "request_header_order"}
    assert d["identical"] is False

    # A flow compared with itself is identical.
    same = S._compare_flows(a, a)
    assert same["identical"] is True and same["differences"] == []


# --- gateway_status -------------------------------------------------------

def _session(**kw):
    return cp.Session(**kw)


def test_gateway_status_totals_and_capturing(monkeypatch):
    import asyncio

    sessions = [_session(id="s1", label="a", status=3, flow_count=10, pcap_bytes=100),
                _session(id="s2", label="b", status=1, flow_count=3, keylog_bytes=7)]

    class Fake:
        async def list_sessions(self):
            return sessions

    monkeypatch.setattr(S, "client", Fake)
    monkeypatch.setenv("GATEWAY_ADDR", "1.2.3.4:7331")
    out = asyncio.run(S.gateway_status())
    assert out["reachable"] is True and out["gateway_addr"] == "1.2.3.4:7331"
    assert out["sessions"] == 2 and out["total_flows"] == 13
    assert out["total_pcap_bytes"] == 100 and out["total_keylog_bytes"] == 7
    assert out["sessions_by_status"] == {"closed": 1, "open": 1}
    # Only the still-capturing session is listed — it is the one that grows under a reader
    # and the one wait_for_flows can wait on.
    assert [c["id"] for c in out["capturing"]] == ["s2"]


def test_gateway_status_reports_an_unreachable_gateway(monkeypatch):
    """"Is it up" must be answered, not raised: an exception here reads to the caller as a
    broken tool rather than a stopped gateway."""
    import asyncio

    class Fake:
        async def list_sessions(self):
            raise grpc.aio.AioRpcError(grpc.StatusCode.UNAVAILABLE, None, None,
                                       details="failed to connect")

    monkeypatch.setattr(S, "client", Fake)
    out = asyncio.run(S.gateway_status())
    assert out["reachable"] is False
    assert "UNAVAILABLE" in out["error"] and "failed to connect" in out["error"]


# --- wait_for_flows -------------------------------------------------------

class _StreamCall:
    """Stands in for the StreamFlows call: yields queued events, then blocks like a real
    follow does (so a timeout is a timeout, not an exhausted iterator)."""

    def __init__(self, events):
        self._events = list(events)
        self.cancelled = False

    def __aiter__(self):
        return self

    async def __anext__(self):
        import asyncio
        if self._events:
            return self._events.pop(0)
        await asyncio.sleep(3600)

    def cancel(self):
        self.cancelled = True


def _added(fid, **kw):
    return vp.FlowEvent(flow_added=_flow(id=fid, authority="h", scheme="https", **kw))


def _session_ev(status):
    return vp.FlowEvent(session_event=vp.SessionEvent(session_id="s1", status=status))


def _run_wait(monkeypatch, events, *, status=1, **kw):
    import asyncio

    call = _StreamCall(events)

    class Fake:
        def stream_flows(self, sid, filter_expr="", follow=True, include_hidden=False):
            self.sid, self.filter = sid, filter_expr
            return call

    fake = Fake()

    async def _names():
        return {}, {}

    async def _resolve_row(sid):
        return _session(id="s1", status=status)

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_name_maps", _names)
    monkeypatch.setattr(S, "_resolve_session_row", _resolve_row)
    kw.setdefault("session_id", "s1")
    return asyncio.run(S.wait_for_flows(**kw)), fake, call


def test_wait_for_flows_returns_as_soon_as_the_count_arrives(monkeypatch):
    out, fake, call = _run_wait(
        monkeypatch, [_session_ev(1), _added("f1"), _added("f2"), _added("f3")], count=2)
    assert [f["id"] for f in out["flows"]] == ["f1", "f2"]
    assert out["count"] == 2 and out["timed_out"] is False
    # The named session is the one followed, and the stream is cancelled once the count is
    # in rather than left following.
    assert out["session_id"] == "s1" and fake.sid == "s1" and call.cancelled is True


def test_wait_for_flows_requires_a_session_id():
    """There is no "the current session" to fall back on: an omitted id has to be refused
    at the schema, not resolved to whichever session happens to be open."""
    import asyncio

    with pytest.raises(Exception) as e:
        asyncio.run(S.mcp.call_tool("wait_for_flows", {"count": 1}))
    assert "session_id" in str(e.value)


def test_wait_for_flows_does_not_wait_on_a_session_that_is_not_capturing(monkeypatch):
    """Only an open session has a live decode behind it. Subscribing to any other kind
    gets one terminal event back, so the timeout must not be spent finding that out."""
    # Closed: over, and what it recorded is readable.
    out, fake, _ = _run_wait(monkeypatch, [], status=3, timeout_seconds=300)
    assert out["status"] == "closed" and out["session_closed"] is True
    assert out["count"] == 0 and out["timed_out"] is False and out["waited_ms"] == 0
    assert "network_timeline" in out["note"]
    # The stream is never opened at all.
    assert not hasattr(fake, "sid")

    out, _, _ = _run_wait(monkeypatch, [], status=4, timeout_seconds=300)
    assert out["status"] == "error" and out["session_closed"] is True

    # Decoding is a *different* answer: a pcap import in flight is not a capture that
    # ended, so it must not be reported as closed — it becomes readable shortly.
    out, _, _ = _run_wait(monkeypatch, [], status=2, timeout_seconds=300)
    assert out["status"] == "decoding" and "session_closed" not in out
    assert "pcap import" in out["note"] and out["timed_out"] is False


def test_wait_for_flows_explains_an_empty_timeout(monkeypatch):
    # An open session with no live decode (upload-on-close, or live decode off) can only
    # be told from an idle one by waiting, so the reasons are named rather than left as a
    # bare "0 flows" that reads as "wait again".
    out, _, _ = _run_wait(monkeypatch, [_session_ev(1)], timeout_seconds=1)
    assert out["timed_out"] is True and out["count"] == 0
    assert "idle" in out["note"] and "live decode" in out["note"]


def test_wait_for_flows_times_out_with_what_arrived(monkeypatch):
    out, _, _ = _run_wait(monkeypatch, [_added("f1")], count=5, timeout_seconds=1)
    assert out["timed_out"] is True and [f["id"] for f in out["flows"]] == ["f1"]
    assert out["waited_ms"] >= 900


def test_wait_for_flows_stops_when_the_capture_ends(monkeypatch):
    # A terminal session event means nothing more is coming, so waiting out the timeout
    # would be a pure stall — and "timed out" would misreport why it returned empty.
    out, _, _ = _run_wait(monkeypatch, [_session_ev(1), _session_ev(3)],
                          count=1, timeout_seconds=30)
    assert out["session_closed"] is True and out["timed_out"] is False
    assert out["count"] == 0 and out["waited_ms"] < 5000


def test_wait_for_flows_flags_dropped_events(monkeypatch):
    # A repeated "subscription live" event is the gateway's resync marker: it had to drop
    # events, so the returned flows are not all of them and the caller must be told.
    out, _, _ = _run_wait(monkeypatch, [_session_ev(1), _session_ev(1), _added("f1")],
                          count=1)
    assert out["missed_events"] is True and "network_timeline" in out["note"]


def test_wait_for_flows_passes_the_filter_through(monkeypatch):
    out, fake, _ = _run_wait(monkeypatch, [_added("f1", status=200)], filter="~c 200")
    assert fake.filter == "~c 200" and out["count"] == 1


# --- sqlite_query ---------------------------------------------------------

def _run_sql(monkeypatch, resp, **kw):
    import asyncio

    class Fake:
        async def query_sql(self, sid, sql, params, limit=0, timeout_millis=0):
            self.call = (sid, sql, list(params), limit, timeout_millis)
            if isinstance(resp, Exception):
                raise resp
            return resp

    fake = Fake()

    async def _resolve(sid):
        return "session-full-id"

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    return asyncio.run(S.sqlite_query(**kw)), fake


def test_sqlite_query_decodes_rows_and_keeps_column_order(monkeypatch):
    resp = vp.QuerySQLResponse(
        columns=["authority", "n"],
        rows_json=['{"authority":"api.example.com","n":7}', '{"authority":"cdn","n":1}'],
        elapsed_micros=2500)
    out, fake = _run_sql(monkeypatch, resp, sql="SELECT authority, COUNT(*) n FROM flows",
                         session_id="sess", params=["x"], limit=50, timeout_seconds=3)
    # Columns carry the statement's order, which a JSON object does not.
    assert out["columns"] == ["authority", "n"]
    assert out["rows"][0] == {"authority": "api.example.com", "n": 7}
    assert out["row_count"] == 2 and out["truncated"] is False
    assert out["elapsed_ms"] == 2.5
    # A session id is resolved from its prefix; params and timeout reach the gateway.
    sid, _, params, limit, timeout_ms = fake.call
    assert sid == "session-full-id" and params == ["x"]
    assert limit == 50 and timeout_ms == 3000


def test_sqlite_query_without_a_session_id_reads_the_catalog(monkeypatch):
    resp = vp.QuerySQLResponse(columns=["id"], rows_json=['{"id":"s1"}'], truncated=True)
    out, fake = _run_sql(monkeypatch, resp, sql="SELECT id FROM sessions")
    assert fake.call[0] == "" and out["database"] == "catalog"
    assert out["session_id"] is None and out["truncated"] is True


def test_sqlite_query_surfaces_sqlites_own_error(monkeypatch):
    # SQLite names the offending token; flattening that into "query failed" would leave
    # the caller guessing at what to fix.
    err = grpc.aio.AioRpcError(grpc.StatusCode.INVALID_ARGUMENT, None, None,
                               details='no such column: authorityy')
    with pytest.raises(ValueError, match="no such column: authorityy"):
        _run_sql(monkeypatch, err, sql="SELECT authorityy FROM flows")


def test_sqlite_query_over_blob_bytes_names_the_bodies_it_cannot_see(monkeypatch):
    """A body over the inline limit is a file, and `blobs.bytes` is NULL for it — so a
    LIKE over bytes misses exactly the large pages. Zero rows must not read as "absent"."""
    import asyncio

    class Fake:
        def __init__(self):
            self.sqls = []

        async def query_sql(self, sid, sql, params, limit=0, timeout_millis=0):
            self.sqls.append(sql)
            if "bytes IS NULL" in sql:
                return vp.QuerySQLResponse(columns=["n"], rows_json=['{"n":46}'])
            return vp.QuerySQLResponse(columns=["id"], rows_json=[])

    async def _resolve(sid):
        return "s1"

    fake = Fake()
    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    out = asyncio.run(S.sqlite_query(
        "SELECT f.id FROM flows f JOIN blobs b ON b.sha256=f.resp_body_ref "
        "WHERE CAST(b.bytes AS TEXT) LIKE '%eremin%'", "s1"))
    assert out["rows"] == []
    assert out["bodies_stored_as_files"] == 46
    assert "search" in out["bodies_stored_as_files_note"]

    # A query that never touches blob bytes pays nothing for the check.
    fake.sqls.clear()
    out = asyncio.run(S.sqlite_query("SELECT authority FROM flows", "s1"))
    assert "bodies_stored_as_files" not in out and len(fake.sqls) == 1


def test_sqlite_schema_asks_sqlite_master(monkeypatch):
    import asyncio

    resp = vp.QuerySQLResponse(columns=["type", "name", "sql"],
                               rows_json=['{"type":"table","name":"flows","sql":"CREATE ..."}'])

    class Fake:
        async def query_sql(self, sid, sql, params, limit=0, timeout_millis=0):
            self.sql = sql
            return resp

    fake = Fake()
    monkeypatch.setattr(S, "client", lambda: fake)
    out = asyncio.run(S.sqlite_schema())
    assert "sqlite_master" in fake.sql
    assert out["rows"][0]["name"] == "flows"


# --- undecodable bodies ---------------------------------------------------

def test_body_term_is_recognised_in_a_filter():
    # Only the body terms trigger the caveat, and only as whole terms: ~bqx is not ~bq,
    # and ~d/~h read no body at all.
    for f in ("~bs needle", "~bq needle", "~b needle", "~c 200 ~bs x", "~bs"):
        assert S._BODY_TERM.search(f), f
    for f in ("", "~d ok\\.ru", "~hs gzip", "~bsx needle", "~meta b=1"):
        assert not S._BODY_TERM.search(f), f


def _sql_client(rows, recorder=None):
    class Fake:
        async def query_sql(self, sid, sql, params=None, limit=0, timeout_millis=0):
            if recorder is not None:
                recorder.append((sql, list(params or [])))
            return vp.QuerySQLResponse(columns=["enc", "n"],
                                       rows_json=[json.dumps(r) for r in rows])
    return Fake()


def test_unsearchable_bodies_counts_only_what_nothing_can_undo(monkeypatch):
    # The decodable encodings are excluded in SQL, so a gzip body — stored decoded, its
    # label kept as provenance — must not be reported as unsearchable.
    import asyncio

    calls: list = []
    monkeypatch.setattr(S, "client", lambda: _sql_client([{"enc": "gzip, br", "n": 3}], calls))

    out = asyncio.run(S._unsearchable_bodies("s1"))
    assert out == {"gzip, br": 3}
    sql, params = calls[0]
    assert params == list(S._DECODED_ENCODINGS)
    assert "NOT IN" in sql and "req_content_encoding" in sql and "resp_content_encoding" in sql


def test_body_search_caveat_says_a_miss_is_unknown(monkeypatch):
    import asyncio

    monkeypatch.setattr(S, "client", lambda: _sql_client(
        [{"enc": "gzip, br", "n": 2}, {"enc": "exi", "n": 1}]))

    out = asyncio.run(S._body_search_caveat("s1"))
    assert out["unsearchable_bodies"] == {"gzip, br": 2, "exi": 1}
    note = out["unsearchable_bodies_note"]
    assert "3 body" in note, "the total is what a caller acts on"
    # The distinction the whole feature exists for.
    assert "'unknown', not 'absent'" in note


def test_body_search_caveat_is_silent_when_everything_decoded(monkeypatch):
    import asyncio

    monkeypatch.setattr(S, "client", lambda: _sql_client([]))
    assert asyncio.run(S._body_search_caveat("s1")) == {}


def test_unsearchable_bodies_survives_a_gateway_without_sql(monkeypatch):
    # A diagnostic must never be the reason a search fails — an older gateway has no SQL.
    import asyncio

    class Fake:
        async def query_sql(self, *a, **kw):
            raise grpc.aio.AioRpcError(grpc.StatusCode.UNIMPLEMENTED, None, None, "nope", None)

    monkeypatch.setattr(S, "client", lambda: Fake())
    assert asyncio.run(S._unsearchable_bodies("s1")) == {}


# --- hidden by default ------------------------------------------------------

def _hidden_session():
    return [
        _flow(id="h1", method="GET", authority="api.example.com", path="/a", protocol="HTTP/2",
              status=200, ts_unix_micros=1, frame_number=1),
        _flow(id="d1", method="A", authority="api.example.com", protocol="DNS",
              ts_unix_micros=2, frame_number=2, hidden_reason="dns"),
        _flow(id="p1", authority="api.example.com", protocol="TCP", ts_unix_micros=3,
              frame_number=3, error="client rejected the TLS handshake (certificate pinned?)",
              metadata={"conn.outcome": "tls_rejected"}, hidden_reason="tls_rejected"),
    ]


def test_filter_flows_counts_what_it_hid_and_says_how_to_see_it(monkeypatch):
    out = _run_filter_flows(monkeypatch, _hidden_session(), "~d api")
    assert [f["id"] for f in out["flows"]] == ["h1"]
    assert out["hidden_matched"] == 2
    assert "include_hidden" in out["hidden_note"] and "pinning" in out["hidden_note"]


def test_an_empty_result_that_is_only_hidden_says_so_first(monkeypatch):
    flows = [f for f in _hidden_session() if f.id != "h1"]
    out = _run_filter_flows(monkeypatch, flows, "~d api")
    assert out["total"] == 0
    assert "include_hidden" in out["hints"][0]


def test_include_hidden_returns_them_with_their_outcome(monkeypatch):
    import asyncio
    _run_filter_flows(monkeypatch, _hidden_session(), "")  # installs the fakes
    out = asyncio.run(S.filter_flows("s1", "~d api", include_hidden=True))
    assert [f["id"] for f in out["flows"]] == ["h1", "d1", "p1"]
    assert "hidden_matched" not in out
    assert out["flows"][2]["undecoded_reason"] == "tls_rejected"
    assert [f["hidden_reason"] for f in out["flows"]] == [None, "dns", "tls_rejected"]


def test_a_flow_carries_all_its_source_metadata(monkeypatch):
    # Whether the hostname was sent or inferred has to reach an agent as it reaches the TUI.
    meta = {"hostname.source": "dns", "hostname.dns_candidates": "a.example,b.example",
            "tls.sni": "", "conn.outcome": "no_request"}
    f = _flow(id="m1", authority="quiet.example", protocol="TCP", metadata=meta)
    assert S._flow_summary(f, {}, {})["metadata"] == meta
    assert S._flow_detail(f, {}, {})["metadata"] == meta
    assert S._flow_summary(_flow(id="m2"), {}, {})["metadata"] is None


# --- undecoded connections (pcap sessions) -----------------------------------

def _undecoded_fixture():
    return [
        vp.UndecodedConnection(connection_id="7", transport="tcp", client="10.0.0.1:40001",
                               server="155.212.204.68:443", sni="api.oneme.ru", ja4="t13d_app",
                               reason="no_key", bytes_up=4000, bytes_down=90000,
                               first_ts_micros=1_000_000, last_ts_micros=3_500_000),
        vp.UndecodedConnection(connection_id="9", transport="tcp", client="10.0.0.1:40002",
                               server="155.212.204.68:443", sni="api.oneme.ru", reason="handshake_incomplete",
                               bytes_up=500, first_ts_micros=4_000_000, last_ts_micros=4_100_000),
        vp.UndecodedConnection(connection_id="udp:0", transport="udp", client="10.0.0.1:50000",
                               server="10.0.0.3:3478", reason="udp", bytes_up=20, bytes_down=10,
                               first_ts_micros=5_000_000, last_ts_micros=5_000_100),
    ]


class _UndecodedClient:
    def __init__(self):
        self.reads = []

    async def list_undecoded(self, sid, reason="", host="", limit=100, offset=0):
        conns = [c for c in _undecoded_fixture() if not reason or c.reason == reason]
        resp = vp.UndecodedList(total=len(conns), indexed=True,
                                connections=conns[offset:offset + limit])
        for c in _undecoded_fixture():
            resp.by_reason[c.reason] += 1
        return resp

    async def get_connection_bytes(self, sid, connection_id, sender, byte_offset=0, limit=0):
        self.reads.append((connection_id, sender, byte_offset))
        data = b"\x16\x03\x01" + b"x" * 97
        return vp.ConnectionBytes(data=data[byte_offset:], byte_offset=byte_offset, total=len(data),
                                  tls=['ClientHello: sni="api.oneme.ru" version=TLS1.3'])

    async def query_flows(self, sid, filter_expr="", limit=100, **kw):
        return vp.FlowPage(matched=12)


def _undecoded_tools(monkeypatch):
    fake = _UndecodedClient()

    async def _resolve(sid):
        return sid

    async def _row(sid):
        return cp.Session(id=sid, label="chrome", metadata={"undecoded.no_key": "1",
                                                              "undecoded.udp": "1",
                                                              "undecoded.unparsed": "0"})

    monkeypatch.setattr(S, "client", lambda: fake)
    monkeypatch.setattr(S, "_resolve_session", _resolve)
    monkeypatch.setattr(S, "_resolve_session_row", _row)
    return fake


def test_list_undecoded_connections_rows_and_paging(monkeypatch):
    import asyncio
    _undecoded_tools(monkeypatch)
    out = asyncio.run(S.list_undecoded_connections("s1", limit=2))
    assert out["indexed"] and out["total"] == 3 and out["next_offset"] == 2
    row = out["connections"][0]
    assert (row["connection_id"], row["reason"], row["sni"], row["ja4"]) == ("7", "no_key", "api.oneme.ru", "t13d_app")
    assert row["duration_ms"] == 2500.0
    assert out["by_reason"] == {"no_key": 1, "handshake_incomplete": 1, "udp": 1}
    assert "pinned" in out["note"]


def test_get_connection_bytes_pages_and_carries_the_handshake(monkeypatch):
    import asyncio
    fake = _undecoded_tools(monkeypatch)
    out = asyncio.run(S.get_connection_bytes("s1", "7", sender="client", byte_offset=3, as_hex=True))
    assert fake.reads == [("7", "client", 3)]
    assert out["size"] == 100 and out["byte_offset"] == 3 and out["hex"] == ("78" * 97)
    assert out["tls"] and "api.oneme.ru" in out["tls"][0]
    assert out["sender"] == "client" and out["connection_id"] == "7"


def test_session_overview_names_what_went_undecoded(monkeypatch):
    import asyncio
    _undecoded_tools(monkeypatch)
    out = asyncio.run(S.session_overview("s1"))
    assert out["flows"] == 12
    assert "undecoded" not in out["session"]  # counted from the index, below, not stored
    und = out["undecoded"]
    assert und["total"] == 3
    top = und["top_hosts"][0]
    assert top == {"host": "api.oneme.ru", "connections": 2, "bytes": 94500,
                   "reasons": ["handshake_incomplete", "no_key"]}


# --- the published tool surface ------------------------------------------------------

def test_body_side_and_sender_are_named_choices_in_the_schema():
    import asyncio

    tools = {t.name: t for t in asyncio.run(S.mcp.list_tools())}
    for name in ("get_body", "save_body", "grep_bodies"):
        props = tools[name].inputSchema["properties"]
        assert props["side"]["enum"] == ["request", "response"]
        assert props["side"]["default"] == "response"
    conn = tools["get_connection_bytes"].inputSchema["properties"]
    assert conn["sender"]["enum"] == ["client", "server"]
    assert {"connection_id", "byte_offset"} <= conn.keys()


def test_an_unknown_parameter_or_a_bad_side_is_refused():
    import asyncio

    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="unknown parameter.*response.*side"):
        asyncio.run(S.mcp.call_tool("get_body", {"session_id": "s", "flow_id": "f",
                                                 "response": False}))
    with pytest.raises(ToolError, match="side"):
        asyncio.run(S.mcp.call_tool("get_body", {"session_id": "s", "flow_id": "f",
                                                 "side": "body"}))
