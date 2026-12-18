import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from trafficdeck_decoder_sdk import Decoder, MatchRules, Transport
from trafficdeck_decoders.discovery import Registry, safe_error


class Builtin(Decoder):
    name = "sample"
    transport = Transport.TCP
    match_rules = [MatchRules(host=["example.com"])]

    def new_session(self, conn):
        return None


LOCAL = '''from trafficdeck_decoder_sdk import Decoder, Transport, MatchRules
class Local(Decoder):
    name = {name!r}
    transport = Transport.TCP
    match_rules = [MatchRules(host=["example.com"])]
    marker = {marker!r}
    def new_session(self, conn): return None
DECODERS = [Local]
'''


def write_local(home, filename="decoder.py", name="sample", marker="old"):
    directory = home / "decoders"
    directory.mkdir(exist_ok=True)
    path = directory / filename
    path.write_text(LOCAL.format(name=name, marker=marker))
    return path


def ep(dist, name, value, cls):
    return SimpleNamespace(dist=SimpleNamespace(name=dist, files=[], read_text=lambda _: None),
                           name=name, value=value, load=lambda: cls)


class BuiltinWS(Builtin):
    transport = Transport.WS


@pytest.mark.parametrize("local_transport", list(Transport))
def test_discovery_shadows_only_exact_registration_across_all_scopes(tmp_path, caplog, local_transport):
    path = write_local(tmp_path)
    path.write_text(path.read_text().replace("transport = Transport.TCP", f"transport = Transport.{local_transport.name}"))
    eps = [ep("z-dist", "ws", __name__ + ":BuiltinWS", BuiltinWS),
           ep("a-dist", "tcp", __name__ + ":Builtin", Builtin)]
    with caplog.at_level("INFO"):
        registry = Registry(tmp_path, builtins=[BuiltinWS, Builtin], entry_points=lambda: eps)
    assert list(registry.decoders) == [("sample", Transport.TCP), ("sample", Transport.WS)]
    assert registry.decoders[("sample", local_transport)].source == f"local:{path}"
    other = Transport.WS if local_transport == Transport.TCP else Transport.TCP
    assert registry.decoders[("sample", other)].source.startswith("package:")
    assert "sample/TCP shadows" in caplog.text
    assert "sample/WS shadows" in caplog.text
    assert not registry.diagnostics


def test_reload_new_transport_adds_without_staling_existing_registration(tmp_path):
    registry = Registry(tmp_path, builtins=[Builtin], entry_points=lambda: [])
    old = registry.decoders[("sample", Transport.TCP)]
    path = write_local(tmp_path)
    path.write_text(path.read_text().replace("transport = Transport.TCP", "transport = Transport.WS"))
    assert registry.reload() == []
    ws = registry.decoders[("sample", Transport.WS)]
    assert registry.decoders[("sample", Transport.TCP)] is old
    path.unlink()
    assert registry.reload() == [("sample", Transport.WS)]
    assert registry.decoders[("sample", Transport.WS)] is ws
    assert registry.decoders[("sample", Transport.TCP)] is old


@pytest.mark.parametrize("transport", list(Transport))
def test_reload_shadow_only_stales_exact_registration(tmp_path, transport):
    registry = Registry(tmp_path, builtins=[BuiltinWS, Builtin], entry_points=lambda: [])
    old = registry.decoders.copy()
    path = write_local(tmp_path)
    path.write_text(path.read_text().replace("transport = Transport.TCP", f"transport = Transport.{transport.name}"))
    assert registry.reload() == [("sample", transport)]
    assert all(registry.decoders[key] is value for key, value in old.items())


def test_local_registration_override_leaves_other_transport_untouched(tmp_path):
    path = write_local(tmp_path, "a.py", marker="first")
    path.write_text(path.read_text().replace("DECODERS = [Local]", '''class WS(Local):
    transport = Transport.WS
DECODERS = [WS(), Local()]
'''))
    write_local(tmp_path, "z.py", marker="last")
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert list(registry.decoders) == [("sample", Transport.TCP), ("sample", Transport.WS)]
    assert registry.decoders[("sample", Transport.TCP)].decoder.marker == "last"
    assert registry.decoders[("sample", Transport.WS)].decoder.marker == "first"
    assert not registry.diagnostics


def test_validation_diagnostics_identify_transport_when_known(tmp_path):
    class BadTCP(Builtin):
        ws_frames = ("binary",)

    class BadWS(BuiltinWS):
        ws_frames = ("invalid",)

    class Legacy(Builtin):
        transport = None
        transports = (Transport.TCP, Transport.WS)

    registry = Registry(tmp_path, builtins=[BadTCP, BadWS, Legacy], entry_points=lambda: [])
    assert not registry.decoders
    assert [(d.name, d.transport) for d in registry.diagnostics] == [
        ("sample", Transport.TCP), ("sample", Transport.WS), ("sample", None)]
    assert "transport must be a Transport" in registry.diagnostics[-1].error


def test_discovery_order_shadow_and_bad_import(tmp_path, caplog):
    write_local(tmp_path)
    (tmp_path / "decoders" / "broken.py").write_text("raise ImportError('missing codec')")
    eps = [ep("z-dist", "z", __name__ + ":Builtin", Builtin), ep("a-dist", "a", __name__ + ":Builtin", Builtin)]
    with caplog.at_level("INFO"):
        registry = Registry(tmp_path, builtins=[Builtin], entry_points=lambda: eps)
    assert registry.decoders[("sample", Transport.TCP)].source.startswith("local:")
    assert "package:a-dist:a" in caplog.text
    assert "package:z-dist:z" in caplog.text
    assert "shadows" in caplog.text
    assert len(registry.diagnostics) == 1
    assert "missing codec" in registry.diagnostics[0].error
    assert "broken.py" in registry.diagnostics[0].source


def test_api_entrypoint_and_local_validation(tmp_path):
    class Wrong(Builtin):
        api_version = 7
    eps = [ep("bad", "wrong", __name__ + ":Builtin", Wrong),
           ep("bad", "instance", __name__ + ":Builtin", Builtin())]
    write_local(tmp_path)
    (tmp_path / "decoders" / "invalid.py").write_text("DECODERS = 'not a list'")
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: eps)
    assert set(registry.decoders) == {("sample", Transport.TCP)}
    assert len(registry.diagnostics) == 3
    assert any("api_version" in d.error for d in registry.diagnostics)
    assert any("class" in d.error for d in registry.diagnostics)


def test_reload_adds_new_sources_but_ignores_edits_until_restart(tmp_path):
    path = write_local(tmp_path)
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    old = registry.decoders[("sample", Transport.TCP)].decoder
    write_local(tmp_path, "new.py", "new")
    assert registry.reload() == []
    assert set(registry.decoders) == {("sample", Transport.TCP), ("new", Transport.TCP)}
    path.write_text(LOCAL.format(name="sample", marker="changed"))
    assert registry.reload() == []
    assert registry.decoders[("sample", Transport.TCP)].decoder is old
    path.unlink()
    assert ("sample", Transport.TCP) in registry.reload()
    assert registry.decoders[("sample", Transport.TCP)].decoder is old


def test_reload_caches_shadowed_and_empty_sources_but_retries_import_failures(tmp_path):
    counter = tmp_path / "imports"
    shadowed = write_local(tmp_path, "a.py")
    shadowed.write_text(
        f"from pathlib import Path\nwith Path({str(counter)!r}).open('a') as f: f.write('x')\n"
        + shadowed.read_text()
    )
    winner = write_local(tmp_path, "b.py")
    empty = winner.with_name("empty.py")
    empty.write_text("DECODERS = []")
    broken = winner.with_name("broken.py")
    broken.write_text("raise ImportError('missing dependency')")
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert registry.diagnostics
    assert registry.decoders[("sample", Transport.TCP)].source == f"local:{winner}"
    write_local(tmp_path, broken.name, "fixed")
    write_local(tmp_path, empty.name, "unexpected")
    assert registry.reload() == []
    assert registry.reload() == []
    assert not registry.diagnostics
    assert counter.read_text() == "x"
    assert set(registry.decoders) == {("sample", Transport.TCP), ("fixed", Transport.TCP)}


def test_reload_new_shadow_requires_restart(tmp_path):
    registry = Registry(tmp_path, builtins=[Builtin], entry_points=lambda: [])
    old = registry.decoders[("sample", Transport.TCP)]
    write_local(tmp_path)
    assert registry.reload() == [("sample", Transport.TCP)]
    assert registry.decoders[("sample", Transport.TCP)] is old


def test_entrypoint_package_helper_change_and_removal(tmp_path, monkeypatch):
    import importlib
    package = tmp_path / "fixture_decoder"
    package.mkdir()
    (package / "__init__.py").write_text(LOCAL.format(name="sample", marker="old"))
    helper = package / "helper.py"
    helper.write_text("VALUE = 1")
    monkeypatch.syspath_prepend(str(tmp_path))
    point = ep("fixture", "decoder", "fixture_decoder:Local", Builtin)
    point.load = lambda: importlib.import_module("fixture_decoder").Local
    points = [point]
    try:
        registry = Registry(tmp_path, builtins=[], entry_points=lambda: points)
        old = registry.decoders[("sample", Transport.TCP)].decoder
        helper.write_text("VALUE = 2")
        assert registry.reload() == []
        assert registry.decoders[("sample", Transport.TCP)].decoder is old
        points.clear()
        assert registry.reload() == [("sample", Transport.TCP)]
        assert registry.decoders[("sample", Transport.TCP)].decoder is old
    finally:
        sys.modules.pop("fixture_decoder", None)


def test_probe_json_and_import_failure_exit(tmp_path):
    import os
    env = dict(os.environ, TRAFFIC_DECK_HOME=str(tmp_path), TRAFFICDECK_VERSION="0.4.0+g1234567890ab")
    result = subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"], env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["version"] == "0.4.0+g1234567890ab"
    assert document["decoders"] == []
    path = write_local(tmp_path)
    result = subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"], env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["decoders"][0]["name"] == "sample"
    assert document["decoders"][0]["transport"] == 0
    assert "transports" not in document["decoders"][0]
    path.write_text("print('decoder noise')\nraise ImportError('missing codec')")
    result = subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"], env=env, text=True, capture_output=True)
    assert result.returncode == 1
    document = json.loads(result.stdout)
    assert document["diagnostics"] and document["status"] == "degraded"
    assert "decoder noise" not in result.stdout


@pytest.mark.parametrize("rule,error", [
    ("MatchRules(prefix=[Prefix(b'a', offset=65536)])", "prefix"),
    ("MatchRules(prefix=[Prefix(b'a' * 65537)])", "prefix"),
    ("MatchRules(peek_bytes=65537)", "peek_bytes"),
    ("MatchRules(ip_prefix=['1.2..'])", "ip_prefix"),
])
def test_probe_rejects_invalid_descriptor_without_emitting_decoder(tmp_path, monkeypatch, rule, error):
    monkeypatch.setenv("TRAFFIC_DECK_HOME", str(tmp_path))
    path = write_local(tmp_path)
    path.write_text("from trafficdeck_decoder_sdk import Prefix\n" +
                    LOCAL.format(name="sample", marker="invalid").replace(
                        'MatchRules(host=["example.com"])', rule))
    result = subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"],
                            text=True, capture_output=True, timeout=10)
    assert result.returncode == 1, result.stdout + result.stderr
    document = json.loads(result.stdout)
    assert document["status"] == "degraded"
    assert document["decoders"] == []
    assert len(document["diagnostics"]) == 1
    diagnostic = document["diagnostics"][0]
    assert diagnostic["source"] == f"local:{path}"
    assert error in diagnostic["error"]


def test_diagnostic_secret_redaction():
    message = safe_error(ValueError("https://user:pass@example.invalid/path token=secret password=hunter2"))
    assert "pass@" not in message and "secret" not in message and "hunter2" not in message


def test_safe_error_never_throws_and_sanitizes_surrogates():
    class BrokenStrError(Exception):
        def __str__(self):
            raise RuntimeError("boom in __str__")

    assert safe_error(BrokenStrError()) == "BrokenStrError: BrokenStrError"
    assert safe_error(ValueError("\n")) == "ValueError: "
    sanitized = safe_error(ValueError("bad \ud800 surrogate"))
    assert sanitized == "ValueError: bad ? surrogate"
    sanitized.encode("utf-8")

    class HostileStr(str):
        def splitlines(self, *args, **kwargs):
            raise RuntimeError("bad split")

        def encode(self, *args, **kwargs):
            raise RuntimeError("bad encode")

    class HostileStrError(Exception):
        def __str__(self):
            return HostileStr("first line\nsecond line")

    formatted = safe_error(HostileStrError())
    assert formatted == "HostileStrError: first line"
    assert type(formatted) is str

    class BrokenMeta(type):
        @property
        def __name__(cls):
            raise RuntimeError("bad __name__")

    class BrokenNameError(Exception, metaclass=BrokenMeta):
        pass

    assert safe_error(BrokenNameError("boom")) == "decoder error"

    import asyncio

    class CancelStrError(Exception):
        def __str__(self):
            raise asyncio.CancelledError("str cancelled")

    assert safe_error(CancelStrError()) == "CancelStrError: CancelStrError"

    class CancelMeta(type):
        @property
        def __name__(cls):
            raise asyncio.CancelledError("name cancelled")

    class CancelNameError(Exception, metaclass=CancelMeta):
        pass

    assert safe_error(CancelNameError("boom")) == "decoder error"


@pytest.mark.skipif(os.name != "posix", reason="surrogate-escaped raw byte filenames require POSIX")
def test_non_utf8_filename_does_not_break_discovery_or_reload(tmp_path):
    from traffic.v1 import decoder_pb2 as pb
    from trafficdeck_decoders.service import DecoderService

    write_local(tmp_path, "healthy.py", name="healthy")
    bad_path = os.path.join(os.fsencode(tmp_path / "decoders"), b"bad\xff.py")
    try:
        with open(bad_path, "wb") as handle:
            handle.write(b"raise RuntimeError('broken local file')\n")
    except OSError:
        pytest.skip("filesystem rejects non-UTF-8 filenames")

    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert ("healthy", Transport.TCP) in registry.decoders
    assert len(registry.diagnostics) == 1
    assert registry.diagnostics[0].error == "non-UTF-8 decoder path is not supported"
    assert "\\xff" in registry.diagnostics[0].source
    registry.diagnostics[0].source.encode("utf-8")

    extra_bad = os.path.join(os.fsencode(tmp_path / "decoders"), b"bad\xfe.py")
    with open(extra_bad, "wb") as handle:
        handle.write(b"VALUE = 1\n")
    assert registry.reload() == []
    assert ("healthy", Transport.TCP) in registry.decoders
    assert len({d.source for d in registry.diagnostics}) == 2
    assert any("\\xfe" in d.source for d in registry.diagnostics)

    listed = DecoderService(registry).ListDecoders(pb.DecoderEmpty(), None)
    assert listed.SerializeToString()
    assert [d.name for d in listed.decoders] == ["healthy"]


def test_cancelled_error_during_discovery_or_construction_becomes_diagnostic(tmp_path):
    write_local(tmp_path, "healthy.py", name="healthy")
    (tmp_path / "decoders" / "cancel_import.py").write_text(
        "import asyncio\nraise asyncio.CancelledError('import cancelled')\n",
        encoding="utf-8",
    )
    (tmp_path / "decoders" / "cancel_init.py").write_text(
        "import asyncio\n"
        "from trafficdeck_decoder_sdk import Decoder, MatchRules, Transport\n"
        "class CancelInitDecoder(Decoder):\n"
        "    name = 'cancelinit'\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=['example.com']),)\n"
        "    def __init__(self):\n"
        "        raise asyncio.CancelledError('init cancelled')\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "DECODERS = [CancelInitDecoder]\n",
        encoding="utf-8",
    )

    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert ("healthy", Transport.TCP) in registry.decoders
    assert ("cancelinit", Transport.TCP) not in registry.decoders
    assert any(
        d.source.endswith("cancel_import.py") and d.error == "CancelledError: import cancelled"
        for d in registry.diagnostics
    )
    assert any(
        d.source.endswith("cancel_init.py")
        and d.name == "cancelinit"
        and d.transport == Transport.TCP
        and d.error == "CancelledError: init cancelled"
        for d in registry.diagnostics
    )

    # Process-level termination exceptions must not be swallowed during discovery.
    (tmp_path / "decoders" / "sysexit_import.py").write_text(
        "raise SystemExit(2)\n",
        encoding="utf-8",
    )
    with pytest.raises(SystemExit):
        registry.reload()


def test_unhashable_and_flaky_name_decoders_do_not_abort_discovery(tmp_path):
    write_local(tmp_path, "healthy.py", name="healthy")
    (tmp_path / "decoders" / "unhashable_name.py").write_text(
        "from trafficdeck_decoder_sdk import Decoder, MatchRules, Transport\n"
        "class UnhashableStr(str):\n"
        "    __hash__ = None\n"
        "class BadHashStr(str):\n"
        "    def __hash__(self):\n"
        "        raise RuntimeError('hash boom')\n"
        "class UnhashableDecoder(Decoder):\n"
        "    name = UnhashableStr('unhashable')\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=['example.com']),)\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "class BadHashDecoder(Decoder):\n"
        "    name = BadHashStr('badhash')\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=['example.com']),)\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "class FlakyNameDecoder(Decoder):\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=['example.com']),)\n"
        "    @property\n"
        "    def name(self):\n"
        "        raise RuntimeError('name changed on read')\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "DECODERS = [UnhashableDecoder, BadHashDecoder, FlakyNameDecoder]\n",
        encoding="utf-8",
    )

    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert ("healthy", Transport.TCP) in registry.decoders
    assert ("unhashable", Transport.TCP) not in registry.decoders
    assert ("badhash", Transport.TCP) not in registry.decoders
    assert ("flaky", Transport.TCP) not in registry.decoders
    bad_diags = [d for d in registry.diagnostics if d.source.endswith("unhashable_name.py")]
    assert len(bad_diags) == 3
    assert any("name changed on read" in d.error for d in bad_diags)
    assert registry.reload() == []


def test_duplicate_registration_in_same_source_is_rejected_with_diagnostic(tmp_path):
    (tmp_path / "decoders").mkdir(parents=True, exist_ok=True)
    (tmp_path / "decoders" / "dup.py").write_text(
        "from trafficdeck_decoder_sdk import Decoder, MatchRules, Transport\n"
        "class FirstTCP(Decoder):\n"
        "    name = 'dup'\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=['first.example']),)\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "class SecondTCP(Decoder):\n"
        "    name = 'dup'\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=['second.example']),)\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "class SameNameWS(Decoder):\n"
        "    name = 'dup'\n"
        "    transport = Transport.WS\n"
        "    match_rules = (MatchRules(host=['ws.example']),)\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "DECODERS = [FirstTCP, SecondTCP, SameNameWS]\n",
        encoding="utf-8",
    )

    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert ("dup", Transport.TCP) in registry.decoders
    assert ("dup", Transport.WS) in registry.decoders
    assert registry.decoders[("dup", Transport.TCP)].decoder.match_rules[0].host == ("first.example",)
    assert any(
        d.source.endswith("dup.py")
        and d.name == "dup"
        and d.transport == Transport.TCP
        and "duplicate decoder registration dup/TCP" in d.error
        for d in registry.diagnostics
    )


def test_changing_identity_property_never_exposes_unvalidated_identity_or_breaks_listing(tmp_path):
    from traffic.v1 import decoder_pb2 as pb
    from trafficdeck_decoders.service import DecoderService

    write_local(tmp_path, "healthy.py", name="healthy")
    (tmp_path / "decoders" / "changing.py").write_text(
        "from trafficdeck_decoder_sdk import Decoder, MatchRules, Transport\n"
        "class ValidThenSurrogate(Decoder):\n"
        "    transport = Transport.TCP\n"
        "    def __init__(self):\n"
        "        self._reads = 0\n"
        "        self._rules = [MatchRules(host=['valid.example'])]\n"
        "    @property\n"
        "    def name(self):\n"
        "        self._reads += 1\n"
        "        return 'changing_ok' if self._reads == 1 else '\\ud800'\n"
        "    @property\n"
        "    def match_rules(self):\n"
        "        return self._rules\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "class SurrogateThenValid(Decoder):\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=['bad.example']),)\n"
        "    def __init__(self):\n"
        "        self._reads = 0\n"
        "    @property\n"
        "    def name(self):\n"
        "        self._reads += 1\n"
        "        return '\\ud800' if self._reads == 1 else 'should_not_register'\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "DECODERS = [ValidThenSurrogate, SurrogateThenValid]\n",
        encoding="utf-8",
    )

    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert ("healthy", Transport.TCP) in registry.decoders
    # ValidThenSurrogate caches the exact validated identity ('changing_ok') without rereading.
    assert ("changing_ok", Transport.TCP) in registry.decoders
    assert ("\ud800", Transport.TCP) not in registry.decoders
    # SurrogateThenValid failed validation on its single validated read and is rejected.
    assert ("should_not_register", Transport.TCP) not in registry.decoders
    assert any(
        d.source.endswith("changing.py") and "lowercase decoder id" in d.error
        for d in registry.diagnostics
    )

    registry.decoders[("changing_ok", Transport.TCP)].decoder._rules.clear()
    listed = DecoderService(registry).ListDecoders(pb.DecoderEmpty(), None)
    assert listed.SerializeToString()
    by_name = {d.name: d for d in listed.decoders}
    assert set(by_name) == {"healthy", "changing_ok"}
    assert list(by_name["changing_ok"].match[0].host) == ["valid.example"]


def test_overflowing_override_preserves_earlier_healthy_registration(tmp_path):
    from traffic.v1 import decoder_pb2 as pb
    from trafficdeck_decoders.discovery import LIST_ENVELOPE_RESERVE
    from trafficdeck_decoders.service import DecoderService

    base_path = write_local(tmp_path, "01_base.py", name="good")
    override_path = tmp_path / "decoders" / "02_override.py"
    override_path.write_text(
        "from trafficdeck_decoder_sdk import Decoder, MatchRules, Transport\n"
        "class LargeOverride(Decoder):\n"
        "    name = 'good'\n"
        "    transport = Transport.TCP\n"
        "    match_rules = (MatchRules(host=[f'h{i:04d}.override.example' for i in range(400)]),)\n"
        "    def new_session(self, conn):\n"
        "        raise NotImplementedError\n"
        "DECODERS = [LargeOverride]\n",
        encoding="utf-8",
    )

    # Budget fits the small base registration (~100 B) but rejects the large override (~10 KiB).
    budget = LIST_ENVELOPE_RESERVE + 1024
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [], max_list_bytes=budget)

    assert ("good", Transport.TCP) in registry.decoders
    admitted = registry.decoders[("good", Transport.TCP)]
    assert admitted.source == f"local:{base_path}"
    assert admitted.decoder.match_rules[0].host == ("example.com",)
    assert f"local:{override_path}" in registry._snapshots
    assert any(
        d.source == f"local:{override_path}"
        and d.name == "good"
        and d.transport == Transport.TCP
        and "aggregate RPC list size limit" in d.error
        for d in registry.diagnostics
    )

    listed = DecoderService(registry).ListDecoders(pb.DecoderEmpty(), None)
    assert len(listed.SerializeToString()) <= budget
    assert [(d.name, d.source) for d in listed.decoders] == [("good", f"local:{base_path}")]


def test_probe_reports_loaded_entry_point_packages_including_shadowed(tmp_path, capsys):
    from trafficdeck_decoders.host import probe
    from trafficdeck_decoders.service import DecoderService

    write_local(tmp_path, "override.py", name="sample")

    def boom():
        raise ImportError("missing helper")

    eps = [
        ep("Pkg_One.Dec", "tcp", __name__ + ":Builtin", Builtin),
        ep("Pkg.Two", "ws", __name__ + ":BuiltinWS", BuiltinWS),
        SimpleNamespace(
            dist=SimpleNamespace(name="Broken_Pkg", files=[], read_text=lambda _: None),
            name="bad",
            value="broken:Bad",
            load=boom,
        ),
    ]
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: eps)
    assert registry.loaded_packages == frozenset({"pkg-one-dec", "pkg-two"})
    assert registry.decoders[("sample", Transport.TCP)].source.startswith("local:")

    rc = probe(DecoderService(registry))
    assert rc == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["entry_point_packages"] == ["pkg-one-dec", "pkg-two"]
    assert any("Broken_Pkg" in d["source"] for d in doc["diagnostics"])


def test_probe_reports_installed_packages_normalized(tmp_path, capsys, monkeypatch):
    import importlib.metadata
    from trafficdeck_decoders.host import probe
    from trafficdeck_decoders.service import DecoderService

    fake_dists = [
        SimpleNamespace(metadata={"Name": "My_Decoder.Pkg"}),
        SimpleNamespace(metadata={"Name": "another-decoder"}),
        SimpleNamespace(metadata={}),
    ]
    monkeypatch.setattr(importlib.metadata, "distributions", lambda: fake_dists)

    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    assert probe(DecoderService(registry)) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["installed_packages"] == ["another-decoder", "my-decoder-pkg"]
