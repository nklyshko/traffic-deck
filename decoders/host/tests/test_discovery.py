import asyncio
import json
import os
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
'''


def ep(dist, name, value, cls):
    return SimpleNamespace(dist=SimpleNamespace(name=dist, files=[], read_text=lambda _: None),
                           name=name, value=value, load=lambda: cls)


class BuiltinWS(Builtin):
    transport = Transport.WS


def test_reload_adds_new_transport_and_retries_failed_imports():
    points = []
    registry = Registry(builtins=[Builtin], entry_points=lambda: points)
    original = registry.decoders[("sample", Transport.TCP)]
    point = ep("fixture", "ws", "fixture:WS", BuiltinWS)
    points.append(point)

    def broken():
        raise ImportError("missing codec")

    point.load = broken
    assert registry.reload() == []
    assert "missing codec" in registry.diagnostics[0].error
    point.load = lambda: BuiltinWS
    assert registry.reload() == []
    assert not registry.diagnostics
    assert registry.decoders[("sample", Transport.TCP)] is original
    assert ("sample", Transport.WS) in registry.decoders


def test_validation_diagnostics_identify_transport_when_known():
    class BadTCP(Builtin):
        ws_frames = ("binary",)

    class BadWS(BuiltinWS):
        ws_frames = ("invalid",)

    class Legacy(Builtin):
        transport = None
        transports = (Transport.TCP, Transport.WS)

    registry = Registry(builtins=[BadTCP, BadWS, Legacy], entry_points=lambda: [])
    assert not registry.decoders
    assert [(d.name, d.transport) for d in registry.diagnostics] == [
        ("sample", Transport.TCP), ("sample", Transport.WS), ("sample", None)]
    assert "transport must be a Transport" in registry.diagnostics[-1].error


def test_api_entrypoint_validation():
    class Wrong(Builtin):
        api_version = 7
    eps = [ep("bad", "wrong", __name__ + ":Builtin", Wrong),
           ep("bad", "instance", __name__ + ":Builtin", Builtin())]
    registry = Registry(builtins=[], entry_points=lambda: eps)
    assert not registry.decoders
    assert len(registry.diagnostics) == 2
    assert any("api_version" in d.error for d in registry.diagnostics)
    assert any("class" in d.error for d in registry.diagnostics)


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
        registry = Registry(builtins=[], entry_points=lambda: points)
        old = registry.decoders[("sample", Transport.TCP)].decoder
        helper.write_text("VALUE = 2")
        assert registry.reload() == []
        assert registry.decoders[("sample", Transport.TCP)].decoder is old
        points.clear()
        assert registry.reload() == [("sample", Transport.TCP)]
        assert registry.decoders[("sample", Transport.TCP)].decoder is old
    finally:
        sys.modules.pop("fixture_decoder", None)


def install_fixture(tmp_path):
    metadata = tmp_path / "fixture_pkg-1.0.dist-info"
    metadata.mkdir()
    (metadata / "METADATA").write_text("Name: Fixture_Pkg\nVersion: 1.0\n")
    (metadata / "entry_points.txt").write_text("[trafficdeck.decoders]\nlabel = fixture_decoder:Local\n")
    path = tmp_path / "fixture_decoder.py"
    path.write_text(LOCAL.format(name="sample", marker="old"))
    return path


def run_probe(tmp_path):
    env = dict(os.environ, TRAFFIC_DECK_HOME=str(tmp_path), TRAFFICDECK_VERSION="0.4.0+g1234567890ab")
    return subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"],
                          env=env, cwd=tmp_path, text=True, capture_output=True, timeout=10)


def test_probe_ignores_legacy_files_and_reports_only_successful_packages(tmp_path):
    legacy = tmp_path / "decoders"
    legacy.mkdir()
    (legacy / "broken.py").write_text("raise ImportError('never import')")
    result = run_probe(tmp_path)
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["version"] == "0.4.0+g1234567890ab"
    assert document["decoders"] == []
    assert document["decoder_names"] == []
    path = install_fixture(tmp_path)
    result = run_probe(tmp_path)
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["decoders"][0]["name"] == "sample"
    assert document["decoders"][0]["transport"] == 0
    assert "transports" not in document["decoders"][0]
    assert document["decoder_names"] == ["sample"]
    assert document["entry_point_packages"] == ["fixture-pkg"]
    path.write_text("print('decoder noise')\nraise ImportError('missing codec')")
    result = run_probe(tmp_path)
    assert result.returncode == 1
    document = json.loads(result.stdout)
    assert document["diagnostics"] and document["status"] == "degraded"
    assert "decoder noise" not in result.stdout
    assert document["entry_point_packages"] == document["decoder_names"] == []


@pytest.mark.parametrize("rule,error", [
    ("MatchRules(prefix=[Prefix(b'a', offset=65536)])", "prefix"),
    ("MatchRules(prefix=[Prefix(b'a' * 65537)])", "prefix"),
    ("MatchRules(peek_bytes=65537)", "peek_bytes"),
    ("MatchRules(ip_prefix=['1.2..'])", "ip_prefix"),
])
def test_probe_rejects_invalid_descriptor_without_emitting_decoder(tmp_path, rule, error):
    path = install_fixture(tmp_path)
    path.write_text("from trafficdeck_decoder_sdk import Prefix\n" +
                    LOCAL.format(name="sample", marker="invalid").replace(
                        'MatchRules(host=["example.com"])', rule))
    result = run_probe(tmp_path)
    assert result.returncode == 1, result.stdout + result.stderr
    document = json.loads(result.stdout)
    assert document["status"] == "degraded"
    assert document["decoders"] == []
    assert len(document["diagnostics"]) == 1
    diagnostic = document["diagnostics"][0]
    assert diagnostic["source"] == "package:Fixture_Pkg:label=fixture_decoder:Local"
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


def test_cancelled_error_is_isolated_but_system_exit_propagates():
    class CancelInit(Builtin):
        def __init__(self):
            raise asyncio.CancelledError("init cancelled")

    def cancel():
        raise asyncio.CancelledError("import cancelled")

    point = ep("fixture", "cancel", "fixture:Cancel", Builtin)
    point.load = cancel
    registry = Registry(builtins=[Builtin, CancelInit], entry_points=lambda: [point])
    assert ("sample", Transport.TCP) in registry.decoders
    assert [d.error for d in registry.diagnostics] == [
        "CancelledError: init cancelled", "CancelledError: import cancelled"]

    def exit_host():
        raise SystemExit(2)

    point.load = exit_host
    with pytest.raises(SystemExit):
        registry.reload()


def test_unhashable_and_flaky_name_decoders_do_not_abort_discovery():
    class UnhashableStr(str):
        __hash__ = None

    class BadHashStr(str):
        def __hash__(self):
            raise RuntimeError("hash boom")

    class Unhashable(Builtin):
        name = UnhashableStr("unhashable")

    class BadHash(Builtin):
        name = BadHashStr("badhash")

    class Flaky(Builtin):
        @property
        def name(self):
            raise RuntimeError("name changed on read")

    registry = Registry(builtins=[Builtin, Unhashable, BadHash, Flaky], entry_points=lambda: [])
    assert list(registry.decoders) == [("sample", Transport.TCP)]
    assert len(registry.diagnostics) == 3
    assert any("name changed on read" in d.error for d in registry.diagnostics)
    assert registry.reload() == []


def test_changing_identity_property_never_exposes_unvalidated_identity_or_breaks_listing():
    from traffic.v1 import decoder_pb2 as pb
    from trafficdeck_decoders.service import DecoderService

    class ValidThenSurrogate(Builtin):
        def __init__(self):
            self._reads = 0
            self._rules = [MatchRules(host=["valid.example"])]

        @property
        def name(self):
            self._reads += 1
            return "changing_ok" if self._reads == 1 else "\ud800"

        @property
        def match_rules(self):
            return self._rules

    class SurrogateThenValid(ValidThenSurrogate):
        @property
        def name(self):
            self._reads += 1
            return "\ud800" if self._reads == 1 else "should_not_register"

    registry = Registry(builtins=[Builtin, ValidThenSurrogate, SurrogateThenValid], entry_points=lambda: [])
    # ValidThenSurrogate caches the exact validated identity ('changing_ok') without rereading.
    assert ("changing_ok", Transport.TCP) in registry.decoders
    assert ("\ud800", Transport.TCP) not in registry.decoders
    # SurrogateThenValid failed validation on its single validated read and is rejected.
    assert ("should_not_register", Transport.TCP) not in registry.decoders
    assert any(
        "lowercase decoder id" in d.error
        for d in registry.diagnostics
    )

    registry.decoders[("changing_ok", Transport.TCP)].decoder._rules.clear()
    listed = DecoderService(registry).ListDecoders(pb.DecoderEmpty(), None)
    assert listed.SerializeToString()
    by_name = {d.name: d for d in listed.decoders}
    assert set(by_name) == {"sample", "changing_ok"}
    assert list(by_name["changing_ok"].match[0].host) == ["valid.example"]


@pytest.mark.parametrize("other_dist", ["first", "second"])
def test_probe_rejects_duplicate_runtime_registration(other_dist, capsys):
    from trafficdeck_decoders.host import probe
    from trafficdeck_decoders.service import DecoderService

    points = [ep("first", "a", "fixture:A", Builtin), ep(other_dist, "b", "fixture:B", Builtin)]
    registry = Registry(builtins=[], entry_points=lambda: points)
    assert probe(DecoderService(registry)) == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["entry_point_packages"] == ["first"]
    assert doc["decoder_names"] == ["sample"]
    assert "duplicate decoder registration sample/TCP" in doc["diagnostics"][0]["error"]
    assert registry.reload() == []
    assert len(registry.diagnostics) == 1


def test_over_budget_package_is_not_reported_as_registered():
    points = [ep("fixture", "tcp", "fixture:TCP", Builtin)]
    registry = Registry(builtins=[], entry_points=lambda: points, max_list_bytes=2048)
    assert not registry.loaded_packages
    assert not registry.decoders
    assert "aggregate RPC list size limit" in registry.diagnostics[0].error


def test_probe_reports_loaded_entry_point_packages(capsys):
    from trafficdeck_decoders.host import probe
    from trafficdeck_decoders.service import DecoderService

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
    registry = Registry(builtins=[], entry_points=lambda: eps)
    assert registry.loaded_packages == frozenset({"pkg-one-dec", "pkg-two"})

    rc = probe(DecoderService(registry))
    assert rc == 1
    doc = json.loads(capsys.readouterr().out)
    assert doc["entry_point_packages"] == ["pkg-one-dec", "pkg-two"]
    assert doc["decoder_names"] == ["sample", "sample"]
    assert any("Broken_Pkg" in d["source"] for d in doc["diagnostics"])


def test_probe_reports_installed_packages_normalized(capsys, monkeypatch):
    import importlib.metadata
    from trafficdeck_decoders.host import probe
    from trafficdeck_decoders.service import DecoderService

    fake_dists = [
        SimpleNamespace(metadata={"Name": "My_Decoder.Pkg"}),
        SimpleNamespace(metadata={"Name": "another-decoder"}),
        SimpleNamespace(metadata={}),
    ]
    monkeypatch.setattr(importlib.metadata, "distributions", lambda: fake_dists)

    registry = Registry(builtins=[], entry_points=lambda: [])
    assert probe(DecoderService(registry)) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["installed_packages"] == ["another-decoder", "my-decoder-pkg"]
