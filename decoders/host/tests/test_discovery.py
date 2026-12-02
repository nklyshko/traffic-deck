import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from trafficdeck_decoder_sdk import Decoder, MatchRules, Transport
from trafficdeck_decoders.discovery import Registry, fingerprint, safe_error


class Builtin(Decoder):
    name = "sample"
    transports = [Transport.TCP]
    match_rules = [MatchRules(host=["example.com"])]

    def new_session(self, conn):
        return None


LOCAL = '''from trafficdeck_decoder_sdk import Decoder, Transport, MatchRules
class Local(Decoder):
    name = {name!r}
    transports = [Transport.TCP]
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


def test_discovery_order_shadow_and_bad_import(tmp_path, caplog):
    write_local(tmp_path)
    (tmp_path / "decoders" / "broken.py").write_text("raise ImportError('missing codec')")
    eps = [ep("z-dist", "z", __name__ + ":Builtin", Builtin), ep("a-dist", "a", __name__ + ":Builtin", Builtin)]
    with caplog.at_level("INFO"):
        registry = Registry(tmp_path, builtins=[Builtin], entry_points=lambda: eps)
    assert registry.decoders["sample"].source.startswith("local:")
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
    assert set(registry.decoders) == {"sample"}
    assert len(registry.diagnostics) == 3
    assert any("api_version" in d.error for d in registry.diagnostics)
    assert any("class" in d.error for d in registry.diagnostics)


def test_reload_add_change_remove_and_helpers(tmp_path):
    path = write_local(tmp_path)
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    old = registry.decoders["sample"].decoder
    write_local(tmp_path, "new.py", "new")
    assert registry.reload() == []
    assert set(registry.decoders) == {"sample", "new"}
    path.write_text(LOCAL.format(name="sample", marker="changed"))
    assert registry.reload() == ["new", "sample"]  # new imported after sample, so it depends on sample.py
    assert registry.decoders["sample"].decoder is old
    path.unlink()
    assert "sample" in registry.reload()
    assert registry.decoders["sample"].decoder is old


def test_helper_tree_and_config_fingerprint(tmp_path):
    write_local(tmp_path)
    helper = tmp_path / "decoders" / "helper.py"
    helper.write_text("VALUE = 1\nDECODERS = []")
    package = tmp_path / "decoders" / "helpers"
    package.mkdir()
    nested = package / "nested.py"
    nested.write_text("VALUE = 1")
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    nested.write_text("VALUE = 2")
    assert registry.reload() == ["sample"]
    registry = Registry(tmp_path, builtins=[], entry_points=lambda: [])
    (tmp_path / "config.toml").write_text("[decoders]\ndependencies = ['new']")
    assert registry.reload() == ["sample"]
    before = fingerprint((package,))
    (package / "__pycache__").mkdir()
    (package / "__pycache__" / "nested.pyc").write_bytes(b"noise")
    assert fingerprint((package,)) == before


def test_reload_new_shadow_requires_restart(tmp_path):
    registry = Registry(tmp_path, builtins=[Builtin], entry_points=lambda: [])
    old = registry.decoders["sample"]
    write_local(tmp_path)
    assert registry.reload() == ["sample"]
    assert registry.decoders["sample"] is old


def test_entrypoint_package_helper_change_and_removal(tmp_path, monkeypatch):
    import importlib
    package = tmp_path / "fixture_plugin"
    package.mkdir()
    (package / "__init__.py").write_text(LOCAL.format(name="sample", marker="old"))
    helper = package / "helper.py"
    helper.write_text("VALUE = 1")
    monkeypatch.syspath_prepend(str(tmp_path))
    point = ep("fixture", "decoder", "fixture_plugin:Local", Builtin)
    point.load = lambda: importlib.import_module("fixture_plugin").Local
    points = [point]
    try:
        registry = Registry(tmp_path, builtins=[], entry_points=lambda: points)
        old = registry.decoders["sample"].decoder
        helper.write_text("VALUE = 2")
        assert registry.reload() == ["sample"]
        assert registry.decoders["sample"].decoder is old
        points.clear()
        assert registry.reload() == ["sample"]
        assert registry.decoders["sample"].decoder is old
    finally:
        sys.modules.pop("fixture_plugin", None)


def test_probe_json_and_import_failure_exit(tmp_path):
    import os
    env = dict(os.environ, TRAFFIC_DECK_HOME=str(tmp_path), DECODER_RUNTIME_ID="runtime", DECODER_GENERATION="gen")
    result = subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"], env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["runtime_id"] == "runtime" and document["generation"] == "gen"
    assert document["decoders"] == []
    path = write_local(tmp_path)
    result = subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"], env=env, text=True, capture_output=True)
    assert result.returncode == 0, result.stderr
    document = json.loads(result.stdout)
    assert document["decoders"][0]["name"] == "sample"
    assert document["decoders"][0]["transports"] == [0]
    path.write_text("print('plugin noise')\nraise ImportError('missing codec')")
    result = subprocess.run([sys.executable, "-m", "trafficdeck_decoders.host", "--probe"], env=env, text=True, capture_output=True)
    assert result.returncode == 1
    document = json.loads(result.stdout)
    assert document["diagnostics"] and document["status"] == "degraded"
    assert "plugin noise" not in result.stdout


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
