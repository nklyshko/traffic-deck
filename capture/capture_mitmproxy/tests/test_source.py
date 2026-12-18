"""MitmproxySource control surface with a fake mitmdump (no real proxy): the options form,
and start/stop through the served harness."""

from __future__ import annotations

import sys
import threading

import grpc
import pytest

from capture_mitmproxy import launch
from capture_mitmproxy import source as mitm_source
from capture_mitmproxy.source import MitmproxySource
from capture_sdk import source as harness
from capture_sdk.proto import control_pb2 as ctl
from capture_sdk.proto import source_pb2_grpc as sp_grpc


@pytest.fixture(autouse=True)
def _isolated_home(tmp_path, monkeypatch):
    monkeypatch.setenv("TRAFFIC_DECK_HOME", str(tmp_path))


class FakeProc:
    """Stands in for a mitmdump process: emits a SESSION line, then blocks (the proxy is
    'running') until stopped."""

    def __init__(self, sid="mm-1"):
        self.pid = 999999
        self.sid = sid
        self._done = threading.Event()
        self._sent = False
        self._alive = True

    @property
    def stdout(self):
        return self

    def __iter__(self):
        return self

    def __next__(self):
        if not self._sent:
            self._sent = True
            return f"SESSION {self.sid}\n"
        self._done.wait(timeout=5)  # "running" until stopped
        raise StopIteration

    def poll(self):
        return None if self._alive else 0

    def wait(self, timeout=None):
        if self._done.wait(timeout):
            return 0
        import subprocess
        raise subprocess.TimeoutExpired("mitmdump", timeout)

    def stop(self):
        self._alive = False
        self._done.set()

    def kill(self):
        self.stop()


def test_describe_offers_proxy_options():
    d = MitmproxySource("gw").describe({})
    assert [p.key for p in d.params] == ["mode", "listen_port", "listen_host", "ssl_insecure", "upstream_ca"]
    assert [c.value for c in d.params[0].choices] == ["regular", "socks5", "wireguard", "transparent", "local"]
    assert d.params[0].default == "regular"
    assert d.params[1].default == "8888"
    assert d.params[3].type == ctl.PARAM_TYPE_BOOL
    assert d.params[3].default == "true"
    assert d.params[4].type == ctl.PARAM_TYPE_PATH


def test_start_stop_through_the_served_harness(monkeypatch):
    procs = []
    monkeypatch.setattr(MitmproxySource, "_spawn", lambda self, cmd, env: procs.append(FakeProc()) or procs[-1])
    killed = []

    def fake_killpg(pgid, sig):
        killed.append(pgid)
        procs[-1].stop()  # graceful stop → the source's wait() returns, port freed

    monkeypatch.setattr(mitm_source.os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(mitm_source.os, "killpg", fake_killpg)

    src = MitmproxySource("gw")
    server, port = harness.serve(src, "127.0.0.1:0")
    chan = grpc.insecure_channel(f"127.0.0.1:{port}")
    stub = sp_grpc.CaptureSourceServiceStub(chan)
    try:
        resp = stub.StartCapture(ctl.StartCaptureRequest(
            label="proxy-run", params={"mode": "regular", "listen_port": "8899"}))
        assert resp.session_id == "mm-1"

        st = stub.Status(ctl.StatusRequest())
        assert st.state == ctl.SOURCE_STATE_CAPTURING
        assert list(st.active_sessions) == ["mm-1"]

        stub.StopCapture(ctl.StopCaptureRequest(session_id="mm-1"))
        assert killed == [999999]  # SIGINT sent to mitmdump's group
        assert stub.Status(ctl.StatusRequest()).state == ctl.SOURCE_STATE_READY
    finally:
        procs[0].stop()
        chan.close()
        server.stop(None)


def test_finish_then_start_a_new_capture(monkeypatch):
    # Stop one capture and start another: each spawns its own mitmdump, and stop waits for
    # the previous to exit so the proxy port is free for the next.
    procs = []

    def fake_spawn(self, cmd, env):
        p = FakeProc(sid=f"mm-{len(procs) + 1}")
        procs.append(p)
        return p

    monkeypatch.setattr(MitmproxySource, "_spawn", fake_spawn)
    monkeypatch.setattr(mitm_source.os, "getpgid", lambda pid: pid)
    monkeypatch.setattr(mitm_source.os, "killpg", lambda pgid, sig: procs[-1].stop())

    src = MitmproxySource("gw")
    sid1 = src.start_capture("first", {"listen_port": "8888"})
    assert sid1 == "mm-1"
    src.stop_capture(sid1)                       # finishes; waits for mitmdump exit
    assert procs[0].poll() is not None           # the first proxy really exited

    sid2 = src.start_capture("second", {"listen_port": "8888"})  # same port, works now
    assert sid2 == "mm-2"
    src.stop_capture(sid2)


def test_start_capture_raises_if_mitmdump_never_opens_a_session(monkeypatch):
    class DeadProc:
        stdout = iter(["boot error\n"])  # exits without a SESSION line
        pid = 1

        def kill(self):
            pass

    monkeypatch.setattr(MitmproxySource, "_spawn", lambda self, cmd, env: DeadProc())
    try:
        MitmproxySource("gw").start_capture("x", {})
    except RuntimeError as e:
        assert "session" in str(e)
    else:
        raise AssertionError("expected a RuntimeError when no session opens")


def test_mitmdump_output_reaches_the_source_log(monkeypatch, capsys):
    """mitmdump's output is the only record of a connection that never became a flow (a
    pinned app's failed handshake), so it is passed on to the source's own output, which
    the gateway writes to mitmproxy.log — not drained to nowhere."""
    class ChattyProc:
        pid = 1
        stdout = iter(["HTTP(S) proxy listening\n", "SESSION mm-9\n",
                       "client TLS handshake failed: unknown ca\n"])
        def poll(self):
            return 0

        def kill(self):
            pass

    monkeypatch.setattr(MitmproxySource, "_spawn", lambda self, cmd, env: ChattyProc())
    src = MitmproxySource("gw")
    ended = threading.Event()
    monkeypatch.setattr(src, "session_ended", lambda sid: ended.set())
    assert src.start_capture("x", {}) == "mm-9"
    assert ended.wait(5)
    out = capsys.readouterr().out
    assert "HTTP(S) proxy listening" in out
    assert "client TLS handshake failed: unknown ca" in out


def test_mitmdump_runs_without_per_flow_output(monkeypatch):
    cmds = []
    monkeypatch.setattr(MitmproxySource, "_spawn",
                        lambda self, cmd, env: cmds.append(cmd) or FakeProc())
    src = MitmproxySource("gw")
    src.start_capture("x", {})
    assert "flow_detail=0" in cmds[0]


def test_mitmdump_upstream_tls_options(monkeypatch):
    cmds = []
    monkeypatch.setattr(MitmproxySource, "_spawn",
                        lambda self, cmd, env: cmds.append(cmd) or FakeProc())
    src = MitmproxySource("gw")
    src.start_capture("default", {})
    assert "--ssl-insecure" in cmds[0]
    assert "--no-ssl-insecure" not in cmds[0]
    assert not any(a.startswith("ssl_verify_upstream_trusted_ca=") for a in cmds[0])

    src.start_capture("strict", {"ssl_insecure": "false", "upstream_ca": "/tmp/custom-ca.pem"})
    assert "--no-ssl-insecure" in cmds[1]
    assert "--ssl-insecure" not in cmds[1]
    assert "ssl_verify_upstream_trusted_ca=/tmp/custom-ca.pem" in cmds[1]


def test_source_remembers_choices_and_drops_stale_host_or_ca(tmp_path, monkeypatch):
    ca_file = tmp_path / "custom-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\n")
    monkeypatch.setattr(MitmproxySource, "_spawn", lambda self, cmd, env: FakeProc())
    monkeypatch.setattr(mitm_source, "_local_addrs", lambda: {"127.0.0.1", "192.168.0.19"})

    src = MitmproxySource("gw")
    src.start_capture("wg", {
        "mode": "wireguard",
        "listen_port": "9999",
        "listen_host": "192.168.0.19",
        "ssl_insecure": "false",
        "upstream_ca": str(ca_file),
    })

    d = MitmproxySource("gw").describe({})
    defaults = {p.key: p.default for p in d.params}
    assert defaults == {
        "mode": "wireguard",
        "listen_port": "9999",
        "listen_host": "192.168.0.19",
        "ssl_insecure": "false",
        "upstream_ca": str(ca_file),
    }

    # If the host IP changes or the CA file is removed, stale defaults fall back to empty.
    monkeypatch.setattr(mitm_source, "_local_addrs", lambda: {"127.0.0.1", "10.0.0.5"})
    ca_file.unlink()
    d2 = MitmproxySource("gw").describe({})
    defaults2 = {p.key: p.default for p in d2.params}
    assert defaults2["listen_host"] == ""
    assert defaults2["upstream_ca"] == ""
    assert defaults2["mode"] == "wireguard"
    assert defaults2["ssl_insecure"] == "false"


def test_parameterless_start_preserves_remembered_settings_and_allows_explicit_clear(tmp_path, monkeypatch):
    ca_file = tmp_path / "custom-ca.pem"
    ca_file.write_text("-----BEGIN CERTIFICATE-----\n")
    cmds = []
    monkeypatch.setattr(MitmproxySource, "_spawn",
                        lambda self, cmd, env: cmds.append(cmd) or FakeProc(sid=f"mm-{len(cmds)}"))
    monkeypatch.setattr(mitm_source, "_local_addrs", lambda: {"127.0.0.1", "192.168.0.19"})

    src = MitmproxySource("gw")
    src.start_capture("strict", {
        "mode": "socks5",
        "listen_port": "9090",
        "listen_host": "192.168.0.19",
        "ssl_insecure": "false",
        "upstream_ca": str(ca_file),
    })

    src.start_capture("followup", {})
    assert "--ssl-insecure" not in cmds[1]
    assert f"ssl_verify_upstream_trusted_ca={ca_file}" in cmds[1]
    assert ["--mode", "socks5"] == cmds[1][cmds[1].index("--mode"):cmds[1].index("--mode") + 2]
    assert ["--listen-port", "9090"] == cmds[1][cmds[1].index("--listen-port"):cmds[1].index("--listen-port") + 2]
    assert ["--listen-host", "192.168.0.19"] == cmds[1][cmds[1].index("--listen-host"):cmds[1].index("--listen-host") + 2]

    defaults = {p.key: p.default for p in MitmproxySource("gw").describe({}).params}
    assert defaults == {
        "mode": "socks5",
        "listen_port": "9090",
        "listen_host": "192.168.0.19",
        "ssl_insecure": "false",
        "upstream_ca": str(ca_file),
    }

    src.start_capture("cleared", {"listen_host": "", "upstream_ca": ""})
    assert "--ssl-insecure" not in cmds[2]
    assert "--listen-host" not in cmds[2]
    assert not any(a.startswith("ssl_verify_upstream_trusted_ca=") for a in cmds[2])

    defaults_after_clear = {p.key: p.default for p in MitmproxySource("gw").describe({}).params}
    assert defaults_after_clear["listen_host"] == ""
    assert defaults_after_clear["upstream_ca"] == ""
    assert defaults_after_clear["ssl_insecure"] == "false"


def test_mitmdump_is_the_one_beside_the_interpreter_not_on_path(monkeypatch):
    cmds = []
    monkeypatch.setattr(MitmproxySource, "_spawn",
                        lambda self, cmd, env: cmds.append(cmd) or FakeProc())
    monkeypatch.setattr(sys, "executable", "/venv/bin/python")
    MitmproxySource("gw").start_capture("x", {})
    assert cmds[0][0] == "/venv/bin/mitmdump"


def test_mitmdump_path_keeps_a_symlinked_interpreter_in_its_venv(tmp_path, monkeypatch):
    real = tmp_path / "system" / "python"
    real.parent.mkdir()
    real.touch()
    link = tmp_path / "venv" / "bin" / "python"
    link.parent.mkdir(parents=True)
    link.symlink_to(real)
    monkeypatch.setattr(sys, "executable", str(link))
    assert launch.mitmdump() == str(link.parent / "mitmdump")


def test_strict_upstream_tls_overrides_mitmproxy_config_yaml(tmp_path, monkeypatch):
    import asyncio

    from mitmproxy import optmanager, options
    from mitmproxy.tools import cmdline, main as mitm_main
    from mitmproxy.tools.dump import DumpMaster

    from capture_mitmproxy import cli

    conf_file = tmp_path / "config.yaml"
    conf_file.write_text("ssl_insecure: true\n", encoding="utf-8")

    def effective_ssl_insecure(argv: list[str]) -> bool:
        async def _eval() -> bool:
            opts = options.Options()
            DumpMaster(opts, with_termlog=False, with_dumper=False)
            parser = cmdline.mitmdump(opts)
            parsed = parser.parse_args(argv)
            opts.set(*parsed.setoptions, defer=True)
            optmanager.load_paths(opts, str(conf_file))
            mitm_main.process_options(parser, opts, parsed)
            return opts.ssl_insecure

        return asyncio.run(_eval())

    # Sanity check: without an explicit flag, mitmproxy's config.yaml forces ssl_insecure=True.
    assert effective_ssl_insecure(["--mode", "regular"]) is True

    cmds: list[list[str]] = []
    monkeypatch.setattr(MitmproxySource, "_spawn",
                        lambda self, cmd, env: cmds.append(cmd) or FakeProc())
    MitmproxySource("gw").start_capture("strict", {"ssl_insecure": "false"})
    assert effective_ssl_insecure(cmds[0][1:]) is False

    cli_cmds: list[list[str]] = []
    monkeypatch.setattr(cli.os, "execvpe", lambda file, argv, env: cli_cmds.append(argv))
    monkeypatch.setattr(sys, "argv", [
        "trafficdeck-capture-mitmproxy", "--mode", "regular", "--no-ssl-insecure",
    ])
    cli._interactive()
    assert effective_ssl_insecure(cli_cmds[0][1:]) is False
