"""RealAndroidBackend — AndroidSource's device-side operations.

This process never imports frida: provision/list use adb (and the SDK's emulator tools)
only, and each capture runs as a subprocess under the frida version chosen for the device
(`capture_android.headless`, under frida_env), exactly as the
interactive CLI does — client and frida-server versions must match, and frida 17 can't
spawn on Android ≤ 11, so the version has to be per-device.

Provisioning attaches to any running device, or boots/creates an emulator (the same
emulator.Sdk the CLI uses, which is tested there). When we boot an emulator we own it, so
ReleaseSource stops it; a device we merely attached to is left alone. This whole path needs
a real device or emulator and is not exercised in CI.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
from typing import Mapping

from capture_android import frida_env, frida_versions
from capture_android import chromeproxy
from capture_android.adb import AdbClient
from capture_android.emulator import DEFAULT_AVD, Device, Sdk, parse_devices, quick_run
from capture_android.source import ATTACH
from capture_sdk.sessionline import read_session_id

_CREATE = "__create__"  # provision-choice value: create + boot a new emulator
# How long the headless capture may take to announce its session: as long as
# AndroidSource.start_capture waits for it, after which the start has failed anyway and a
# process still silent is only holding this thread.
_SESSION_GRACE = 120.0


class RealAndroidBackend:
    def __init__(self, gateway: str) -> None:
        self._gateway = gateway
        self._serial: str | None = None
        self._action = ""  # the provision action that brought _serial up
        self._release = ""  # Android version, for the frida recommendation
        self.owns_resource = False  # set True when we boot an emulator ourselves
        self._sdk_inst: Sdk | None = None

    def _sdk(self) -> Sdk:
        if self._sdk_inst is None:
            self._sdk_inst = Sdk()  # locates the Android SDK ($ANDROID_HOME / ~/Android/Sdk)
        return self._sdk_inst

    def _running_devices(self) -> list[Device]:
        # adb only (no full SDK needed): devices in the "device" state.
        adb = AdbClient().adb
        out = quick_run([adb, "devices", "-l"]).stdout
        return [d for d in parse_devices(out) if d.state == "device"]

    def provision_options(self) -> list[tuple[str, str]]:
        running = self._running_devices()
        opts = [(ATTACH + d.serial,
                 f"Use running emulator: {d.serial}" if d.emulator
                 else f"Use connected device: {d.serial}") for d in running]
        try:
            sdk = self._sdk()
            avds = sdk.list_avds()
        except RuntimeError:
            if not opts:
                raise
            return opts  # adb without the SDK: enough for what is already connected
        # An AVD runs once: booting it again fails on the lock its running emulator holds.
        busy = {sdk.avd_name(d.serial) for d in running if d.emulator}
        opts += [(a, f"Boot emulator: {a}") for a in avds if a not in busy]
        opts.append((_CREATE, "Create + boot a new emulator (~1GB on first run)"))
        return opts

    def provision(self, action: str, *, show_window: bool = False) -> None:
        if action.startswith(ATTACH):
            serial = action.removeprefix(ATTACH)
            if serial not in [d.serial for d in self._running_devices()]:
                raise RuntimeError(f"{serial} is no longer connected")
            self._serial = serial
            self.owns_resource = False
        else:
            sdk = self._sdk()
            if action == _CREATE:
                if not sdk.system_image_installed():
                    sdk.install_system_image(log=lambda _m: None)
                sdk.create_avd(log=lambda _m: None)
                avd = DEFAULT_AVD
            else:
                avd = action
            # Headless by default because a gateway-driven capture usually has nobody
            # watching — but an app that needs a tap (a login, a consent screen) is
            # unreachable without a window, so the viewer can ask for one.
            already_running = sdk.emulator_serials()
            sdk.boot(avd, headless=not show_window)
            self._serial = sdk.wait_for_boot(ignore=already_running)
            self.owns_resource = True  # we booted it → ReleaseSource stops it
        self._action = action
        self._release = AdbClient(serial=self._serial).shell(
            "getprop", "ro.build.version.release").strip()

    def serves(self, action: str) -> bool:
        return action in (self._action, f"{ATTACH}{self._serial}")

    def frida_versions(self) -> tuple[list[str], str]:
        """(offered versions, recommended default) for the provisioned device."""
        rec = frida_versions.recommended(self._release)
        return frida_versions.choices(rec), rec

    def list_packages(self) -> list[str]:
        return AdbClient(serial=self._serial).list_packages()

    def list_browsers(self) -> list[str]:
        return chromeproxy.installed_browsers(AdbClient(serial=self._serial))

    def start(self, package: str, label: str, params: Mapping[str, str],
              on_session, stop_event: threading.Event) -> None:
        method = params.get("method") or "frida"
        # Client and frida-server versions must match, so the capture runs under the version
        # chosen for this device. The proxy method loads no frida at all.
        fver = None if method == "proxy" else params.get("frida")
        if method != "proxy":
            if not self._release:
                # recommended("") selects v17; on an unprovisioned Android <= 11 that is a
                # guaranteed client/server mismatch, not a usable default.
                raise RuntimeError("device is not provisioned; finish Describe before StartCapture")
            fver = fver or self.frida_versions()[1]
        cmd = frida_env.python_cmd("capture_android.headless", fver)
        cmd += ["--method", method, "--package", package, "--gateway", self._gateway]
        if self._serial:
            cmd += ["--serial", self._serial]
        if label:
            cmd += ["--label", label]
        if params.get("url"):
            cmd += ["--url", params["url"]]
        if params.get("duration"):
            cmd += ["--duration", params["duration"]]

        # New session so the capture runs off the TUI's terminal. proc is the `uv run` wrapper
        # from a checkout, which forwards a single SIGINT (see _reap); installed, it is the
        # headless python itself.
        # stderr is inherited: the gateway keeps this process's in the module's log.
        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, start_new_session=True)
        try:
            self._relay_session(proc, on_session)
            # Run until the capture exits on its own (duration) or a stop is requested.
            while proc.poll() is None and not stop_event.wait(0.5):
                pass
        finally:
            self._reap(proc)

    @classmethod
    def _relay_session(cls, proc, on_session) -> None:
        """Read the subprocess's stdout until it prints its session id (SESSION <id>), then
        keep passing it to the module's log, so its pipe never fills."""
        sid = read_session_id(proc, grace=_SESSION_GRACE, on_timeout=lambda: cls._reap(proc))
        if sid is not None:
            on_session(sid)
        def relay() -> None:
            for line in proc.stdout:
                print(line, end="", file=sys.stderr, flush=True)

        threading.Thread(target=relay, daemon=True).start()

    @staticmethod
    def _reap(proc) -> None:
        """Bring the (detached) capture process down and wait for it to finish, so its
        session is closed on the gateway before we return. A single SIGINT asks the headless
        run to wind down gracefully — stop tcpdump/frida, drain and finish the stream (see
        capture_sdk.shutdown.GracefulInterrupt) — then we wait.

        The SIGINT goes to `proc` alone, NOT its process group. Under `uv run` (a checkout) uv
        forwards exactly one SIGINT to the headless python, whereas signalling the group
        delivers one to the python directly *and* one via uv's forward — and the second
        SIGINT is GracefulInterrupt's "force-quit", which aborts the close and strands the
        session open. (Verified on-device.) If the graceful window overruns we escalate,
        force-killing the whole group so no orphan (uv, python, its adb children) is left."""
        if proc.poll() is not None:
            return
        try:
            os.kill(proc.pid, signal.SIGINT)
            proc.wait(timeout=15)
            return
        except ProcessLookupError:
            return  # already gone
        except subprocess.TimeoutExpired:
            pass
        for sig, grace in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 2.0)):
            try:
                os.killpg(os.getpgid(proc.pid), sig)
                proc.wait(timeout=grace)
                return
            except ProcessLookupError:
                return
            except subprocess.TimeoutExpired:
                continue

    def release(self) -> None:
        # Teardown follows ownership: stop only an emulator we booted; a device the user had
        # running is left alone.
        if self.owns_resource and self._serial:
            try:
                self._sdk().stop_emulator(self._serial)
            except Exception:  # noqa: BLE001 — best-effort teardown
                pass
        self._serial = None
        self.owns_resource = False
