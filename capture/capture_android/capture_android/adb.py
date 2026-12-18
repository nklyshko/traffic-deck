"""adb plumbing for the Android capture agent.

The pure helpers (frida_arch, parse_app_uid, nflog_rules) are unit-tested without a
device; AdbClient is the thin runtime wrapper over the `adb` binary.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import time


def find_adb() -> str:
    """Resolve the adb binary: $ADB, then $ANDROID_HOME/$ANDROID_SDK_ROOT, then PATH, then the
    SDK's default homes (as emulator._sdk_root): a gateway started outside the user's shell
    setup, or a Mac with the SDK where Android Studio put it, has neither env nor PATH."""
    if env := os.environ.get("ADB"):
        return env
    for root in (os.environ.get("ANDROID_HOME"), os.environ.get("ANDROID_SDK_ROOT")):
        if root:
            cand = os.path.join(root, "platform-tools", "adb")
            if os.path.exists(cand):
                return cand
    if p := shutil.which("adb"):
        return p
    for root in (os.path.expanduser("~/Android/Sdk"), os.path.expanduser("~/Library/Android/sdk"),
                 "/opt/android-sdk"):
        cand = os.path.join(root, "platform-tools", "adb")
        if os.path.exists(cand):
            return cand
    raise RuntimeError("adb not found; set ADB or ANDROID_HOME, or add adb to PATH")


# Android ABI (ro.product.cpu.abi) -> frida-server release arch suffix.
_FRIDA_ARCH = {
    "arm64-v8a": "arm64",
    "armeabi-v7a": "arm",
    "armeabi": "arm",
    "x86_64": "x86_64",
    "x86": "x86",
}


def frida_arch(abi: str) -> str:
    """Map an Android ABI to frida-server's arch suffix."""
    try:
        return _FRIDA_ARCH[abi.strip()]
    except KeyError:
        raise RuntimeError(f"unsupported ABI {abi!r} (known: {', '.join(_FRIDA_ARCH)})")


def parse_app_uid(pm_list_u: str, package: str) -> int:
    """Extract an app's Linux UID from `pm list packages -U` output.

    Lines look like `package:com.android.chrome uid:10150`. Matching the exact
    package avoids substring collisions (…chrome vs …chrome.beta).
    """
    for line in pm_list_u.splitlines():
        m = re.match(r"package:(\S+)\s+uid:(\d+)", line.strip())
        if m and m.group(1) == package:
            return int(m.group(2))
    raise RuntimeError(f"uid for {package!r} not found (is it installed?)")


def nflog_rules(uid: int, mark: int, group: int) -> tuple[list[list[str]], list[list[str]]]:
    """iptables rules for per-app capture by UID via NFLOG (returns add, teardown).

    Tag the app's connections by owner UID (CONNMARK), then NFLOG every packet of a
    tagged connection in both directions — so inbound packets (which have no owner)
    are matched by their connection mark. tcpdump reads `nflog:<group>`.
    """
    m, g = hex(mark), str(group)
    specs = [
        # mangle OUTPUT: mark every connection the app UID owns (no NEW-state match)
        ["mangle", "OUTPUT", "-m", "owner", "--uid-owner", str(uid), "-j", "CONNMARK", "--set-mark", m],
        # NFLOG both directions for packets belonging to a marked connection
        ["mangle", "OUTPUT", "-m", "connmark", "--mark", m, "-j", "NFLOG", "--nflog-group", g],
        ["mangle", "INPUT", "-m", "connmark", "--mark", m, "-j", "NFLOG", "--nflog-group", g],
    ]
    add = [["iptables", "-t", s[0], "-A", *s[1:]] for s in specs]
    teardown = [["iptables", "-t", s[0], "-D", *s[1:]] for s in specs]
    return add, teardown


class AdbClient:
    """Thin wrapper over `adb [-s serial] …` for one device."""

    def __init__(self, serial: str | None = None, adb: str | None = None) -> None:
        self.adb = adb or find_adb()
        self.serial = serial
        self.root_mode: str | None = None  # set by root(): "adb" | "su"

    def _base(self) -> list[str]:
        return [self.adb] + (["-s", self.serial] if self.serial else [])

    #: Ceiling on one adb invocation. adb blocks indefinitely on a device that dropped off
    #: USB or an emulator that hung, which left provisioning spinning with nothing said.
    #: Even pushing frida-server finishes far inside this.
    TIMEOUT = 120.0

    def run(self, *args: str, check: bool = True, capture: bool = True) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(self._base() + list(args), text=True,
                                  capture_output=capture, check=check, timeout=self.TIMEOUT)
        except subprocess.TimeoutExpired:
            raise RuntimeError(
                f"adb {args[0] if args else ''} did not finish within {self.TIMEOUT:g}s — "
                f"is the device still connected and responsive?") from None

    def shell(self, *args: str, check: bool = True) -> str:
        return self.run("shell", *args, check=check).stdout

    def wait_for_device(self) -> None:
        self.run("wait-for-device", capture=False)

    def _uid(self) -> int:
        out = self.run("shell", "id", "-u", check=False).stdout.strip()
        return int(out) if out.isdigit() else -1

    def _has_su(self) -> bool:
        return bool(self.run("shell", "command", "-v", "su", check=False).stdout.strip())

    def root(self) -> None:
        """Elevate the device: prefer `adb root` (userdebug/emulator), else Magisk su.

        Sets root_mode; later commands run as root via sh_root/execout_root_argv.
        """
        self.run("root", check=False)  # no-op on production builds
        self.wait_for_device()
        if self._uid() == 0:
            self.root_mode = "adb"
        elif self._has_su():
            self.root_mode = "su"
        else:
            raise RuntimeError("device not rooted: need `adb root` (userdebug) or Magisk su")

    def _root_wrap(self, script: str) -> str:
        """Wrap a shell command string so it runs as root in the current mode."""
        return f"su 0 -c '{script}'" if self.root_mode == "su" else script

    def sh_root(self, script: str, check: bool = True) -> str:
        """Run a shell command string as root (one arg → device shell parses it)."""
        return self.run("shell", self._root_wrap(script), check=check).stdout

    def execout_root_argv(self, script: str) -> list[str]:
        """argv to stream a root shell script's raw stdout (binary) via exec-out."""
        return self._base() + ["exec-out", self._root_wrap(script)]

    def start_root_held(self, cmd: str) -> subprocess.Popen:
        """Start a long-running root process; the CALLER MUST KEEP the returned Popen
        alive for as long as the process is needed.

        Two things are required for Frida not to treat frida-server as "jailed":
          * `setsid` — run it in a new session, and
          * keep the `su` session alive — i.e. hold this foreground adb client open
            (backgrounding it on-device with `&`, or letting the Popen be GC'd, makes
            su exit and the orphaned server loses its root capability → "jailed").
        """
        argv = self._base() + ["shell", self._root_wrap(f"setsid {cmd} </dev/null >/dev/null 2>&1")]
        # stdin=DEVNULL: this adb client is held open (and outlives the caller), so an
        # inherited tty would be put in raw mode and have its keystrokes read away from
        # the interactive prompts / Ctrl-C that follow.
        return subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def abi(self) -> str:
        return self.shell("getprop", "ro.product.cpu.abi").strip()

    def _pm(self, *args: str, retries: int = 5) -> str:
        """Run a `pm` command, retrying transient failures. PackageManager can return
        non-zero ("Is the system running?") for a few seconds after heavy frida/app
        activity while system_server settles — so a capture+stop+capture loop would
        otherwise crash on the next `pm` call. Raises with the device error if it never
        recovers."""
        res = self.run("shell", "pm", *args, check=False)
        for _ in range(retries - 1):
            if res.returncode == 0:
                return res.stdout
            time.sleep(1.0)
            res = self.run("shell", "pm", *args, check=False)
        if res.returncode != 0:
            raise RuntimeError(f"`pm {' '.join(args)}` failed: "
                               f"{res.stderr.strip() or res.stdout.strip() or 'non-zero exit'}")
        return res.stdout

    def app_uid(self, package: str) -> int:
        return parse_app_uid(self._pm("list", "packages", "-U"), package)

    def list_packages(self, third_party: bool = True) -> list[str]:
        """Installed package names, sorted: third-party by default, everything if there are
        none of those.

        `-3` is the right list to *offer* — someone wants their app, not 200 system packages
        — but a stock emulator has no third-party apps at all, and an empty list is worse
        than a long one: it leaves a picker with nothing in it, so the viewer asks for a
        package name typed from memory instead. Hence the fallback, which is what the
        interactive picker always did; the serve-mode source did not, and that is why a
        fresh AVD offered a text box where a phone offered a list.
        """
        pkgs = self._packages(third_party)
        if not pkgs and third_party:
            return self._packages(False)
        return pkgs

    def _packages(self, third_party: bool) -> list[str]:
        args = ["list", "packages"] + (["-3"] if third_party else [])
        return sorted(l.strip()[8:] for l in self._pm(*args).splitlines()
                      if l.strip().startswith("package:"))

    def push(self, local: str, remote: str) -> None:
        self.run("push", local, remote, capture=False)


def package_pids(adb: AdbClient, package: str) -> list[int]:
    """Return all running PIDs for `package` and its `package:*` child processes.

    Reads Android's `ps` rather than Frida's `enumerate_processes()`, because Frida
    reports an app's display label (e.g. "MAX") instead of its package name.
    """
    out = adb.sh_root("ps -A -o PID,NAME", check=False)
    prefix = package + ":"
    pids: list[int] = []
    for line in out.splitlines():
        parts = line.split(None, 1)
        if len(parts) != 2:
            continue
        pid_s, name = parts[0], parts[1].strip()
        if (name == package or name.startswith(prefix)) and pid_s.isdigit():
            pids.append(int(pid_s))
    return pids
