"""The session id a spawned capture process announces on its output (`SESSION <id>`)."""

from __future__ import annotations

import threading
from typing import Callable

SESSION_PREFIX = "SESSION "


def read_session_id(proc, *, echo: Callable[[str], None] | None = None,
                    grace: float = 30.0, on_timeout: Callable[[], None] | None = None) -> str | None:
    """The id from the first `SESSION <id>` line proc prints, or None once its output ends
    without one.

    The process can keep running without ever printing it — mitmdump does when its addon's
    startup hook fails (the gateway is down) — and the read would then block forever,
    holding the caller, often a gRPC thread. After `grace`, `on_timeout` (default: kill)
    must stop the process so the pipe closes. A process started through `uv run` needs
    time for a cold environment build before it even starts (ADR-0015 §6)."""
    timed_out = threading.Event()

    def expire():
        timed_out.set()
        (on_timeout or proc.kill)()

    sid = None
    watchdog = threading.Timer(grace, expire)
    watchdog.start()
    try:
        for line in proc.stdout:
            if echo is not None:
                echo(line)
            # Keep draining late output so a child cleaning up cannot block on stdout.
            if line.startswith(SESSION_PREFIX) and not timed_out.is_set():
                sid = line[len(SESSION_PREFIX):].strip()
                break
    finally:
        watchdog.cancel()
        # cancel() alone cannot prevent a running watchdog racing the caller's teardown.
        watchdog.join()
    return None if timed_out.is_set() else sid
