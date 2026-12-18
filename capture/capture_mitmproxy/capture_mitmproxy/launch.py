"""Which mitmdump a capture runs."""

from __future__ import annotations

import sys
from pathlib import Path


def mitmdump() -> str:
    """The mitmdump beside the running interpreter. PATH can't be trusted to reach it: only
    `uv run` puts the venv first, so an installed copy would find a system mitmdump, whose
    Python can't import the addon's dependencies. No resolve(): the venv's python is a symlink
    that leads out of the venv."""
    return str(Path(sys.executable).parent / "mitmdump")


def upstream_tls_args(ssl_insecure: bool, upstream_ca: str) -> list[str]:
    # Omitting the negative flag would let mitmproxy's config.yaml disable verification.
    args = ["--ssl-insecure" if ssl_insecure else "--no-ssl-insecure"]
    if upstream_ca:
        args += ["--set", f"ssl_verify_upstream_trusted_ca={upstream_ca}"]
    return args
