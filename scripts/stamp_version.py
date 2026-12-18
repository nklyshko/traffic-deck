"""Stamp wheel provenance without discarding a public SDK's semantic version."""
import hashlib
from pathlib import Path
import re
import sys
import tomllib

path = Path(sys.argv[1])
base = tomllib.loads(path.read_text())["project"]["version"].split("+")[0]
local = sys.argv[2].split("+", 1)[1]
if sys.argv[3] == "true":
    h = hashlib.sha256()
    for source in sorted(path.parent.rglob("*")):
        if source.is_file() and not any(p.startswith(".") or p in {"__pycache__", "dist", "node_modules"} for p in source.relative_to(path.parent).parts):
            h.update(str(source.relative_to(path.parent)).encode())
            h.update(source.read_bytes())
    local += "." + h.hexdigest()[:12]
text, count = re.subn(r'^version = "[^"]+"$', f'version = "{base}+{local}"', path.read_text(), count=1, flags=re.M)
if count != 1:
    raise SystemExit(f"no project version found in {path}")
path.write_text(text)
