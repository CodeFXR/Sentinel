#!/usr/bin/env bash
# Verify that shared sentinel-core dependency versions match between root Cargo.lock
# and crates/sentinel-gui/Cargo.lock (AxL P0 #14).
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

python3 - <<'PYEOF'
from pathlib import Path
import sys
import tomllib

root = Path(".")

def load_versions(lock_path: Path) -> dict[str, set[str]]:
    with lock_path.open("rb") as f:
        data = tomllib.load(f)
    out: dict[str, set[str]] = {}
    for pkg in data.get("package", []):
        out.setdefault(pkg["name"], set()).add(pkg["version"])
    return out

core_toml = tomllib.loads((root / "crates/sentinel-core/Cargo.toml").read_text())
core_deps = sorted(core_toml.get("dependencies", {}).keys())

ws = load_versions(root / "Cargo.lock")
gui = load_versions(root / "crates/sentinel-gui/Cargo.lock")

mismatches = []
for dep in core_deps:
    ws_vers = ws.get(dep, set())
    gui_vers = gui.get(dep, set())
    if not ws_vers or not ws_vers.issubset(gui_vers):
        mismatches.append((dep, sorted(ws_vers), sorted(gui_vers)))

if mismatches:
    print(
        "ERROR: shared sentinel-core crate versions diverged between Cargo.lock and crates/sentinel-gui/Cargo.lock:",
        file=sys.stderr,
    )
    for dep, wv, gv in mismatches:
        print(f"  {dep}: workspace={wv} gui={gv}", file=sys.stderr)
    raise SystemExit(1)

print(
    f"OK: all {len(core_deps)} direct sentinel-core dependencies are aligned across both Cargo.lock files."
)
PYEOF
