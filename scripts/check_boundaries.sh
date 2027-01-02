#!/usr/bin/env bash
# Enforce Sentinel Phase 0+ architectural, security, license, and hygiene boundaries.
set -euo pipefail

BIN_PATH="${1:-target/release/sentinel}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${REPO_ROOT}"

fail() {
    echo "BOUNDARY FAIL: $*" >&2
    exit 1
}

echo "[1/6] Checking Apache-2.0 LICENSE and NOTICE attribution presence..."
grep -q "Apache License" LICENSE || fail "LICENSE is not Apache-2.0"
grep -q "Version 2.0, January 2004" LICENSE || fail "LICENSE is missing Apache 2.0 version header"
[ -f NOTICE ] || fail "Missing NOTICE file"
grep -q "LicenseRef-Slint-Royalty-free-2.0" NOTICE || fail "NOTICE is missing Slint Royalty-free 2.0 attribution"

echo "[2/6] Checking zero Python / PyO3 files in tracked workspace..."
if find crates packaging scripts -type f \( -name '*.py' -o -name '*.pyc' \) | grep -q .; then
    fail "Python files are prohibited in the clean Rust Sentinel workspace"
fi

echo "[3/6] Checking sentinel-core and sentinel-cli Cargo.toml for prohibited GUI/updater crates..."
for manifest in crates/sentinel-core/Cargo.toml crates/sentinel-cli/Cargo.toml; do
    if grep -Eiq '(slint|gtk4|libadwaita|pyo3|webkit|winit|iced|reqwest|ureq)' "${manifest}"; then
        fail "Prohibited GUI, PyO3, or HTTP self-updater dependency found in ${manifest}"
    fi
done

echo "[4/6] Checking compiled binary shared-library boundaries (${BIN_PATH})..."
if [ ! -x "${BIN_PATH}" ]; then
    fail "Binary not found or not executable: ${BIN_PATH}"
fi
LDD_OUT="$(ldd "${BIN_PATH}")"
echo "${LDD_OUT}"
if echo "${LDD_OUT}" | grep -Eiq '(libgtk|libadwaita|libX11|libwayland|libwebkit|libslint|libpolkit|libpython|libQt)'; then
    fail "Headless sentinel binary links prohibited GUI/desktop/Python libraries!"
fi

echo "[5/6] Checking PKI data package layout..."
ROOT_COUNT="$(find pki/dod/roots -maxdepth 1 -name '*.crt' | wc -l)"
if [ "${ROOT_COUNT}" -lt 4 ]; then
    fail "Expected at least 4 DoD root certificates in pki/dod/roots, found ${ROOT_COUNT}"
fi
[ -f pki/dod/manifest.json ] || fail "Missing pki/dod/manifest.json"

echo "[6/6] Checking zero emojis and zero em/en dashes across source, scripts, and docs..."
python3 - << 'PYEOF'
import pathlib, re, sys

root = pathlib.Path(".")
emoji_re = re.compile("[\U0001F300-\U0001FAFF\u2600-\u27BF]")
dash_re = re.compile("[\u2013\u2014]")

skip_dirs = {".git", "target", "research", "assets", "pki"}
errors = []

for path in root.rglob("*"):
    if any(part in skip_dirs for part in path.parts):
        continue
    if not path.is_file():
        continue
    if path.name in {"LICENSE", "Cargo.lock", "DEV_HANDOVER.md"}:
        continue
    try:
        text = path.read_text(encoding="utf-8")
    except Exception:
        continue
    if emoji_re.search(text):
        errors.append(f"Emoji found in {path}")
    if dash_re.search(text):
        errors.append(f"Em/en dash found in {path}")

if errors:
    for e in errors:
        print(f"BOUNDARY FAIL: {e}", file=sys.stderr)
    sys.exit(1)
PYEOF

echo "ALL BOUNDARY GATES PASSED."
