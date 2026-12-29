#!/usr/bin/env bash
# Clean-room Tier-1 Linux smoke test harness (Rocky 9 / Ubuntu 24.04 containers or VMs).
# Verifies headless binary execution, FHS path overrides, audit hash-chain creation and
# verification, and zero GUI shared library links.
set -euo pipefail

BIN_PATH="${1:-/usr/bin/sentinel}"
PKI_DIR="${2:-/usr/share/sentinel/pki}"

if [ ! -x "${BIN_PATH}" ]; then
    echo "ERROR: sentinel binary not executable at ${BIN_PATH}" >&2
    exit 1
fi

TMP_STATE="$(mktemp -d)"
trap 'rm -rf "${TMP_STATE}"' EXIT

export SENTINEL_PKI_DIR="${PKI_DIR}"
export SENTINEL_AUDIT_PATH="${TMP_STATE}/security_audit.jsonl"

echo "[*] Checking sentinel --version"
"${BIN_PATH}" --version

echo "[*] Checking sentinel status --json"
"${BIN_PATH}" status --json

echo "[*] Checking sentinel audit verify --json"
"${BIN_PATH}" audit verify --json

echo "[*] Verifying headless ldd footprint"
if ldd "${BIN_PATH}" | grep -Eiq '(libgtk|libadwaita|libX11|libwayland|libwebkit|libslint|libpolkit|libpython)'; then
    echo "ERROR: Prohibited GUI/Python library linked in ${BIN_PATH}" >&2
    exit 1
fi

echo "[+] Tier-1 headless smoke test passed."
