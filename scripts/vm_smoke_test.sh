#!/usr/bin/env bash
# Clean-room Tier-1 Linux smoke test harness (Rocky 9 / Ubuntu 24.04 containers or VMs).
# Verifies headless binary execution, FHS path overrides, audit hash-chain creation and
# verification, Phase 1 diagnostics/trust/SSH dry-runs, and zero GUI shared library links.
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

echo "[*] Checking sentinel doctor --json"
"${BIN_PATH}" doctor --json > "${TMP_STATE}/doctor.json"

echo "[*] Checking sentinel trust status and dry-run install --json"
"${BIN_PATH}" trust status --json > "${TMP_STATE}/trust_status.json"
"${BIN_PATH}" trust install --dry-run --json > "${TMP_STATE}/trust_install_dry.json"

echo "[*] Checking sentinel ssh init-server --mode local-keys --dry-run --json"
"${BIN_PATH}" ssh init-server --mode local-keys --dry-run --json > "${TMP_STATE}/ssh_srv_dry.json"

echo "[*] Verifying wildcard SSH host rejection"
if "${BIN_PATH}" ssh init-client --host '*' --remote-sudo --dry-run --json > /dev/null 2>&1; then
    echo "ERROR: sentinel ssh init-client unexpectedly accepted wildcard host '*'" >&2
    exit 1
fi

echo "[*] Verifying headless ldd footprint"
if ldd "${BIN_PATH}" | grep -Eiq '(libgtk|libadwaita|libX11|libwayland|libwebkit|libslint|libpolkit|libpython)'; then
    echo "ERROR: Prohibited GUI/Python library linked in ${BIN_PATH}" >&2
    exit 1
fi

echo "[+] Tier-1 headless smoke test passed."
