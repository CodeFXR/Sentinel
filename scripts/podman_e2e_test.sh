#!/usr/bin/env bash
# Live Podman end-to-end verification harness for Tier-1 Linux targets:
#   - Ubuntu 24.04 LTS (Debian family: update-ca-certificates, pam-auth-update, libpam-ssh-agent-auth, implicit_files)
#   - Rocky Linux 9    (RHEL family: update-ca-trust, authselect, pam_ssh_agent_auth, shadowutils/sssd)
#
# Runs real OS tools inside disposable rootful-in-userns Podman containers:
#   update-ca-trust / update-ca-certificates, openssl, sshd -t / sshd -T,
#   visudo -cf, sssctl config-check, authselect / pam-auth-update, and audit verify.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-all}" # ubuntu | rocky9 | all

if ! command -v podman >/dev/null 2>&1; then
    echo "ERROR: podman is required to run container E2E tests." >&2
    exit 1
fi

INNER_SCRIPT="$(cat <<'EOF'
set -euo pipefail

DISTRO_MODE="$1"
BIN="${SENTINEL_BIN:-/usr/bin/sentinel}"
export SENTINEL_PKI_DIR="/usr/share/sentinel/pki"
export SENTINEL_AUDIT_PATH="/var/log/sentinel/security_audit.jsonl"

echo "=== [1/8] Platform & Binary Verification (${DISTRO_MODE}) ==="
grep -E '^(PRETTY_NAME|ID|VERSION_ID)=' /etc/os-release
"${BIN}" --version
"${BIN}" status --json > /tmp/status.json
grep -q '"pki_bundle_present": true' /tmp/status.json
LDD_OUT="$(ldd "${BIN}")"
if grep -Eiq '(libgtk|libadwaita|libX11|libwayland|libwebkit|libslint|libpolkit|libpython)' <<< "${LDD_OUT}"; then
    echo "ERROR: prohibited GUI/Python library linked in ${BIN}" >&2
    exit 1
fi

echo "=== [2/8] DoD Trust Store Install + Real OS Trust Refresh ==="
"${BIN}" trust status --json > /tmp/trust_status.json
grep -q '"valid_roots": 4' /tmp/trust_status.json
grep -q '"valid_intermediates": 41' /tmp/trust_status.json
"${BIN}" trust install --sssd-ca-db --json > /tmp/trust_install.json
grep -q '"ok": true' /tmp/trust_install.json
test -f /etc/sssd/pki/sssd_auth_ca_db.pem
CA_COUNT="$(grep -c 'BEGIN CERTIFICATE' /etc/sssd/pki/sssd_auth_ca_db.pem)"
echo "SSSD CA DB certificate count: ${CA_COUNT}"
if [ "${CA_COUNT}" -lt 45 ]; then
    echo "ERROR: expected >= 45 certs in /etc/sssd/pki/sssd_auth_ca_db.pem, got ${CA_COUNT}" >&2
    exit 1
fi
if [ "${DISTRO_MODE}" = "rocky9" ]; then
    test -f /etc/pki/ca-trust/source/anchors/sentinel-dod-roots.pem
else
    ls /usr/local/share/ca-certificates/sentinel/*.crt >/dev/null
fi

echo "=== [3/8] Offline CRL Install + Cryptographic Signature Verification ==="
mkdir -p /tmp/test-ca
touch /tmp/test-ca/index.txt
printf '01\n' > /tmp/test-ca/crlnumber
cat > /tmp/test-ca/ca.cnf <<'CACNF'
[ca]
default_ca = CA_default
[CA_default]
database = /tmp/test-ca/index.txt
crlnumber = /tmp/test-ca/crlnumber
default_md = sha256
default_crl_days = 7
CACNF
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout /tmp/test-ca/ca.key -out /tmp/test-ca/ca.crt -days 30 \
    -subj "/CN=Sentinel Podman Test CA" 2>/dev/null
openssl ca -config /tmp/test-ca/ca.cnf -gencrl \
    -keyfile /tmp/test-ca/ca.key -cert /tmp/test-ca/ca.crt \
    -out /tmp/test-ca/test.crl.pem 2>/dev/null
openssl crl -inform PEM -outform DER -in /tmp/test-ca/test.crl.pem -out /tmp/test-ca/test.crl

"${BIN}" trust crl-install --verify-ca /tmp/test-ca/ca.crt --json /tmp/test-ca/test.crl > /tmp/crl_install.json
grep -q '"ok": true' /tmp/crl_install.json
grep -q '"signature_verified": true' /tmp/crl_install.json
test -f /etc/sssd/pki/sssd_auth_crl.pem

# Wrong CA (DoD CA DB) MUST fail signature verification on our test CRL.
if "${BIN}" trust crl-install --verify-ca /etc/sssd/pki/sssd_auth_ca_db.pem --json /tmp/test-ca/test.crl >/dev/null 2>&1; then
    echo "ERROR: CRL install unexpectedly succeeded with wrong verifying CA" >&2
    exit 1
fi

echo "=== [4/8] OpenSSH Server (Real sshd -t / sshd -T beating 50-cloud-init.conf) ==="
mkdir -p /run/sshd /etc/ssh/sshd_config.d
ssh-keygen -A >/dev/null 2>&1
printf 'PasswordAuthentication yes\n' > /etc/ssh/sshd_config.d/50-cloud-init.conf
"${BIN}" ssh init-server --mode local-keys --disable-passwords --json > /tmp/ssh_local.json
grep -q '"ok": true' /tmp/ssh_local.json
SSHD_T="$(sshd -T)"
grep -iq '^passwordauthentication no$' <<< "${SSHD_T}"
grep -iq '^pubkeyauthentication yes$' <<< "${SSHD_T}"
grep -iq '^authorizedkeysfile .*/etc/ssh/authorized_keys/%u' <<< "${SSHD_T}"

"${BIN}" ssh init-server --mode sssd --disable-passwords --json > /tmp/ssh_sssd.json
grep -q '"ok": true' /tmp/ssh_sssd.json
SSHD_T="$(sshd -T)"
grep -iq '^authorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys$' <<< "${SSHD_T}"
grep -iq '^authorizedkeyscommanduser nobody$' <<< "${SSHD_T}"

echo "=== [5/8] Remote CAC Sudo (Real visudo -cf + PAM module + Fail-Closed Dir Check) ==="
useradd -m testadmin 2>/dev/null || true
install -d -m 0777 -o root -g root /etc/ssh/authorized_keys
# World-writable /etc/ssh/authorized_keys MUST be refused in local-keys mode!
if "${BIN}" ssh enable-remote-sudo --mode local-keys --json >/dev/null 2>&1; then
    echo "ERROR: enable-remote-sudo unexpectedly accepted world-writable /etc/ssh/authorized_keys" >&2
    exit 1
fi
chmod 0755 /etc/ssh/authorized_keys
printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockTestKeyForPodmanVerification testadmin@cac\n' > /etc/ssh/authorized_keys/testadmin
chmod 0644 /etc/ssh/authorized_keys/testadmin

"${BIN}" ssh enable-remote-sudo --mode local-keys --json > /tmp/sudo_local.json
grep -q '"ok": true' /tmp/sudo_local.json
visudo -cf /etc/sudoers.d/90-sentinel-cac
grep -q 'pam_ssh_agent_auth.so' /etc/pam.d/sudo
grep -q '/etc/ssh/authorized_keys/%u' /etc/pam.d/sudo

"${BIN}" ssh enable-remote-sudo --mode sssd --json > /tmp/sudo_sssd.json
grep -q '"ok": true' /tmp/sudo_sssd.json
grep -q 'authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys' /etc/pam.d/sudo
# Ensure re-running replaced rather than duplicated Sentinel markers.
MARKER_CNT="$(grep -c 'BEGIN SENTINEL REMOTE SUDO' /etc/pam.d/sudo)"
if [ "${MARKER_CNT}" -ne 1 ]; then
    echo "ERROR: expected exactly 1 Sentinel PAM block in /etc/pam.d/sudo, got ${MARKER_CNT}" >&2
    exit 1
fi

"${BIN}" ssh disable-remote-sudo --json > /tmp/sudo_disable.json
grep -q '"ok": true' /tmp/sudo_disable.json
test ! -e /etc/sudoers.d/90-sentinel-cac
if grep -q 'SENTINEL REMOTE SUDO' /etc/pam.d/sudo; then
    echo "ERROR: Sentinel markers remained in /etc/pam.d/sudo after disable" >&2
    exit 1
fi

echo "=== [6/8] Host SSSD + PAM Logon (Real sssctl config-check + authselect / pam-auth-update) ==="
# Preserve stock distro ownership/mode on /etc/sssd and /etc/sssd/conf.d
# (sssd:sssd 0700/0711 on Rocky 9; root:root 0700 on Ubuntu 24.04).
if [ ! -d /etc/sssd/conf.d ]; then
    install -d -m 0700 -o root -g root /etc/sssd/conf.d
fi
cat > /etc/sssd/sssd.conf <<'SSSDCONF'
[sssd]
services = nss, pam, sudo
config_file_version = 2
SSSDCONF
chmod 0600 /etc/sssd/sssd.conf

"${BIN}" host configure --mode local --user testadmin --edipi 1234567890 --ocsp-policy soft-ocsp --no-restart --json > /tmp/host_cfg.json
grep -q '"ok": true' /tmp/host_cfg.json
test -f /etc/sssd/conf.d/90-sentinel-cac.conf
PERM="$(stat -c '%a' /etc/sssd/conf.d/90-sentinel-cac.conf)"
if [ "${PERM}" != "600" ]; then
    echo "ERROR: expected 600 on 90-sentinel-cac.conf, got ${PERM}" >&2
    exit 1
fi
# Verify union-merge preserved pre-existing `sudo` and added `ssh` and `ifp`.
grep -q 'services = .*sudo.*ssh.*ifp' /etc/sssd/conf.d/90-sentinel-cac.conf
sssctl config-check

if [ "${DISTRO_MODE}" = "rocky9" ]; then
    AUTHSELECT_CUR="$(authselect current)"
    grep -q 'with-smartcard' <<< "${AUTHSELECT_CUR}"
else
    grep -q 'pam_sss.so.*try_cert_auth' /etc/pam.d/common-auth
fi

# Switch to air-gapped CRL-only OCSP policy and re-validate with real sssctl config-check.
"${BIN}" host ocsp-policy --policy crl-only --no-restart --json > /tmp/host_ocsp.json
grep -q '"ok": true' /tmp/host_ocsp.json
grep -q 'no_ocsp, crl_file=/etc/sssd/pki/sssd_auth_crl.pem, soft_crl' /etc/sssd/conf.d/90-sentinel-cac.conf
sssctl config-check

echo "=== [7/8] Cockpit CAC + Polkit PC/SC + Live Doctor ==="
mkdir -p /etc/cockpit /etc/polkit-1/rules.d
"${BIN}" host enable-cockpit-cac --disable-passwords --json > /tmp/cockpit_on.json
grep -q 'ClientCertAuthentication = yes' /etc/cockpit/cockpit.conf
grep -q 'action = none' /etc/cockpit/cockpit.conf

ADMIN_GROUP="wheel"
if [ "${DISTRO_MODE}" = "ubuntu" ]; then
    ADMIN_GROUP="sudo"
fi
"${BIN}" host polkit-pcsc --group "${ADMIN_GROUP}" --json > /tmp/polkit_on.json
grep -q "subject.local && subject.active && subject.isInGroup(\"${ADMIN_GROUP}\")" /etc/polkit-1/rules.d/90-sentinel-pcsc.rules

# Run live 14-check doctor while fully configured!
"${BIN}" doctor --json > /tmp/doctor_live.json
grep -q '"healthy": true' /tmp/doctor_live.json

# Verify Cockpit disable preserves [Basic] action = none unless --restore-passwords.
"${BIN}" host disable-cockpit-cac --json > /tmp/cockpit_off1.json
grep -q 'action = none' /etc/cockpit/cockpit.conf
"${BIN}" host disable-cockpit-cac --restore-passwords --json > /tmp/cockpit_off2.json
if grep -q 'action = none' /etc/cockpit/cockpit.conf; then
    echo "ERROR: expected --restore-passwords to remove [Basic] action = none" >&2
    exit 1
fi
"${BIN}" host polkit-pcsc-rollback --json > /tmp/polkit_off.json
test ! -e /etc/polkit-1/rules.d/90-sentinel-pcsc.rules

echo "=== [8/8] Symmetrical Rollback + Dread Ledger Hash-Chain Verification ==="
"${BIN}" host rollback --no-restart --json > /tmp/host_rb.json
grep -q '"ok": true' /tmp/host_rb.json
test ! -e /etc/sssd/conf.d/90-sentinel-cac.conf
if [ "${DISTRO_MODE}" = "rocky9" ]; then
    AUTHSELECT_CUR="$(authselect current)"
    if grep -q 'with-smartcard' <<< "${AUTHSELECT_CUR}"; then
        echo "ERROR: authselect with-smartcard still enabled after rollback" >&2
        exit 1
    fi
else
    if grep -q 'try_cert_auth' /etc/pam.d/common-auth; then
        echo "ERROR: try_cert_auth still present in /etc/pam.d/common-auth after rollback" >&2
        exit 1
    fi
fi

"${BIN}" trust rollback --json > /tmp/trust_rb.json
grep -q '"ok": true' /tmp/trust_rb.json

"${BIN}" audit verify --json > /tmp/audit_verify.json
cat /tmp/audit_verify.json
grep -q '"valid": true' /tmp/audit_verify.json

echo "=== [PASS] ALL 8 LIVE E2E STAGES SUCCEEDED ON ${DISTRO_MODE}! ==="
EOF
)"

run_ubuntu() {
    echo ">>> Running live E2E suite in Ubuntu 24.04 LTS container..."
    if [ ! -x "${REPO_ROOT}/target/release/sentinel" ]; then
        echo "ERROR: build release binary first (cargo build --offline --release -p sentinel-cli)" >&2
        exit 1
    fi
    podman run --rm -i --security-opt label=disable \
        -v "${REPO_ROOT}/target/release/sentinel:/usr/bin/sentinel:ro" \
        -v "${REPO_ROOT}/pki:/usr/share/sentinel/pki:ro" \
        docker.io/library/ubuntu:24.04 \
        bash -c "export DEBIAN_FRONTEND=noninteractive && \
                 apt-get update -qq && \
                 apt-get install -y -qq --no-install-recommends \
                     ca-certificates openssl openssh-server sudo \
                     sssd sssd-tools libpam-sss libpam-ssh-agent-auth >/dev/null && \
                 bash -s ubuntu" <<< "${INNER_SCRIPT}"
}

run_rocky9() {
    echo ">>> Building Rocky 9 (glibc 2.34) binary and running live E2E suite in Rocky Linux 9 container..."
    local cargo_home="${CARGO_HOME:-${HOME}/.cargo}"
    podman run --rm -i --security-opt label=disable \
        -v "${REPO_ROOT}:/src:ro" \
        -v "${cargo_home}:/root/.cargo:ro" \
        quay.io/rockylinux/rockylinux:9 \
        bash -c "dnf install -y -q \
                     ca-certificates openssl openssh-server sudo \
                     sssd sssd-tools authselect pam_ssh_agent_auth \
                     cargo rust gcc >/dev/null && \
                 mkdir -p /build && cp -a /src/Cargo.toml /src/Cargo.lock /src/crates /build/ && \
                 (cd /build && cargo build --offline --release -p sentinel-cli) && \
                 install -m 0755 /build/target/release/sentinel /usr/bin/sentinel && \
                 mkdir -p /usr/share/sentinel && cp -a /src/pki /usr/share/sentinel/pki && \
                 bash -s rocky9" <<< "${INNER_SCRIPT}"
}

case "${TARGET}" in
    ubuntu)
        run_ubuntu
        ;;
    rocky9)
        run_rocky9
        ;;
    all)
        run_ubuntu
        run_rocky9
        ;;
    *)
        echo "Usage: $0 [ubuntu|rocky9|all]" >&2
        exit 2
        ;;
esac
