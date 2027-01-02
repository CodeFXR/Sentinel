#!/usr/bin/env bash
# Single source of truth for building Sentinel Debian/Ubuntu (.deb) packages.
# Called by BOTH local scripts/build_packages.sh and .github/workflows/release.yml.
#
# Usage:
#   scripts/build_deb_packages.sh <repo_root> <sentinel_bin> <sentinel_gui_bin> <out_dir> [semver]
set -euo pipefail

if [ "$#" -lt 4 ]; then
    echo "Usage: $0 <repo_root> <sentinel_bin> <sentinel_gui_bin> <out_dir> [semver]" >&2
    exit 2
fi

REPO_ROOT="$1"
SENTINEL_BIN="$2"
SENTINEL_GUI_BIN="$3"
OUT_DIR="$4"
SEMVER="${5:-$(awk -F'"' '/^version = /{print $2; exit}' "${REPO_ROOT}/Cargo.toml")}"

# Debian internal package Version uses `~` so pre-releases sort before GA (0.1.0~rc.1-1 < 0.1.0-1).
# Output filenames replace `~` with `.` so GitHub Releases asset names match SHA256SUMS byte-for-byte.
PKG_VER="${SEMVER//-/\~}"
FILE_VER="${PKG_VER//\~/.}"
PKI_VER="$(awk -F'"' '/"bundle_version"/{print $4; exit}' "${REPO_ROOT}/pki/dod/manifest.json")"
if [ -z "${PKI_VER}" ]; then
    echo "ERROR: could not read bundle_version from ${REPO_ROOT}/pki/dod/manifest.json" >&2
    exit 1
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT
mkdir -p "${OUT_DIR}"

# 1. sentinel-dod-pki (Architecture: all)
PKI_ROOT="${WORK_DIR}/deb-pki"
mkdir -p "${PKI_ROOT}/DEBIAN" \
         "${PKI_ROOT}/usr/share/sentinel/pki/dod/roots" \
         "${PKI_ROOT}/usr/share/sentinel/pki/dod/intermediates" \
         "${PKI_ROOT}/usr/share/doc/sentinel-dod-pki"
install -m 0644 "${REPO_ROOT}/pki/dod/manifest.json" "${PKI_ROOT}/usr/share/sentinel/pki/dod/manifest.json"
install -m 0644 "${REPO_ROOT}/pki/dod/roots/"*.crt "${PKI_ROOT}/usr/share/sentinel/pki/dod/roots/"
install -m 0644 "${REPO_ROOT}/pki/dod/intermediates/"*.crt "${PKI_ROOT}/usr/share/sentinel/pki/dod/intermediates/"
install -m 0644 "${REPO_ROOT}/LICENSE" "${PKI_ROOT}/usr/share/doc/sentinel-dod-pki/copyright"
install -m 0644 "${REPO_ROOT}/NOTICE" "${PKI_ROOT}/usr/share/doc/sentinel-dod-pki/NOTICE"
PKI_SIZE="$(du -sk "${PKI_ROOT}/usr" | awk '{print $1}')"
cat > "${PKI_ROOT}/DEBIAN/control" <<EOF
Package: sentinel-dod-pki
Version: ${PKI_VER}-1
Architecture: all
Maintainer: CodeFXR <support@codefxr.com>
Installed-Size: ${PKI_SIZE}
Section: misc
Priority: optional
Homepage: https://github.com/CodeFXR/Sentinel
Description: DoD PKI Root and Intermediate CA trust bundle for Sentinel
 Versioned DoD PKI trust anchor and intermediate CA certificate bundle packaged
 independently of Sentinel binaries.
EOF
dpkg-deb --build --root-owner-group "${PKI_ROOT}" "${OUT_DIR}/sentinel-dod-pki_${PKI_VER}-1_all.deb"

# 2. sentinel-core (Architecture: amd64, headless CLI)
CORE_ROOT="${WORK_DIR}/deb-core"
mkdir -p "${CORE_ROOT}/DEBIAN" \
         "${CORE_ROOT}/usr/bin" \
         "${CORE_ROOT}/var/log/sentinel" \
         "${CORE_ROOT}/etc/sentinel" \
         "${CORE_ROOT}/usr/share/doc/sentinel-core"
install -m 0755 "${SENTINEL_BIN}" "${CORE_ROOT}/usr/bin/sentinel"
chmod 0750 "${CORE_ROOT}/var/log/sentinel"
chmod 0755 "${CORE_ROOT}/etc/sentinel"
install -m 0644 "${REPO_ROOT}/LICENSE" "${CORE_ROOT}/usr/share/doc/sentinel-core/copyright"
install -m 0644 "${REPO_ROOT}/NOTICE" "${CORE_ROOT}/usr/share/doc/sentinel-core/NOTICE"
install -m 0644 "${REPO_ROOT}/README.md" "${CORE_ROOT}/usr/share/doc/sentinel-core/README.md"
CORE_SIZE="$(du -sk "${CORE_ROOT}/usr" | awk '{print $1}')"
# PC/SC, OpenSC, and SSSD stay Recommends so headless servers using only SSH authorized_keys, remote-sudo, or trust commands stay minimal.
cat > "${CORE_ROOT}/DEBIAN/control" <<EOF
Package: sentinel-core
Version: ${PKG_VER}-1
Architecture: amd64
Maintainer: CodeFXR <support@codefxr.com>
Installed-Size: ${CORE_SIZE}
Depends: libc6 (>= 2.34), openssl
Recommends: sentinel-dod-pki, pcscd, libpcsclite1, opensc, opensc-pkcs11, p11-kit, sssd, ca-certificates
Section: admin
Priority: optional
Homepage: https://github.com/CodeFXR/Sentinel
Description: Headless DoD CAC/PIV authentication, trust, and diagnostics engine
 Sentinel Core provides the headless native Rust CLI (sentinel) for DoD Common
 Access Card (CAC) and federal PIV management on Linux servers and workstations
 with zero desktop GUI dependencies.
EOF
dpkg-deb --build --root-owner-group "${CORE_ROOT}" "${OUT_DIR}/sentinel-core_${FILE_VER}-1_amd64.deb"

# 3. sentinel (Desktop GUI, Architecture: amd64)
GUI_ROOT="${WORK_DIR}/deb-gui"
mkdir -p "${GUI_ROOT}/DEBIAN" \
         "${GUI_ROOT}/usr/bin" \
         "${GUI_ROOT}/usr/share/applications" \
         "${GUI_ROOT}/usr/share/doc/sentinel"
install -m 0755 "${SENTINEL_GUI_BIN}" "${GUI_ROOT}/usr/bin/sentinel-gui"
install -m 0644 "${REPO_ROOT}/packaging/desktop/sentinel-gui.desktop" "${GUI_ROOT}/usr/share/applications/sentinel-gui.desktop"
for sz in 48 64 96 128 256; do
    install -D -m 0644 "${REPO_ROOT}/assets/icons/sentinel-${sz}.png" \
        "${GUI_ROOT}/usr/share/icons/hicolor/${sz}x${sz}/apps/sentinel-gui.png"
done
install -m 0644 "${REPO_ROOT}/LICENSE" "${GUI_ROOT}/usr/share/doc/sentinel/copyright"
install -m 0644 "${REPO_ROOT}/NOTICE" "${GUI_ROOT}/usr/share/doc/sentinel/NOTICE"
install -m 0644 "${REPO_ROOT}/README.md" "${GUI_ROOT}/usr/share/doc/sentinel/README.md"
GUI_SIZE="$(du -sk "${GUI_ROOT}/usr" | awk '{print $1}')"
# Hard-require EGL/GL so Slint's primary FemtoVG renderer works even with --no-install-recommends (software renderer remains fallback).
# pinentry and libnss3-tools stay Recommends: GUI has a built-in fallback PIN dialog, and browser NSS setup is optional.
cat > "${GUI_ROOT}/DEBIAN/control" <<EOF
Package: sentinel
Version: ${PKG_VER}-1
Architecture: amd64
Maintainer: CodeFXR <support@codefxr.com>
Installed-Size: ${GUI_SIZE}
Depends: sentinel-core (= ${PKG_VER}-1), sentinel-dod-pki, libc6 (>= 2.34), libxkbcommon0, libfontconfig1, libwayland-client0 | libx11-6, libegl1 | libgl1
Recommends: pinentry-gnome3 | pinentry-qt, libnss3-tools
Section: utils
Priority: optional
Homepage: https://github.com/CodeFXR/Sentinel
Description: Native desktop DoD CAC and smart card manager for Linux workstations
 Sentinel provides the native desktop workstation application (sentinel-gui)
 for DoD Common Access Card (CAC) and PIV smart cards on Linux.
EOF
dpkg-deb --build --root-owner-group "${GUI_ROOT}" "${OUT_DIR}/sentinel_${FILE_VER}-1_amd64.deb"
