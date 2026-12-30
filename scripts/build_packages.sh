#!/usr/bin/env bash
# Build local installable RPM (Rocky/RHEL 9+ el9, glibc 2.34) and DEB (Ubuntu 22.04/24.04+, Debian 12+)
# packages for both `sentinel-core` and `sentinel-dod-pki` into ./dist/ using Podman.
#
# Output artifacts:
#   dist/sentinel-dod-pki-2026.12.29-1.el9.noarch.rpm
#   dist/sentinel-core-0.1.0-1.el9.x86_64.rpm
#   dist/sentinel-dod-pki_2026.12.29-1_all.deb
#   dist/sentinel-core_0.1.0-1_amd64.deb
#   dist/SHA256SUMS
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
CORE_VER="0.1.0"
PKI_VER="2026.12.29"

if ! command -v podman >/dev/null 2>&1; then
    echo "ERROR: podman is required to build clean-room RPM and DEB packages." >&2
    exit 1
fi

mkdir -p "${DIST_DIR}"
rm -f "${DIST_DIR}"/sentinel-*.rpm "${DIST_DIR}"/sentinel-*.deb "${DIST_DIR}/SHA256SUMS" "${DIST_DIR}/sentinel-el9-bin"

echo "=== [1/3] Building Rocky Linux 9 (glibc 2.34) RPMs via rpmbuild ==="
podman run --rm --security-opt label=disable \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${CARGO_HOME_DIR}:/root/.cargo:ro" \
    -v "${DIST_DIR}:/out:rw" \
    quay.io/rockylinux/rockylinux:9 \
    bash -ceu "
        dnf install -y -q rpm-build cargo rust gcc tar gzip >/dev/null
        mkdir -p /tmp/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} /tmp/stage

        # 1. Source tarball for sentinel-core (offline build using mounted cargo cache)
        mkdir -p /tmp/stage/sentinel-${CORE_VER}
        cp -a /src/Cargo.toml /src/Cargo.lock /src/crates /src/LICENSE /src/README.md /tmp/stage/sentinel-${CORE_VER}/
        tar -C /tmp/stage -czf /tmp/rpmbuild/SOURCES/sentinel-core-${CORE_VER}.tar.gz sentinel-${CORE_VER}

        # 2. Source tarball for sentinel-dod-pki
        mkdir -p /tmp/stage/sentinel-dod-pki-${PKI_VER}
        cp -a /src/pki /src/LICENSE /tmp/stage/sentinel-dod-pki-${PKI_VER}/
        tar -C /tmp/stage -czf /tmp/rpmbuild/SOURCES/sentinel-dod-pki-${PKI_VER}.tar.gz sentinel-dod-pki-${PKI_VER}

        cp /src/packaging/rpm/sentinel-core.spec /tmp/rpmbuild/SPECS/
        cp /src/packaging/rpm/sentinel-dod-pki.spec /tmp/rpmbuild/SPECS/

        # Force offline build using mounted /root/.cargo cache
        export CARGO_NET_OFFLINE=true
        rpmbuild --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel-dod-pki.spec
        rpmbuild --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel-core.spec

        cp /tmp/rpmbuild/RPMS/noarch/sentinel-dod-pki-*.rpm /out/
        cp /tmp/rpmbuild/RPMS/x86_64/sentinel-core-*.rpm /out/
        # Export the glibc 2.34 binary so the DEB package runs on Ubuntu 22.04, Ubuntu 24.04, and Debian 12+
        install -m 0755 /tmp/rpmbuild/BUILD/sentinel-${CORE_VER}/target/release/sentinel /out/sentinel-el9-bin
    "

echo "=== [2/3] Building Debian/Ubuntu DEBs (glibc >= 2.34 compatible) ==="
podman run --rm --security-opt label=disable \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${DIST_DIR}:/out:rw" \
    docker.io/library/ubuntu:24.04 \
    bash -ceu "
        # 1. Build sentinel-dod-pki (Architecture: all)
        PKI_ROOT=/tmp/deb-pki
        mkdir -p \"\${PKI_ROOT}/DEBIAN\" \
                 \"\${PKI_ROOT}/usr/share/sentinel/pki/dod/roots\" \
                 \"\${PKI_ROOT}/usr/share/sentinel/pki/dod/intermediates\" \
                 \"\${PKI_ROOT}/usr/share/doc/sentinel-dod-pki\"
        install -m 0644 /src/pki/dod/manifest.json \"\${PKI_ROOT}/usr/share/sentinel/pki/dod/manifest.json\"
        install -m 0644 /src/pki/dod/roots/*.crt \"\${PKI_ROOT}/usr/share/sentinel/pki/dod/roots/\"
        install -m 0644 /src/pki/dod/intermediates/*.crt \"\${PKI_ROOT}/usr/share/sentinel/pki/dod/intermediates/\"
        install -m 0644 /src/LICENSE \"\${PKI_ROOT}/usr/share/doc/sentinel-dod-pki/copyright\"
        PKI_SIZE=\$(du -sk \"\${PKI_ROOT}/usr\" | awk '{print \$1}')
        cat > \"\${PKI_ROOT}/DEBIAN/control\" <<EOF
Package: sentinel-dod-pki
Version: ${PKI_VER}-1
Architecture: all
Maintainer: CodeFXR <support@codefxr.com>
Installed-Size: \${PKI_SIZE}
Section: misc
Priority: optional
Homepage: https://github.com/CodeFXR/Sentinel
Description: DoD PKI Root and Intermediate CA trust bundle for Sentinel
 Versioned DoD PKI trust anchor and intermediate CA certificate bundle packaged
 independently of Sentinel binaries.
EOF
        dpkg-deb --build --root-owner-group \"\${PKI_ROOT}\" \"/out/sentinel-dod-pki_${PKI_VER}-1_all.deb\"

        # 2. Build sentinel-core (Architecture: amd64, glibc >= 2.34)
        CORE_ROOT=/tmp/deb-core
        mkdir -p \"\${CORE_ROOT}/DEBIAN\" \
                 \"\${CORE_ROOT}/usr/bin\" \
                 \"\${CORE_ROOT}/var/log/sentinel\" \
                 \"\${CORE_ROOT}/etc/sentinel\" \
                 \"\${CORE_ROOT}/usr/share/doc/sentinel-core\"
        install -m 0755 /out/sentinel-el9-bin \"\${CORE_ROOT}/usr/bin/sentinel\"
        chmod 0750 \"\${CORE_ROOT}/var/log/sentinel\"
        chmod 0755 \"\${CORE_ROOT}/etc/sentinel\"
        install -m 0644 /src/LICENSE \"\${CORE_ROOT}/usr/share/doc/sentinel-core/copyright\"
        install -m 0644 /src/README.md \"\${CORE_ROOT}/usr/share/doc/sentinel-core/README.md\"
        CORE_SIZE=\$(du -sk \"\${CORE_ROOT}/usr\" | awk '{print \$1}')
        cat > \"\${CORE_ROOT}/DEBIAN/control\" <<EOF
Package: sentinel-core
Version: ${CORE_VER}-1
Architecture: amd64
Maintainer: CodeFXR <support@codefxr.com>
Installed-Size: \${CORE_SIZE}
Depends: libc6 (>= 2.34), openssl
Recommends: sentinel-dod-pki, opensc, p11-kit, pcscd, sssd
Section: admin
Priority: optional
Homepage: https://github.com/CodeFXR/Sentinel
Description: Headless DoD CAC/PIV authentication, trust, and diagnostics engine
 Sentinel Core provides the headless native Rust CLI (sentinel) for DoD Common
 Access Card (CAC) and federal PIV management on Linux servers and workstations
 with zero desktop GUI dependencies.
EOF
        dpkg-deb --build --root-owner-group \"\${CORE_ROOT}\" \"/out/sentinel-core_${CORE_VER}-1_amd64.deb\"
    "

rm -f "${DIST_DIR}/sentinel-el9-bin"

echo "=== [3/3] Generating SHA256SUMS ==="
(cd "${DIST_DIR}" && sha256sum ./*.rpm ./*.deb > SHA256SUMS)
ls -lh "${DIST_DIR}"
cat "${DIST_DIR}/SHA256SUMS"
