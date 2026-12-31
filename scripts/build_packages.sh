#!/usr/bin/env bash
# Build clean-room RPM (Rocky/RHEL 9+ el9, glibc 2.34) and DEB (Ubuntu 22.04/24.04+, Debian 12+)
# packages plus portable Linux amd64 tarballs for all 3 Sentinel packages into ./dist/ using Podman.
#
# Output artifacts:
#   dist/sentinel-dod-pki-2026.12.29-1.el9.noarch.rpm
#   dist/sentinel-core-<pkg_ver>-1.el9.x86_64.rpm
#   dist/sentinel-<pkg_ver>-1.el9.x86_64.rpm
#   dist/sentinel-dod-pki_2026.12.29-1_all.deb
#   dist/sentinel-core_<pkg_ver>-1_amd64.deb
#   dist/sentinel_<pkg_ver>-1_amd64.deb
#   dist/sentinel-core-<ver>-linux-amd64.tar.gz
#   dist/sentinel-gui-<ver>-linux-amd64.tar.gz
#   dist/SHA256SUMS
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
CARGO_HOME_DIR="${CARGO_HOME:-${HOME}/.cargo}"
SEMVER="${1:-$(awk -F'"' '/^version = /{print $2; exit}' "${REPO_ROOT}/Cargo.toml")}"
PKG_VER="${SEMVER//-/\~}"
PKI_VER="2026.12.29"

if ! command -v podman >/dev/null 2>&1; then
    echo "ERROR: podman is required to build clean-room RPM and DEB packages." >&2
    exit 1
fi

mkdir -p "${DIST_DIR}"
rm -f "${DIST_DIR}"/sentinel-*.rpm "${DIST_DIR}"/sentinel-*.deb \
      "${DIST_DIR}"/sentinel_*.deb "${DIST_DIR}"/sentinel-*.tar.gz \
      "${DIST_DIR}/SHA256SUMS" "${DIST_DIR}/sentinel-el9-bin" "${DIST_DIR}/sentinel-gui-el9-bin"

echo "=== [1/3] Building Rocky Linux 9 (glibc 2.34) RPMs via rpmbuild (${PKG_VER}) ==="
podman run --rm --security-opt label=disable \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${CARGO_HOME_DIR}:/root/.cargo:ro" \
    -v "${DIST_DIR}:/out:rw" \
    quay.io/rockylinux/rockylinux:9 \
    bash -ceu "
        dnf install -y -q rpm-build cargo rust gcc tar gzip >/dev/null
        mkdir -p /tmp/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} /tmp/stage

        # 1. Source tarball for sentinel-core and sentinel (offline build via mounted cargo cache)
        mkdir -p \"/tmp/stage/sentinel-${PKG_VER}\"
        cp -a /src/Cargo.toml /src/Cargo.lock /src/crates /src/assets /src/packaging /src/LICENSE /src/README.md \"/tmp/stage/sentinel-${PKG_VER}/\"
        rm -rf \"/tmp/stage/sentinel-${PKG_VER}/crates/sentinel-gui/target\"
        tar -C /tmp/stage -czf \"/tmp/rpmbuild/SOURCES/sentinel-core-${PKG_VER}.tar.gz\" \"sentinel-${PKG_VER}\"
        cp \"/tmp/rpmbuild/SOURCES/sentinel-core-${PKG_VER}.tar.gz\" \"/tmp/rpmbuild/SOURCES/sentinel-${PKG_VER}.tar.gz\"

        # 2. Source tarball for sentinel-dod-pki
        mkdir -p \"/tmp/stage/sentinel-dod-pki-${PKI_VER}\"
        cp -a /src/pki /src/LICENSE \"/tmp/stage/sentinel-dod-pki-${PKI_VER}/\"
        tar -C /tmp/stage -czf \"/tmp/rpmbuild/SOURCES/sentinel-dod-pki-${PKI_VER}.tar.gz\" \"sentinel-dod-pki-${PKI_VER}\"

        sed \"s/^Version:.*/Version:        ${PKG_VER}/\" /src/packaging/rpm/sentinel-core.spec > /tmp/rpmbuild/SPECS/sentinel-core.spec
        sed \"s/^Version:.*/Version:        ${PKG_VER}/\" /src/packaging/rpm/sentinel.spec > /tmp/rpmbuild/SPECS/sentinel.spec
        cp /src/packaging/rpm/sentinel-dod-pki.spec /tmp/rpmbuild/SPECS/

        export CARGO_NET_OFFLINE=true
        rpmbuild --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel-dod-pki.spec
        rpmbuild --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel-core.spec
        # Export glibc 2.34 headless binary BEFORE sentinel.spec cleans BUILD/sentinel-${PKG_VER}
        install -m 0755 \"/tmp/rpmbuild/BUILD/sentinel-${PKG_VER}/target/release/sentinel\" /out/sentinel-el9-bin

        rpmbuild --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel.spec
        install -m 0755 \"/tmp/rpmbuild/BUILD/sentinel-${PKG_VER}/crates/sentinel-gui/target/release/sentinel-gui\" /out/sentinel-gui-el9-bin

        cp /tmp/rpmbuild/RPMS/noarch/sentinel-dod-pki-*.rpm /out/
        cp /tmp/rpmbuild/RPMS/x86_64/sentinel-core-*.rpm /out/
        cp /tmp/rpmbuild/RPMS/x86_64/sentinel-[0-9]*.rpm /out/
    "

echo "=== [2/3] Building Debian/Ubuntu DEBs and portable tarballs ==="
podman run --rm --security-opt label=disable \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${DIST_DIR}:/out:rw" \
    docker.io/library/ubuntu:24.04 \
    bash -ceu "
        # 1. sentinel-dod-pki (Architecture: all)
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

        # 2. sentinel-core (Architecture: amd64, glibc >= 2.34)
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
Version: ${PKG_VER}-1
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
        dpkg-deb --build --root-owner-group \"\${CORE_ROOT}\" \"/out/sentinel-core_${PKG_VER}-1_amd64.deb\"

        # 3. sentinel (Desktop GUI, Architecture: amd64, glibc >= 2.34)
        GUI_ROOT=/tmp/deb-gui
        mkdir -p \"\${GUI_ROOT}/DEBIAN\" \
                 \"\${GUI_ROOT}/usr/bin\" \
                 \"\${GUI_ROOT}/usr/share/applications\" \
                 \"\${GUI_ROOT}/usr/share/doc/sentinel\"
        install -m 0755 /out/sentinel-gui-el9-bin \"\${GUI_ROOT}/usr/bin/sentinel-gui\"
        install -m 0644 /src/packaging/desktop/sentinel-gui.desktop \"\${GUI_ROOT}/usr/share/applications/sentinel-gui.desktop\"
        for sz in 48 64 96 128 256; do
            install -D -m 0644 \"/src/assets/icons/sentinel-\${sz}.png\" \
                \"\${GUI_ROOT}/usr/share/icons/hicolor/\${sz}x\${sz}/apps/sentinel-gui.png\"
        done
        install -m 0644 /src/LICENSE \"\${GUI_ROOT}/usr/share/doc/sentinel/copyright\"
        install -m 0644 /src/README.md \"\${GUI_ROOT}/usr/share/doc/sentinel/README.md\"
        GUI_SIZE=\$(du -sk \"\${GUI_ROOT}/usr\" | awk '{print \$1}')
        cat > \"\${GUI_ROOT}/DEBIAN/control\" <<EOF
Package: sentinel
Version: ${PKG_VER}-1
Architecture: amd64
Maintainer: CodeFXR <support@codefxr.com>
Installed-Size: \${GUI_SIZE}
Depends: sentinel-core (= ${PKG_VER}-1), sentinel-dod-pki, libc6 (>= 2.34)
Recommends: pinentry-gnome3 | pinentry-qt, libnss3-tools
Section: utils
Priority: optional
Homepage: https://github.com/CodeFXR/Sentinel
Description: Native desktop DoD CAC and smart card manager for Linux workstations
 Sentinel provides the native desktop workstation application (sentinel-gui)
 for DoD Common Access Card (CAC) and PIV smart cards on Linux.
EOF
        dpkg-deb --build --root-owner-group \"\${GUI_ROOT}\" \"/out/sentinel_${PKG_VER}-1_amd64.deb\"
    "

tar -C "${DIST_DIR}" --transform='s|^sentinel-el9-bin$|sentinel|' \
    -czf "${DIST_DIR}/sentinel-core-${SEMVER}-linux-amd64.tar.gz" sentinel-el9-bin
tar -C "${DIST_DIR}" --transform='s|^sentinel-gui-el9-bin$|sentinel-gui|' \
    -czf "${DIST_DIR}/sentinel-gui-${SEMVER}-linux-amd64.tar.gz" sentinel-gui-el9-bin
rm -f "${DIST_DIR}/sentinel-el9-bin" "${DIST_DIR}/sentinel-gui-el9-bin"

echo "=== [3/3] Generating SHA256SUMS ==="
(cd "${DIST_DIR}" && sha256sum ./*.rpm ./*.deb ./*.tar.gz > SHA256SUMS)
ls -lh "${DIST_DIR}"
cat "${DIST_DIR}/SHA256SUMS"
