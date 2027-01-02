#!/usr/bin/env bash
# Build clean-room RPM (Rocky/RHEL 9+ el9, glibc 2.34) and DEB (Ubuntu 22.04/24.04+, Debian 12+)
# packages plus portable Linux amd64 tarballs for all 3 Sentinel packages into ./dist/ using Podman.
#
# Security invariants:
# - Never mounts host ~/.cargo (which may contain crates.io credentials) into build containers;
#   stages only registry cache/index into an isolated temporary directory without credentials.
# - Single-sources PKI_VER from pki/dod/manifest.json and delegates DEB creation to
#   scripts/build_deb_packages.sh so local and CI packaging never drift.
# - Normalizes `~` -> `.` in output RPM/DEB filenames while keeping internal RPM/DEB Version
#   fields sortable (`0.1.0~rc.1`), matching GitHub Releases asset names byte-for-byte.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
HOST_CARGO_HOME="${CARGO_HOME:-${HOME}/.cargo}"
SEMVER="${1:-$(awk -F'"' '/^version = /{print $2; exit}' "${REPO_ROOT}/Cargo.toml")}"
PKG_VER="${SEMVER//-/\~}"
PKI_VER="$(awk -F'"' '/"bundle_version"/{print $4; exit}' "${REPO_ROOT}/pki/dod/manifest.json")"

ROCKY9_IMAGE="quay.io/rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4"
UBUNTU24_IMAGE="docker.io/library/ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09"
RUST_VER="1.101.0"
RUST_TARBALL="rust-${RUST_VER}-x86_64-unknown-linux-gnu.tar.xz"
RUST_SHA256="1ca5a637c974ee38f38baf6d2bc697d87dc9c221579982d00b44a179f67a8858"

if ! command -v podman >/dev/null 2>&1; then
    echo "ERROR: podman is required to build clean-room RPM and DEB packages." >&2
    exit 1
fi
if [ -z "${PKI_VER}" ]; then
    echo "ERROR: could not read bundle_version from pki/dod/manifest.json" >&2
    exit 1
fi

# Stage ONLY registry cache/index (never ~/.cargo/credentials*) into a temporary dir.
SAFE_CARGO_STAGE="$(mktemp -d)"
trap 'rm -rf "${SAFE_CARGO_STAGE}"' EXIT
if [ -d "${HOST_CARGO_HOME}/registry" ]; then
    mkdir -p "${SAFE_CARGO_STAGE}/registry"
    for sub in cache index src; do
        if [ -d "${HOST_CARGO_HOME}/registry/${sub}" ]; then
            cp -a "${HOST_CARGO_HOME}/registry/${sub}" "${SAFE_CARGO_STAGE}/registry/"
        fi
    done
fi

mkdir -p "${DIST_DIR}"
rm -f "${DIST_DIR}"/sentinel-*.rpm "${DIST_DIR}"/sentinel-*.deb \
      "${DIST_DIR}"/sentinel_*.deb "${DIST_DIR}"/sentinel-*.tar.gz \
      "${DIST_DIR}/SHA256SUMS" "${DIST_DIR}/sentinel-el9-bin" "${DIST_DIR}/sentinel-gui-el9-bin"

echo "=== [1/3] Building Rocky Linux 9 (glibc 2.34) RPMs via rpmbuild (${PKG_VER}, PKI ${PKI_VER}) ==="
podman run --rm --security-opt label=disable \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${SAFE_CARGO_STAGE}:/cargo-cache:ro" \
    -v "${DIST_DIR}:/out:rw" \
    "${ROCKY9_IMAGE}" \
    bash -ceu "
        dnf install -y -q rpm-build gcc tar xz gzip ca-certificates curl-minimal >/dev/null
        curl --proto '=https' --tlsv1.2 -sSf -o \"/tmp/${RUST_TARBALL}\" \
            \"https://static.rust-lang.org/dist/${RUST_TARBALL}\"
        echo \"${RUST_SHA256}  /tmp/${RUST_TARBALL}\" | sha256sum -c -
        tar -C /tmp -xJf \"/tmp/${RUST_TARBALL}\"
        \"/tmp/rust-${RUST_VER}-x86_64-unknown-linux-gnu/install.sh\" \
            --prefix=/usr/local --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu >/dev/null
        export PATH=\"/usr/local/bin:\${PATH}\"
        export CARGO_HOME=/cargo-cache
        export CARGO_NET_OFFLINE=true

        mkdir -p /tmp/rpmbuild/{BUILD,RPMS,SOURCES,SPECS,SRPMS} /tmp/stage

        mkdir -p \"/tmp/stage/sentinel-${PKG_VER}\"
        cp -a /src/Cargo.toml /src/Cargo.lock /src/crates /src/assets /src/packaging /src/LICENSE /src/NOTICE /src/README.md \"/tmp/stage/sentinel-${PKG_VER}/\"
        rm -rf \"/tmp/stage/sentinel-${PKG_VER}/crates/sentinel-gui/target\"
        tar -C /tmp/stage -czf \"/tmp/rpmbuild/SOURCES/sentinel-core-${PKG_VER}.tar.gz\" \"sentinel-${PKG_VER}\"
        cp \"/tmp/rpmbuild/SOURCES/sentinel-core-${PKG_VER}.tar.gz\" \"/tmp/rpmbuild/SOURCES/sentinel-${PKG_VER}.tar.gz\"

        mkdir -p \"/tmp/stage/sentinel-dod-pki-${PKI_VER}\"
        cp -a /src/pki /src/LICENSE /src/NOTICE \"/tmp/stage/sentinel-dod-pki-${PKI_VER}/\"
        tar -C /tmp/stage -czf \"/tmp/rpmbuild/SOURCES/sentinel-dod-pki-${PKI_VER}.tar.gz\" \"sentinel-dod-pki-${PKI_VER}\"

        sed \"s/^Version:.*/Version:        ${PKG_VER}/\" /src/packaging/rpm/sentinel-core.spec > /tmp/rpmbuild/SPECS/sentinel-core.spec
        sed \"s/^Version:.*/Version:        ${PKG_VER}/\" /src/packaging/rpm/sentinel.spec > /tmp/rpmbuild/SPECS/sentinel.spec
        sed \"s/^Version:.*/Version:        ${PKI_VER}/\" /src/packaging/rpm/sentinel-dod-pki.spec > /tmp/rpmbuild/SPECS/sentinel-dod-pki.spec

        rpmbuild --nodeps --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel-dod-pki.spec
        rpmbuild --nodeps --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel-core.spec
        install -m 0755 \"/tmp/rpmbuild/BUILD/sentinel-${PKG_VER}/target/release/sentinel\" /out/sentinel-el9-bin

        rpmbuild --nodeps --define '_topdir /tmp/rpmbuild' -bb /tmp/rpmbuild/SPECS/sentinel.spec
        install -m 0755 \"/tmp/rpmbuild/BUILD/sentinel-${PKG_VER}/crates/sentinel-gui/target/release/sentinel-gui\" /out/sentinel-gui-el9-bin

        cp /tmp/rpmbuild/RPMS/noarch/sentinel-dod-pki-*.rpm /out/
        cp /tmp/rpmbuild/RPMS/x86_64/sentinel-core-*.rpm /out/
        cp /tmp/rpmbuild/RPMS/x86_64/sentinel-[0-9]*.rpm /out/
    "

# Normalize '~' -> '.' in RPM filenames so GitHub Releases asset names match SHA256SUMS.
for f in "${DIST_DIR}"/*~*.rpm; do
    [ -e "${f}" ] || continue
    mv "${f}" "${f//\~/.}"
done

echo "=== [2/3] Building Debian/Ubuntu DEBs and portable tarballs ==="
podman run --rm --security-opt label=disable \
    -v "${REPO_ROOT}:/src:ro" \
    -v "${DIST_DIR}:/out:rw" \
    "${UBUNTU24_IMAGE}" \
    bash /src/scripts/build_deb_packages.sh /src /out/sentinel-el9-bin /out/sentinel-gui-el9-bin /out "${SEMVER}"

tar -C "${DIST_DIR}" --transform='s|^sentinel-el9-bin$|sentinel|' \
    -czf "${DIST_DIR}/sentinel-core-${SEMVER}-linux-amd64.tar.gz" sentinel-el9-bin
tar -C "${DIST_DIR}" --transform='s|^sentinel-gui-el9-bin$|sentinel-gui|' \
    -czf "${DIST_DIR}/sentinel-gui-${SEMVER}-linux-amd64.tar.gz" sentinel-gui-el9-bin
rm -f "${DIST_DIR}/sentinel-el9-bin" "${DIST_DIR}/sentinel-gui-el9-bin"

echo "=== [3/3] Generating SHA256SUMS ==="
(cd "${DIST_DIR}" && sha256sum sentinel-*.rpm sentinel-*.deb sentinel_*.deb sentinel-*.tar.gz > SHA256SUMS)
(cd "${DIST_DIR}" && sha256sum -c SHA256SUMS)
ls -lh "${DIST_DIR}"
cat "${DIST_DIR}/SHA256SUMS"
