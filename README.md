<div align="center">
  <img src="assets/sentinel.png" alt="Sentinel logo" width="180" />

  <h1>Sentinel</h1>

  <p>
    <strong>Enterprise DoD CAC and PIV authentication, trust, and smart card tooling for Linux servers and workstations.</strong>
  </p>
</div>

## Status

Phase 1 and Phase 2 (`v0.2` headless server and enterprise host logon) are complete, dual-audited, and live-verified inside Rocky Linux 9 and Ubuntu 24.04 LTS Podman containers.

## Architecture

Sentinel splits into three independently installable packages with strict dependency boundaries:

| Package | Target hosts | Purpose | Runtime footprint |
| --- | --- | --- | --- |
| `sentinel-dod-pki` | Servers and workstations | Versioned DoD Root CAs and DISA PKI trust bundle (`noarch` data package) | Data files only (`/usr/share/sentinel/pki/dod/`) |
| `sentinel-core` | Servers and workstations | Headless `/usr/bin/sentinel` CLI, diagnostics, trust, offline CRL cache, card/PIN, OpenSSH/remote-sudo, SSSD/PAM host logon, Cockpit CAC, Polkit PC/SC, and hash-chained security audit engine | Pure Rust, `libc`-only (1.3 MB release binary; zero GUI, X11, Wayland, or Polkit dependencies) |
| `sentinel` *(Phase 3)* | Workstations only | Optional Slint desktop interface, browser/Omnissa Horizon integration, and lock-on-removal | Depends on `sentinel-core` and `sentinel-dod-pki` |

## Active Commands (`sentinel-core`)

| Command | Capability |
| --- | --- |
| `sentinel status [--json]` | Platform tier, FIPS 140-3 posture, SSSD local-domain mode, FHS layout, and audit chain status |
| `sentinel doctor [--json]` | 14-check diagnostics: Tier-1 OS, FIPS OpenSSL 3 provider, DoD PKI integrity, `pcscd` + `/proc/*/maps` holders, Polkit PC/SC denials, OpenSC CVE baseline, `opensc.conf` SSSD cache check, `p11-kit` module hygiene, GnuPG `scdaemon`, SSH/remote-sudo (`pam_ssh_agent_auth` and `pam_rssh`), SSSD `p11_child`, SSSD drop-in permissions, Cockpit CAC, and audit chain |
| `sentinel trust status\|verify\|install\|rollback\|import\|crl-install` | Root-anchored DoD PKI lifecycle with isolated OpenSSL chain verification (`-no-CAfile -no-CApath -no-CAstore`), `DoD_Root_CA_4` ASN.1 compatibility, single-root expiry survival, `.p7b`/PEM import, `--sssd-ca-db`, offline DER/multi-CRL PEM validation and signature verification (`crl-install`), and automatic rollback |
| `sentinel card readers\|info\|export\|pin-status\|pin-change` | Multi-reader PC/SC engine (no YubiKey shadowing), Discovery `0x7E` PIN policy, CHUID Tag `0x34` GUID, 5-bit BCD FASC-N with LRC check, PIV + retired key slots (`0x5FC10C`), 64 KiB capped GZIP decompression, and page-isolated `PinBuffer` PIN change |
| `sentinel ssh export-key\|init-client\|init-server\|enable-remote-sudo\|disable-remote-sudo` | Host-scoped workstation `PKCS11Provider` drop-ins (wildcards rejected), `05-sentinel-cac.conf` SSH server config with `sshd -t` + effective `sshd -T` validation and rollback, and hardened `visudo -cf` + `pam_ssh_agent_auth` (RHEL 9 / Rocky 9 / Ubuntu) or `pam_rssh` (RHEL 10 / Fedora 42+) remote `sudo` preserving password fallback |
| `sentinel host configure\|rollback\|ocsp-policy\|enable-cockpit-cac\|disable-cockpit-cac\|polkit-pcsc\|polkit-pcsc-rollback` | AD/IdM/local SSSD + PAM smart card logon with union-merged `services`/`domains`, anchored POSIX ERE certmaps, `sssctl config-check`, strict `p11_child --pre` stdout validation, RHEL `authselect` / Ubuntu `pam-auth-update` wiring and symmetrical rollback, OCSP/CRL policy tuning (`strict`, `soft-ocsp`, `crl-only`, `disabled`), Cockpit web console CAC auth, and local-active Polkit PC/SC access rules |
| `sentinel audit status\|verify [--json]` | Dread Ledger hash-chained JSONL audit verification across active and `.1` rotated segments |

## Tier-1 Supported Platforms

- Red Hat Enterprise Linux 9 and 10 (plus Rocky Linux 9, AlmaLinux 9, and Fedora 40+)
- Ubuntu 22.04 LTS and 24.04 LTS (plus Debian 12+)

## Building and Testing Locally

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --release -p sentinel-cli
./scripts/check_boundaries.sh target/release/sentinel
./scripts/vm_smoke_test.sh target/release/sentinel ./pki
./scripts/podman_e2e_test.sh all
```

## Security Properties

- Page-isolated `PinBuffer` backed by dedicated anonymous `mmap` + `mlock` + Linux `MADV_DONTDUMP`, fed byte-by-byte via raw `libc::read` from `/dev/tty` (never `std::io::Stdin` heap buffers) and volatile-zeroized strictly before `munlock` + `munmap`.
- Kernel FIPS 140-3 mode (`/proc/sys/crypto/fips_enabled == 1`) routes SHA-256 through a process-cached, root-owned OS `libcrypto.so.3` (`EVP_Digest`) after verifying the OpenSSL 3 FIPS provider is active, failing closed if unavailable.
- Dread Ledger hash-chained JSONL audit log (`0600`, owner UID verification, `O_NOFOLLOW`, `O_NONBLOCK`, dedicated sibling `.lock` file across rotation, 1 MiB `.1` rotation tombstone, missing-active-log tamper detection, and secret-pattern refusal).
- Atomic file mutations pinned via `O_DIRECTORY | O_NOFOLLOW` parent directory descriptors (`openat`, `fchmod`, `fsync`, `renameat`, `unlinkat`, parent `fsync`) and fixed absolute paths for privileged tools.
- No in-app tarball self-updater; all updates ship through signed OS packages and Cosign-verified releases.

> **Disclaimer:** Unofficial open-source software. Not affiliated with, sponsored by, or endorsed by the U.S. Department of Defense (DoD) or the Defense Information Systems Agency (DISA).

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
