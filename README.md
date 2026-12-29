<div align="center">
  <img src="assets/sentinel.png" alt="Sentinel logo" width="180" />

  <h1>Sentinel</h1>

  <p>
    <strong>Enterprise DoD CAC and PIV authentication, trust, and smart card tooling for Linux servers and workstations.</strong>
  </p>
</div>

## Status

Sentinel is undergoing a clean-slate Rust rewrite (Phase 0 complete).

## Architecture

Sentinel splits cleanly into three independently installable packages with strict dependency boundaries:

| Package | Target hosts | Purpose | Runtime footprint |
| --- | --- | --- | --- |
| `sentinel-dod-pki` | Servers and workstations | Versioned DoD Root CAs and DISA PKI trust bundle (`noarch` data package) | Data files only (`/usr/share/sentinel/pki/dod/`) |
| `sentinel-core` | Servers and workstations | Headless `/usr/bin/sentinel` CLI, diagnostics, trust, card/PIN, OpenSSH/remote-sudo, SSSD/PAM, and hash-chained security audit engine | Pure Rust, `libc`-only (zero GUI, X11, Wayland, or Polkit dependencies) |
| `sentinel` *(Phase 3)* | Workstations only | Optional Slint desktop ActivClient interface, browser/Omnissa Horizon integration, and lock-on-removal | Depends on `sentinel-core` and `sentinel-dod-pki` |

## Tier-1 Supported Platforms

- Red Hat Enterprise Linux 9 and 10 (plus Rocky Linux 9, AlmaLinux 9, and Fedora 40+)
- Ubuntu 22.04 LTS and 24.04 LTS (plus Debian 12+)

## Building Locally

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release -p sentinel-cli
./scripts/check_boundaries.sh target/release/sentinel
./target/release/sentinel status --json
```

## Security Properties

- Memory-hardened `PinBuffer` checks `mlock` status and wipes bytes (`zeroize`) strictly before `munlock`.
- Kernel FIPS 140-3 mode (`/proc/sys/crypto/fips_enabled == 1`) routes SHA-256 through OS `libcrypto.so.3` (`EVP_Digest`) and fails closed if unavailable.
- Dread Ledger Wave 0 hash-chained JSONL audit log (`0600`, `O_NOFOLLOW`, `O_NONBLOCK`, `flock`, 1 MiB `.1` rotation tombstone, secret-pattern refusal).
- No in-app tarball self-updater; all updates ship through signed OS packages and Cosign-verified releases.

> **Disclaimer:** Unofficial open-source software. Not affiliated with, sponsored by, or endorsed by the U.S. Department of Defense (DoD) or the Defense Information Systems Agency (DISA).

## License

Licensed under the [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE).
