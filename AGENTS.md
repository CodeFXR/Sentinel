# Sentinel Contributor and Coding-Agent Guardrails

These rules govern all code, packaging, tests, and documentation in this repository.

## 1. Architecture and Dependency Boundaries

- **Pure Rust workspace:** Do not introduce Python, PyO3, Node.js, Electron, or WebKit dependencies.
- **Headless server boundary:** `sentinel-core` and `sentinel-cli` must NEVER link or depend on any GUI toolkit (`slint`, `gtk4`, `libadwaita`, `qt`, `winit`, `x11`, `wayland`, `webkit`) or Polkit libraries. Enforced by `scripts/check_boundaries.sh` and CI.
- **Optional GUI isolation (Phase 3+):** Any Slint workstation GUI lives in its own crate and separate `sentinel` package, delegating all core logic to `sentinel-core` with zero duplicated PKI, SSSD, or crypto code.
- **Minimal dependencies (Trim Reaper):** Prefer Rust `std` and OS primitives over third-party crates. Inspect transitive crate counts before adding any dependency, and ensure offline builds (`cargo build --offline --locked`) remain viable with `cargo vendor`.
- **No in-app self-updater:** Never download or unpack tarballs from GitHub inside the binary or mutate `/usr` outside `rpm`/`dpkg`.

## 2. Security and Cryptography Invariants

- **PIN memory hygiene:** Never store PINs in ordinary heap `String`s across call boundaries. Use `sentinel_core::security::PinBuffer`, check `mlock`, and always run `zeroize()` strictly BEFORE `munlock()`. Never pass PINs in process arguments (`CWE-214`) or environment variables.
- **Remote `sudo` PIN boundary:** Never ask users to type a DoD CAC PIN into a remote server TTY over SSH (`p11-kit` remoting is not a default). Remote `sudo` uses `pam_ssh_agent_auth` with OpenSSH 8.9+ confirmation (`ssh-add -c`) and destination restrictions (`-h`).
- **FIPS 140-3 awareness:** All cryptographic hashing must flow through `sentinel_core::fips` so kernel FIPS mode uses OS `libcrypto.so.3` and fails closed if unavailable.
- **Root-anchored PKI validation:** Never hardcode intermediate CA SHA-256 allowlists in Rust source code. Ship trust bundles in `sentinel-dod-pki` (`pki/dod/`) and validate intermediates dynamically against trusted root anchors.
- **Lockout-proof PAM/SSSD rules:** Always default OS logon setup to optional mode (password fallback preserved), verify SSSD rules (`p11_child --pre`, `sssctl cert-eval-rule`) before touching PAM, record an `authselect` or `pam-auth-update` backup, and support clean one-command rollback.
- **Drop-in directories over in-place edits:** Write owned `.d/` drop-in files (`/etc/sssd/conf.d/90-sentinel-cac.conf`, `/etc/ssh/sshd_config.d/90-sentinel-cac.conf`, `/etc/sudoers.d/90-sentinel-cac`, `/etc/polkit-1/rules.d/90-sentinel-pcsc.rules`) using `write_file_atomic()` (`O_CREAT | O_EXCL | O_NOFOLLOW`).
- **Structured audit logging (Dread Ledger):** Every mutating security operation emits intent-first and completion/denial/failure records to `sentinel_core::audit::AuditSink`. Never log PINs, passwords, private keys, or bearer tokens.

## 3. Code Quality and Hygiene

- **License:** Apache-2.0 across all crates and packages (`NOTICE` carries required Slint Royalty-free 2.0 attribution for `sentinel-gui`).
- **Zero emojis and zero em/en dashes** in code, comments, commit messages, and documentation (enforced by `scripts/check_boundaries.sh`).
- **No Obsidian wikilinks** inside git-tracked repository files (`[[...]]` belongs only in git-excluded vault notes).
- **Mandatory verification before committing:** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `shellcheck scripts/*.sh`, and `./scripts/check_boundaries.sh target/release/sentinel`.
