# Security Policy

## Scope and Threat Model

Sentinel hardens Linux DoD CAC and PIV workflows against network attackers, misconfigured host authentication, and opportunistic remote misuse, while being explicit about boundaries where Linux process isolation limits what a user-space agent can guarantee.

### What Sentinel Enforces

- **Zero Trust SSH Agent (`sentinel agent`):** Listens on a `0600` Unix socket verified with `SO_PEERCRED` (same UID). Requires a fresh PKCS#11 session (`C_OpenSession` + `C_Login` -> `C_Sign` -> `C_Logout` + `C_CloseSession`) per signing request, refuses legacy SHA-1 `ssh-rsa` signatures, and enforces a 10-second total frame deadline against Slowloris socket exhaustion. Sentinel unconditionally refuses agent-protocol `SSH_AGENTC_LOCK`, `SSH_AGENTC_UNLOCK`, and `SSH_AGENTC_REMOVE_ALL_IDENTITIES` (`ssh-add -x/-X/-D`) by design because forwarded remote hosts share that protocol channel and can self-bind with `is_forwarding=0`; clear cached PINs or suspend signing locally via the Sentinel app, control-socket `lock-now`, card removal, or agent restart.
- **Control Socket Policy Ceiling:** `control.sock` enforces an immutable startup `--max-pin-timeout` ceiling (default equal to `--pin-timeout`, so `0` means `0`), denies IPC stop, and denies disabling lock-on-removal over IPC.
- **Cryptographic Session Binding:** Per-server PIN caching (when `--pin-timeout > 0`) is keyed strictly to verified OpenSSH `session-bind@openssh.com` hostkey fingerprints and forwarding state. Peer `/proc/<pid>/cmdline` inspection is used only as an unverified display hint; unbound callers never read or populate the PIN cache.
- **Trust Provenance:** The `dod` profile pins the official DoD Root CA DER SHA-256 digests in binary code, refuses `trust import` into `dod`, ignores untrusted `SENTINEL_PKI_DIR` and `SENTINEL_AUDIT_PATH` environment overrides when running as root (`euid == 0`), scopes SSSD `sssd_auth_ca_db.pem` strictly to DoD ID authentication intermediates, and enforces per-issuer CRL anti-replay (`thisUpdate` and `cRLNumber` high-water marks).
- **Lockout Interlocks:** `--require-smartcard` refuses `--no-restart`, refuses `--skip-preflight` without `--accept-lockout-risk`, verifies the configured local user exists or AD/IdM domain is present in SSSD config, and parses `p11_child --pre` certificates to match the configured EDIPI and DoD issuer before mutating PAM.

### Known Limits and Assumptions

- **Same-UID Local Adversary:** Linux does not isolate a user-space agent from other processes running under the same UID. A same-UID process can still kill or restart the agent, alter desktop lock settings outside Sentinel, connect to the agent socket to trigger interactive PIN prompts, spoof `/proc/<pid>/cmdline` display hints on unbound connections, or modify user-owned files in `$HOME`. Keep `--pin-timeout 0` and verify the hostkey fingerprint shown in the PIN prompt before entering your PIN.
- **Agent Forwarding (`ForwardAgent yes`):** Remote CAC `sudo` relies on OpenSSH agent forwarding to the target server. Root or a compromised process on that remote server can send signing challenges back over the forwarded socket while your session is active. Only enable `--remote-sudo` on trusted hosts, keep `--pin-timeout 0` so every remote challenge requires interactive confirmation, and note that OpenSSH sign requests do not cryptographically bind the specific remote `sudo` command string.
- **Revocation Modes:** `--ocsp-policy soft-ocsp` fails open when OCSP responders are unreachable and emits a warning. Use `--ocsp-policy strict` (online) or `--ocsp-policy crl-only` with signed, regularly refreshed CRLs (`sentinel trust crl-install --verify-ca /etc/sssd/pki/sssd_auth_ca_db.pem`) when fail-closed revocation is required.
- **Local Audit Chain:** The Dread Ledger JSONL audit log uses an unkeyed SHA-256 hash chain for local tamper detection. A privileged attacker (`root`) who controls the host can rewrite or delete the log file; forward `/var/log/sentinel/security_audit.jsonl` to a remote SIEM or central syslog collector for tamper-evident retention.
- **Dynamic Libraries:** Sentinel loads root-owned system `opensc-pkcs11.so`, `libpcsclite.so.1`, and OpenSSL `libcrypto.so.3` after verifying canonical paths, ownership, and permissions. Integrity of those system libraries relies on the host OS package manager.

## Rollback and Recovery

If smart card authentication fails after host changes, keep a root shell open or boot into single-user recovery mode and run:

```bash
sudo sentinel host rollback
sudo sentinel trust rollback
sudo sentinel ssh disable-remote-sudo
```

Sentinel refuses to overwrite or delete pre-existing `/etc/sssd/conf.d/90-sentinel-cac.conf`, `/etc/sssd/pki/sssd_auth_ca_db.pem`, or `/etc/pam.d/gdm-password-auth-substack` files that do not carry Sentinel's `# Managed by Sentinel` header.

## Reporting a Vulnerability

Please do not open public GitHub issues for suspected security vulnerabilities.

Report vulnerabilities privately using GitHub Security Advisories at <https://github.com/CodeFXR/Sentinel/security/advisories/new> or email `support@codefxr.com` with:

- Affected commit SHA or release tag
- OS distribution, version, and SSSD/OpenSC/OpenSSH versions
- Reproduction steps and impact assessment

We aim to acknowledge reports within 72 hours and coordinate disclosure once a fix is verified.
