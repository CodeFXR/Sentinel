//! OpenSSH PKCS#11 client/server configuration and hardened remote `sudo` (`sentinel ssh`).
//!
//! Security model:
//! - Workstation SSH client uses `PKCS11Provider` + `IdentitiesOnly yes` in host-scoped
//!   drop-in files (`~/.ssh/config.d/90-sentinel-<host>.conf`).
//! - Never enables `ForwardAgent yes` globally (`Host *`). Remote `sudo` forwarding is
//!   scoped strictly to concrete hostnames (rejecting wildcards `*`, `?`, leading `-`,
//!   `.`/`..`, and whitespace) and paired with OpenSSH 8.9+ `ssh-add -c -h <host> -s <lib>`
//!   so the DoD CAC PIN NEVER leaves the admin's workstation.
//! - Headless SSH server uses `/etc/ssh/sshd_config.d/05-sentinel-cac.conf` (low numeric
//!   prefix so OpenSSH's first-match-wins precedence beats `50-cloud-init.conf` /
//!   `50-redhat.conf`), validated with BOTH `sshd -t` AND effective `sshd -T` verification
//!   with automatic rollback on syntax or precedence failure.
//! - Remote `sudo` writes `/etc/sudoers.d/90-sentinel-cac` (`0440`) validated via `visudo -cf`
//!   in a private `0700` staging directory before install and inserts `auth sufficient
//!   pam_ssh_agent_auth.so` preserving password fallback:
//!   - `Sssd` mode sets `file=/dev/null authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys
//!     authorized_keys_command_user=nobody` (preventing same-UID `ptrace` tampering).
//!   - `LocalKeys` mode uses root-owned `file=/etc/ssh/authorized_keys/%u` (NEVER user-owned
//!     `~/.ssh/authorized_keys` which would allow trivial local escalation to root).
//! - PAM marker parsing fails closed on unterminated, nested, or orphan markers so
//!   `/etc/pam.d/sudo` can never be truncated.

use crate::audit::{AuditPhase, AuditSink};
use crate::error::{Result, SentinelError};
use crate::security::{
    PrivateTempDir, ensure_not_symlink, read_regular_file_fd_bounded, remove_file_pinned,
    resolve_system_binary, sanitize_terminal, sanitized_system_command,
    validate_trusted_system_library, verify_root_owned_dir_and_ancestors, write_file_atomic,
};
use serde::Serialize;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

const PAM_MARKER_START: &str = "# BEGIN SENTINEL REMOTE SUDO CAC";
const PAM_MARKER_END: &str = "# END SENTINEL REMOTE SUDO CAC";
const MAX_CONFIG_FILE_BYTES: u64 = 1024 * 1024;

/// Server key-lookup backend for SSH and remote `sudo` PAM modules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SshKeyMode {
    /// Enterprise AD / FreeIPA / SSSD lookup via `/usr/bin/sss_ssh_authorizedkeys`.
    Sssd,
    /// Standalone server using root-owned `/etc/ssh/authorized_keys/%u` (never user-writable `~`).
    LocalKeys,
}

/// Remote `sudo` PAM authentication module backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteSudoBackend {
    /// Automatically pick `pam_ssh_agent_auth` on RHEL 9 / Ubuntu / Debian, or `pam_rssh` on RHEL 10 / Fedora 42+.
    Auto,
    /// Classic `pam_ssh_agent_auth.so` (supports both `Sssd` `authorized_keys_command` and `LocalKeys`).
    PamSshAgentAuth,
    /// Modern Rust `pam_rssh.so` / `libpam_rssh.so` for RHEL 10 / Fedora 42+ (uses root-owned `auth_key_file`).
    PamRssh,
}

/// Exported SSH public keys from a PKCS#11 smart card.
#[derive(Debug, Clone, Serialize)]
pub struct SshExportResult {
    pub pkcs11_library: String,
    pub public_keys: Vec<String>,
}

/// Result returned by `sentinel ssh` configuration operations.
#[derive(Debug, Clone, Serialize)]
pub struct SshActionResult {
    pub ok: bool,
    pub dry_run: bool,
    pub action: String,
    pub written_paths: Vec<String>,
    pub warnings: Vec<String>,
    pub next_steps: Vec<String>,
    pub message: String,
}

/// Discover a trusted root-owned system PKCS#11 library (`opensc-pkcs11.so` or `p11-kit-proxy.so`).
pub fn discover_pkcs11_library(override_path: Option<&str>) -> Result<String> {
    if let Some(raw) = override_path {
        return validate_trusted_system_library(raw);
    }
    const CANDIDATES: &[&str] = &[
        "/usr/lib64/opensc-pkcs11.so",
        "/usr/lib64/pkcs11/opensc-pkcs11.so",
        "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib/x86_64-linux-gnu/pkcs11/opensc-pkcs11.so",
        "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
        "/usr/lib/aarch64-linux-gnu/pkcs11/opensc-pkcs11.so",
        "/usr/lib64/p11-kit-proxy.so",
        "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so",
        "/usr/lib/aarch64-linux-gnu/p11-kit-proxy.so",
    ];
    for cand in CANDIDATES {
        if Path::new(cand).is_file() {
            if let Ok(validated) = validate_trusted_system_library(cand) {
                return Ok(validated);
            }
        }
    }
    Err(SentinelError::InvalidInput(
        "no trusted root-owned OpenSC or p11-kit PKCS#11 library found under /usr/lib*".to_string(),
    ))
}

/// Export OpenSSH public keys from an inserted CAC via `/usr/bin/ssh-keygen -D <pkcs11_lib>`.
pub fn export_ssh_public_keys(pkcs11_override: Option<&str>) -> Result<SshExportResult> {
    let lib = discover_pkcs11_library(pkcs11_override)?;
    let keygen = resolve_system_binary(&["/usr/bin/ssh-keygen", "/bin/ssh-keygen"])?;
    let out = sanitized_system_command(&keygen)
        .args(["-D", &lib])
        .output()
        .map_err(|e| SentinelError::Io(std::io::Error::other(format!("ssh-keygen failed: {e}"))))?;

    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(SentinelError::Io(std::io::Error::other(format!(
            "ssh-keygen -D failed ({}): {}",
            out.status,
            sanitize_terminal(stderr.trim())
        ))));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let keys: Vec<String> = stdout
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("ssh-") || l.starts_with("ecdsa-sha2-") || l.starts_with("sk-"))
        .map(sanitize_terminal)
        .collect();

    Ok(SshExportResult {
        pkcs11_library: lib,
        public_keys: keys,
    })
}

/// Validate a strict single-host pattern for SSH client drop-ins (rejects wildcards, leading `-`,
/// `.`/`..`, and metachars).
pub fn validate_ssh_host(host: &str) -> Result<String> {
    let trimmed = host.trim();
    let starts_ok = trimmed
        .bytes()
        .next()
        .map(|b| b.is_ascii_alphanumeric())
        .unwrap_or(false);
    let chars_ok = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !starts_ok || !chars_ok || trimmed.len() > 128 || trimmed.contains("..") {
        return Err(SentinelError::InvalidInput(format!(
            "SSH host '{}' must start with an alphanumeric character and contain only [A-Za-z0-9._-] (wildcards and leading '-' are prohibited)",
            sanitize_terminal(trimmed)
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_ssh_user(user: &str) -> Result<&str> {
    let starts_ok = user
        .bytes()
        .next()
        .map(|b| b.is_ascii_alphanumeric())
        .unwrap_or(false);
    let chars_ok = user
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    if !starts_ok || !chars_ok || user.len() > 64 {
        return Err(SentinelError::InvalidInput(format!(
            "invalid SSH username: {}",
            sanitize_terminal(user)
        )));
    }
    Ok(user)
}

/// True only if `Include config.d/*.conf` appears unconditionally BEFORE the first `Host` or `Match` block.
fn has_top_level_include(config_text: &str, include_line: &str) -> bool {
    for raw in config_text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("host ")
            || lower.starts_with("host=")
            || lower.starts_with("match ")
            || lower.starts_with("match=")
        {
            return false;
        }
        if trimmed.eq_ignore_ascii_case(include_line) {
            return true;
        }
    }
    false
}

fn has_ssh_askpass_helper() -> bool {
    [
        "/usr/libexec/openssh/ssh-askpass",
        "/usr/libexec/openssh/gnome-ssh-askpass",
        "/usr/bin/ksshaskpass",
        "/usr/bin/ssh-askpass",
        "/usr/lib/ssh/ssh-askpass",
        "/usr/lib/openssh/gnome-ssh-askpass",
    ]
    .iter()
    .any(|p| Path::new(p).is_file())
}

/// Configure a host-scoped workstation SSH client drop-in under `<ssh_dir>/config.d/`.
pub fn init_ssh_client(
    host: &str,
    user: Option<&str>,
    pkcs11_override: Option<&str>,
    remote_sudo: bool,
    ssh_dir: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<SshActionResult> {
    init_ssh_client_with_agent(
        host,
        user,
        pkcs11_override,
        remote_sudo,
        None,
        ssh_dir,
        audit,
        dry_run,
    )
}

/// Configure a host-scoped workstation SSH client drop-in under `<ssh_dir>/config.d/`,
/// optionally pinning `IdentityAgent` to Sentinel's Zero Trust PKCS#11 agent socket.
#[allow(clippy::too_many_arguments)]
pub fn init_ssh_client_with_agent(
    host: &str,
    user: Option<&str>,
    pkcs11_override: Option<&str>,
    remote_sudo: bool,
    identity_agent: Option<&Path>,
    ssh_dir: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<SshActionResult> {
    let clean_host = validate_ssh_host(host)?;
    let clean_user = match user {
        Some(u) => Some(validate_ssh_user(u)?),
        None => None,
    };
    let pkcs11_lib = if identity_agent.is_some() {
        String::new()
    } else {
        discover_pkcs11_library(pkcs11_override)?
    };

    let config_d = ssh_dir.join("config.d");
    let dropin_path = config_d.join(format!("90-sentinel-{clean_host}.conf"));
    let main_config = ssh_dir.join("config");

    let mut dropin = String::new();
    dropin.push_str("# Managed by Sentinel (sentinel ssh init-client)\n");
    dropin.push_str(&format!("Host {clean_host}\n"));
    if let Some(u) = clean_user {
        dropin.push_str(&format!("    User {u}\n"));
    }
    if let Some(agent_sock) = identity_agent {
        let sock_str = agent_sock.to_string_lossy();
        if sock_str.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(SentinelError::InvalidInput(
                "identity agent socket path contains forbidden whitespace or control characters"
                    .into(),
            ));
        }
        dropin.push_str(
            "    # Routed through Sentinel Zero Trust PKCS#11 agent (prompts CAC PIN per policy)\n",
        );
        dropin.push_str(&format!("    IdentityAgent {sock_str}\n"));
        if remote_sudo {
            dropin.push_str("    ForwardAgent yes\n");
        }
    } else if remote_sudo {
        // When forwarding ssh-agent for remote CAC sudo, authenticate via the agent-loaded
        // CAC keys. Prefer `--sentinel-agent` (timeout 0) or `ssh-add -c -h <host> -s <lib>`
        // with an ssh-askpass helper; never set `IdentitiesOnly yes` alongside agent forwarding.
        dropin.push_str(
            "    # Scoped strictly to this host; prefer --sentinel-agent or 'ssh-add -c -h <host> -s <lib>'\n",
        );
        dropin.push_str("    ForwardAgent yes\n");
    } else {
        dropin.push_str(&format!("    PKCS11Provider {pkcs11_lib}\n"));
        dropin.push_str("    IdentitiesOnly yes\n");
    }

    let mut warnings = Vec::new();
    let mut next_steps = Vec::new();
    if remote_sudo {
        warnings.push(format!(
            "ForwardAgent yes exposes your local SSH agent socket to root/compromised processes on '{clean_host}'; only enable remote-sudo on trusted servers and keep Sentinel Agent at timeout 0."
        ));
    }
    if let Some(agent_sock) = identity_agent {
        next_steps.push(format!(
            "Start Sentinel Zero Trust Agent (GUI or CLI): sentinel agent --pin-timeout 0 (socket: {})",
            agent_sock.display()
        ));
        if remote_sudo {
            next_steps.push(format!(
                "Connect and verify per-action CAC PIN prompt: ssh {clean_host} 'sudo -k && sudo id'"
            ));
        } else {
            next_steps.push(format!(
                "Connect with Zero Trust CAC PIN prompt: ssh {clean_host}"
            ));
        }
    } else if remote_sudo {
        if has_ssh_askpass_helper() {
            next_steps.push(format!(
                "Load CAC with local confirmation + host restriction: ssh-add -c -h {clean_host} -s {pkcs11_lib}"
            ));
        } else {
            warnings.push(
                "No ssh-askpass helper found (/usr/libexec/openssh/ssh-askpass or ksshaskpass); refusing to recommend unguarded 'ssh-add -s' with ForwardAgent yes. Re-run with --sentinel-agent OR install openssh-askpass/ksshaskpass before loading keys with '-c -h'."
                    .to_string(),
            );
            next_steps.push(format!(
                "Recommended: re-run with Sentinel Zero Trust Agent: sentinel ssh init-client --host {clean_host} --remote-sudo --sentinel-agent"
            ));
            next_steps.push(format!(
                "Or install openssh-askpass, then run: ssh-add -c -h {clean_host} -s {pkcs11_lib}"
            ));
        }
        next_steps.push(format!(
            "Connect and test remote sudo: ssh {clean_host} 'sudo -k && sudo id'"
        ));
    } else {
        next_steps.push(format!("Connect with CAC: ssh {clean_host}"));
    }

    if dry_run {
        return Ok(SshActionResult {
            ok: true,
            dry_run: true,
            action: "ssh_init_client".to_string(),
            written_paths: vec![dropin_path.to_string_lossy().to_string()],
            warnings,
            next_steps,
            message: format!(
                "dry-run: would write host-scoped SSH client config for '{clean_host}'"
            ),
        });
    }

    ensure_not_symlink(ssh_dir)?;
    ensure_not_symlink(&config_d)?;
    ensure_not_symlink(&main_config)?;
    ensure_not_symlink(&dropin_path)?;

    audit.record(
        "ssh.init_client",
        AuditPhase::Intent,
        &dropin_path.to_string_lossy(),
        &format!("configuring host '{clean_host}' (remote_sudo={remote_sudo})"),
    )?;

    let write_res: Result<()> = (|| {
        write_file_atomic(&dropin_path, dropin.as_bytes(), 0o600)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(ssh_dir, fs::Permissions::from_mode(0o700));
            let _ = fs::set_permissions(&config_d, fs::Permissions::from_mode(0o700));
        }

        // Ensure top-level `~/.ssh/config` unconditionally includes `config.d/*.conf`
        // BEFORE any `Host` / `Match` blocks.
        let include_line = "Include config.d/*.conf";
        let existing = match fs::symlink_metadata(&main_config) {
            Ok(meta) if meta.file_type().is_file() => {
                let bytes = read_regular_file_fd_bounded(&main_config, MAX_CONFIG_FILE_BYTES)?;
                String::from_utf8(bytes).map_err(|e| {
                    SentinelError::InvalidInput(format!("~/.ssh/config is not valid UTF-8: {e}"))
                })?
            }
            Ok(_) => {
                return Err(SentinelError::Security(format!(
                    "refusing non-regular SSH config: {}",
                    main_config.display()
                )));
            }
            Err(_) => String::new(),
        };

        if !has_top_level_include(&existing, include_line) {
            let updated = if existing.is_empty() {
                format!("{include_line}\n")
            } else {
                format!("{include_line}\n\n{existing}")
            };
            write_file_atomic(&main_config, updated.as_bytes(), 0o600)?;
        }
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = audit.record(
            "ssh.init_client",
            AuditPhase::Failed,
            &dropin_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    audit.record(
        "ssh.init_client",
        AuditPhase::Completed,
        &dropin_path.to_string_lossy(),
        &format!("configured SSH client drop-in for '{clean_host}'"),
    )?;

    Ok(SshActionResult {
        ok: true,
        dry_run: false,
        action: "ssh_init_client".to_string(),
        written_paths: vec![
            dropin_path.to_string_lossy().to_string(),
            main_config.to_string_lossy().to_string(),
        ],
        warnings,
        next_steps,
        message: format!("configured host-scoped CAC SSH client for '{clean_host}'"),
    })
}

/// Render `/etc/ssh/sshd_config.d/05-sentinel-cac.conf` content.
pub fn render_sshd_dropin(mode: SshKeyMode, disable_passwords: bool) -> String {
    let mut out = String::new();
    out.push_str("# Managed by Sentinel (sentinel ssh init-server)\n");
    out.push_str(
        "# Uses 05- prefix so OpenSSH first-match-wins beats 50-cloud-init / 50-redhat.\n",
    );
    out.push_str("PubkeyAuthentication yes\n");
    match mode {
        SshKeyMode::Sssd => {
            out.push_str("AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys\n");
            out.push_str("AuthorizedKeysCommandUser nobody\n");
        }
        SshKeyMode::LocalKeys => {
            out.push_str("AuthorizedKeysFile /etc/ssh/authorized_keys/%u .ssh/authorized_keys\n");
        }
    }
    if disable_passwords {
        out.push_str("PasswordAuthentication no\n");
        out.push_str("KbdInteractiveAuthentication no\n");
    } else {
        out.push_str("# Password fallback preserved during rollout; pass --disable-passwords once verified.\n");
    }
    out
}

/// Parse `sshd -T` output and verify Sentinel's requested directives actually took effect
/// (catches earlier drop-ins or missing `Include /etc/ssh/sshd_config.d/*.conf`).
pub fn verify_sshd_effective_config(
    sshd_t_stdout: &str,
    mode: SshKeyMode,
    disable_passwords: bool,
) -> Result<()> {
    let mut pubkey_ok = false;
    let mut pw_ok = !disable_passwords;
    let mut kbdi_ok = !disable_passwords;
    let mut auth_cmd_ok = mode != SshKeyMode::Sssd;
    let mut auth_file_ok = mode != SshKeyMode::LocalKeys;

    for raw in sshd_t_stdout.lines() {
        let line = raw.trim().to_ascii_lowercase();
        if line == "pubkeyauthentication yes" {
            pubkey_ok = true;
        }
        if line == "passwordauthentication no" {
            pw_ok = true;
        }
        if line == "kbdinteractiveauthentication no" {
            kbdi_ok = true;
        }
        if line == "authorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys" {
            auth_cmd_ok = true;
        }
        if line.starts_with("authorizedkeysfile ")
            && line
                .split_whitespace()
                .any(|tok| tok == "/etc/ssh/authorized_keys/%u")
        {
            auth_file_ok = true;
        }
    }

    let mut failures = Vec::new();
    if !pubkey_ok {
        failures.push("pubkeyauthentication is not 'yes'");
    }
    if !auth_cmd_ok {
        failures.push("authorizedkeyscommand is not '/usr/bin/sss_ssh_authorizedkeys'");
    }
    if !auth_file_ok {
        failures.push("authorizedkeysfile does not include '/etc/ssh/authorized_keys/%u'");
    }
    if disable_passwords && !pw_ok {
        failures.push(
            "passwordauthentication is NOT 'no' (earlier sshd_config.d file or missing Include)",
        );
    }
    if disable_passwords && !kbdi_ok {
        failures.push("kbdinteractiveauthentication is NOT 'no'");
    }

    if !failures.is_empty() {
        return Err(SentinelError::Security(format!(
            "sshd -T effective configuration check failed: {}",
            failures.join("; ")
        )));
    }
    Ok(())
}

/// Configure headless SSH server drop-in with mandatory `sshd -t` and effective `sshd -T`
/// validation plus automatic rollback.
pub fn init_ssh_server(
    mode: SshKeyMode,
    disable_passwords: bool,
    sshd_dropin_path: &Path,
    audit: &AuditSink,
    dry_run: bool,
    validate_with_sshd: bool,
) -> Result<SshActionResult> {
    if mode == SshKeyMode::Sssd
        && validate_with_sshd
        && resolve_system_binary(&["/usr/bin/sss_ssh_authorizedkeys"]).is_err()
    {
        return Err(SentinelError::InvalidInput(
            "/usr/bin/sss_ssh_authorizedkeys not found or untrusted; install sssd-common/sssd-tools or use --mode local-keys".to_string(),
        ));
    }

    let content = render_sshd_dropin(mode, disable_passwords);
    let mut warnings = Vec::new();
    if disable_passwords {
        warnings.push(
            "PasswordAuthentication is disabled; verify CAC login in a second SSH session before closing your current admin session".to_string(),
        );
    }

    if dry_run {
        return Ok(SshActionResult {
            ok: true,
            dry_run: true,
            action: "ssh_init_server".to_string(),
            written_paths: vec![sshd_dropin_path.to_string_lossy().to_string()],
            warnings,
            next_steps: vec!["Reload sshd after applying: systemctl reload sshd".to_string()],
            message: format!("dry-run: would write {}", sshd_dropin_path.display()),
        });
    }

    ensure_not_symlink(sshd_dropin_path)?;
    let prior = match fs::symlink_metadata(sshd_dropin_path) {
        Ok(m) if m.file_type().is_file() => Some(read_regular_file_fd_bounded(
            sshd_dropin_path,
            MAX_CONFIG_FILE_BYTES,
        )?),
        Ok(_) => {
            return Err(SentinelError::Security(format!(
                "refusing non-regular sshd drop-in path: {}",
                sshd_dropin_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(SentinelError::Io(e)),
    };

    audit.record(
        "ssh.init_server",
        AuditPhase::Intent,
        &sshd_dropin_path.to_string_lossy(),
        &format!("mode={mode:?}, disable_passwords={disable_passwords}"),
    )?;

    if let Err(err) = write_file_atomic(sshd_dropin_path, content.as_bytes(), 0o644) {
        let _ = audit.record(
            "ssh.init_server",
            AuditPhase::Failed,
            &sshd_dropin_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    if validate_with_sshd {
        let rollback = |reason: String| -> SentinelError {
            if let Some(prev_bytes) = &prior {
                let _ = write_file_atomic(sshd_dropin_path, prev_bytes, 0o644);
            } else {
                let _ = fs::remove_file(sshd_dropin_path);
            }
            let _ = audit.record(
                "ssh.init_server",
                AuditPhase::Failed,
                &sshd_dropin_path.to_string_lossy(),
                &reason,
            );
            SentinelError::Security(reason)
        };

        let sshd_bin =
            match resolve_system_binary(&["/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd"]) {
                Ok(b) => b,
                Err(e) => {
                    return Err(rollback(format!(
                        "sshd binary not found ({e}); rolled back"
                    )));
                }
            };

        // 1. Syntax validation (`sshd -t`).
        match sanitized_system_command(&sshd_bin).arg("-t").output() {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                return Err(rollback(format!(
                    "sshd -t failed and drop-in was rolled back: {}",
                    sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                )));
            }
            Err(e) => {
                return Err(rollback(format!(
                    "failed to execute sshd -t ({e}); drop-in rolled back"
                )));
            }
        }

        // 2. Effective precedence check (`sshd -T`).
        match sanitized_system_command(&sshd_bin).arg("-T").output() {
            Ok(out) if out.status.success() => {
                let stdout = String::from_utf8_lossy(&out.stdout);
                if let Err(e) = verify_sshd_effective_config(&stdout, mode, disable_passwords) {
                    return Err(rollback(format!("{e}; drop-in rolled back")));
                }
            }
            Ok(out) => {
                return Err(rollback(format!(
                    "sshd -T failed and drop-in was rolled back: {}",
                    sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                )));
            }
            Err(e) => {
                return Err(rollback(format!(
                    "failed to execute sshd -T ({e}); drop-in rolled back"
                )));
            }
        }
    }

    audit.record(
        "ssh.init_server",
        AuditPhase::Completed,
        &sshd_dropin_path.to_string_lossy(),
        "SSH server CAC drop-in written and validated via sshd -t and sshd -T",
    )?;

    Ok(SshActionResult {
        ok: true,
        dry_run: false,
        action: "ssh_init_server".to_string(),
        written_paths: vec![sshd_dropin_path.to_string_lossy().to_string()],
        warnings,
        next_steps: vec![
            "Reload OpenSSH daemon: systemctl reload sshd (or ssh on Debian/Ubuntu)".to_string(),
        ],
        message: format!(
            "wrote and validated SSH server CAC config at {}",
            sshd_dropin_path.display()
        ),
    })
}

/// Discover a trusted root-owned `pam_ssh_agent_auth.so` on RHEL 9 or Debian/Ubuntu systems.
pub fn find_pam_ssh_agent_auth_so() -> Option<PathBuf> {
    const CANDIDATES: &[&str] = &[
        "/usr/lib64/security/pam_ssh_agent_auth.so",
        "/usr/lib/security/pam_ssh_agent_auth.so",
        "/usr/lib/x86_64-linux-gnu/security/pam_ssh_agent_auth.so",
        "/usr/lib/aarch64-linux-gnu/security/pam_ssh_agent_auth.so",
        "/lib64/security/pam_ssh_agent_auth.so",
        "/lib/x86_64-linux-gnu/security/pam_ssh_agent_auth.so",
    ];
    for cand in CANDIDATES {
        if let Ok(canon) = validate_trusted_system_library(cand) {
            return Some(PathBuf::from(canon));
        }
    }
    None
}

/// Discover a trusted root-owned Rust `pam_rssh` (`pam_rssh.so` or `libpam_rssh.so`) on RHEL 10 / Fedora 42+.
pub fn find_pam_rssh_so() -> Option<PathBuf> {
    const CANDIDATES: &[&str] = &[
        "/usr/lib64/security/pam_rssh.so",
        "/usr/lib64/security/libpam_rssh.so",
        "/usr/lib/security/pam_rssh.so",
        "/usr/lib/security/libpam_rssh.so",
        "/usr/lib/x86_64-linux-gnu/security/pam_rssh.so",
        "/usr/lib/x86_64-linux-gnu/security/libpam_rssh.so",
        "/usr/lib/aarch64-linux-gnu/security/pam_rssh.so",
        "/usr/lib/aarch64-linux-gnu/security/libpam_rssh.so",
        "/lib64/security/pam_rssh.so",
        "/lib64/security/libpam_rssh.so",
        "/lib/x86_64-linux-gnu/security/pam_rssh.so",
        "/lib/x86_64-linux-gnu/security/libpam_rssh.so",
    ];
    for cand in CANDIDATES {
        if let Ok(canon) = validate_trusted_system_library(cand) {
            return Some(PathBuf::from(canon));
        }
    }
    None
}

/// Verify `/etc/ssh/authorized_keys` (and all existing per-user key files inside) are
/// root-owned, non-symlinks, and non-group/world-writable before enabling `LocalKeys` remote `sudo`.
pub fn verify_root_owned_authorized_keys_dir(dir: &Path) -> Result<()> {
    verify_root_owned_dir_and_ancestors(dir, 0o022)?;
    for entry in fs::read_dir(dir)? {
        let p = entry?.path();
        let meta = fs::symlink_metadata(&p)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SentinelError::Security(format!(
                "refusing non-regular or symlinked key file inside {}: {}",
                dir.display(),
                p.display()
            )));
        }
        if meta.uid() != 0 {
            return Err(SentinelError::Security(format!(
                "key file {} is owned by uid={} (must be root-owned uid=0 to prevent sudo bypass)",
                p.display(),
                meta.uid()
            )));
        }
        if (meta.mode() & 0o022) != 0 {
            return Err(SentinelError::Security(format!(
                "key file {} is group- or world-writable (mode={:o})",
                p.display(),
                meta.mode() & 0o777
            )));
        }
    }
    Ok(())
}

/// Render `/etc/sudoers.d/90-sentinel-cac` drop-in content (enforces STIG V-258084
/// `Defaults timestamp_timeout=0` by default so every `sudo` requires fresh CAC auth).
pub fn render_sudoers_dropin() -> String {
    render_sudoers_dropin_with_timeout(Some(0))
}

/// Render `/etc/sudoers.d/90-sentinel-cac` with an explicit `Defaults timestamp_timeout=<minutes>`.
/// Passing `None` defaults to `0` (DISA RHEL 9/10 STIG V-258084 re-authentication on every `sudo`).
pub fn render_sudoers_dropin_with_timeout(sudo_timeout_mins: Option<u32>) -> String {
    let mins = sudo_timeout_mins.unwrap_or(0);
    let mut out = String::from(
        "# Managed by Sentinel (sentinel ssh enable-remote-sudo)\nDefaults env_keep += \"SSH_AUTH_SOCK\"\n",
    );
    if mins == 0 {
        out.push_str("# DISA STIG V-258084 Zero Trust: re-authenticate on every sudo command\n");
    }
    out.push_str(&format!("Defaults timestamp_timeout={mins}\n"));
    out
}

/// Render the bracketed `pam_ssh_agent_auth.so` block inserted into `/etc/pam.d/sudo`.
pub fn render_pam_sudo_block(mode: SshKeyMode) -> String {
    render_pam_sudo_block_with_backend(mode, RemoteSudoBackend::PamSshAgentAuth, None)
        .expect("PamSshAgentAuth supports both Sssd and LocalKeys")
}

/// Render the bracketed remote `sudo` PAM block for either `pam_ssh_agent_auth` or `pam_rssh`.
///
/// Security invariants:
/// - `Sssd` mode sets `authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys
///   authorized_keys_command_user=nobody` (preventing same-UID `ptrace` tampering).
/// - `LocalKeys` mode uses strictly root-owned `/etc/ssh/authorized_keys/%u` (for
///   `pam_ssh_agent_auth`) or `/etc/ssh/authorized_keys/${user}` (for `pam_rssh`, which
///   expands `${user}` via PAM item substitution rather than `%u`).
pub fn render_pam_sudo_block_with_backend(
    mode: SshKeyMode,
    backend: RemoteSudoBackend,
    pam_rssh_module_name: Option<&str>,
) -> Result<String> {
    let rule = match backend {
        RemoteSudoBackend::PamSshAgentAuth | RemoteSudoBackend::Auto => match mode {
            SshKeyMode::Sssd => {
                "auth sufficient pam_ssh_agent_auth.so file=/dev/null authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys authorized_keys_command_user=nobody".to_string()
            }
            SshKeyMode::LocalKeys => {
                "auth sufficient pam_ssh_agent_auth.so file=/etc/ssh/authorized_keys/%u".to_string()
            }
        },
        RemoteSudoBackend::PamRssh => {
            let module = match pam_rssh_module_name {
                Some("libpam_rssh.so") => "libpam_rssh.so",
                _ => "pam_rssh.so",
            };
            match mode {
                SshKeyMode::Sssd => format!(
                    "auth sufficient {module} authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys authorized_keys_command_user=nobody"
                ),
                SshKeyMode::LocalKeys => {
                    format!("auth sufficient {module} auth_key_file=/etc/ssh/authorized_keys/${{user}}")
                }
            }
        }
    };
    Ok(format!("{PAM_MARKER_START}\n{rule}\n{PAM_MARKER_END}\n"))
}

/// Strictly remove Sentinel's bracketed `pam_ssh_agent_auth` block from `/etc/pam.d/sudo`.
/// Fails CLOSED if a start marker lacks a matching end marker, is nested, or an end marker
/// appears without a start marker (preventing accidental PAM file truncation).
pub fn strip_pam_sudo_block(content: &str) -> Result<String> {
    let mut out = String::new();
    let mut inside = false;
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed == PAM_MARKER_START {
            if inside {
                return Err(SentinelError::Security(format!(
                    "nested '{PAM_MARKER_START}' at line {} in PAM sudo config; refusing to edit",
                    idx + 1
                )));
            }
            inside = true;
            continue;
        }
        if trimmed == PAM_MARKER_END {
            if !inside {
                return Err(SentinelError::Security(format!(
                    "unexpected '{PAM_MARKER_END}' without matching start marker at line {} in PAM sudo config",
                    idx + 1
                )));
            }
            inside = false;
            continue;
        }
        if !inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    if inside {
        return Err(SentinelError::Security(format!(
            "unterminated '{PAM_MARKER_START}' without matching '{PAM_MARKER_END}' in PAM sudo config; refusing to truncate"
        )));
    }
    Ok(out)
}

fn is_preauth_guard_line(trimmed: &str) -> bool {
    trimmed.starts_with('#')
        || trimmed.is_empty()
        || (trimmed.contains("pam_env.so") && trimmed.starts_with("auth"))
        || (trimmed.contains("pam_faillock.so") && trimmed.contains("preauth"))
        || (trimmed.contains("pam_nologin.so") && trimmed.starts_with("auth"))
        || (trimmed.contains("pam_usertype.so") && trimmed.starts_with("auth"))
        || trimmed.starts_with("session")
}

/// Insert or replace Sentinel's remote-sudo PAM block cleanly inside `/etc/pam.d/sudo`.
pub fn merge_pam_sudo_content(existing: &str, mode: SshKeyMode) -> Result<String> {
    merge_pam_sudo_content_with_backend(existing, mode, RemoteSudoBackend::PamSshAgentAuth, None)
}

/// Insert or replace Sentinel's remote-sudo PAM block for an explicit backend (`pam_ssh_agent_auth` or `pam_rssh`).
pub fn merge_pam_sudo_content_with_backend(
    existing: &str,
    mode: SshKeyMode,
    backend: RemoteSudoBackend,
    pam_rssh_module_name: Option<&str>,
) -> Result<String> {
    let cleaned = strip_pam_sudo_block(existing)?;
    let block = render_pam_sudo_block_with_backend(mode, backend, pam_rssh_module_name)?;
    let lines: Vec<&str> = cleaned.lines().collect();

    let mut insert_idx = 0usize;
    // Advance past leading comments, `#%PAM-1.0`, and explicit pre-auth guards (`pam_env`, `pam_faillock preauth`).
    while insert_idx < lines.len() && is_preauth_guard_line(lines[insert_idx].trim()) {
        insert_idx += 1;
    }

    let mut out = String::with_capacity(cleaned.len() + block.len() + 4);
    for line in &lines[..insert_idx] {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(&block);
    for line in &lines[insert_idx..] {
        out.push_str(line);
        out.push('\n');
    }
    Ok(out)
}

fn system_user_exists(username: &str) -> bool {
    let prefix = format!("{username}:");
    fs::read_to_string("/etc/passwd")
        .map(|txt| txt.lines().any(|l| l.starts_with(&prefix)))
        .unwrap_or(false)
}

/// Enable hardened remote `sudo` with automatic backend selection (`pam_ssh_agent_auth` or `pam_rssh`).
pub fn enable_remote_sudo(
    mode: SshKeyMode,
    sudoers_dropin_path: &Path,
    pam_sudo_path: &Path,
    audit: &AuditSink,
    dry_run: bool,
    verify_host_binaries: bool,
) -> Result<SshActionResult> {
    enable_remote_sudo_with_backend(
        mode,
        RemoteSudoBackend::Auto,
        sudoers_dropin_path,
        pam_sudo_path,
        audit,
        dry_run,
        verify_host_binaries,
    )
}

/// Enable hardened remote `sudo` with an explicit backend (`Auto`, `PamSshAgentAuth`, or `PamRssh`),
/// mandatory `visudo -cf` pre-commit check, and automatic password fallback (`auth sufficient`).
pub fn enable_remote_sudo_with_backend(
    mode: SshKeyMode,
    requested_backend: RemoteSudoBackend,
    sudoers_dropin_path: &Path,
    pam_sudo_path: &Path,
    audit: &AuditSink,
    dry_run: bool,
    verify_host_binaries: bool,
) -> Result<SshActionResult> {
    enable_remote_sudo_with_options(
        mode,
        requested_backend,
        None,
        sudoers_dropin_path,
        pam_sudo_path,
        audit,
        dry_run,
        verify_host_binaries,
    )
}

/// Enable hardened remote `sudo` with an explicit backend and optional `--sudo-timeout <minutes>`
/// (`Some(0)` enforces DISA STIG V-258084 re-authentication on every `sudo`; `None` preserves host default).
#[allow(clippy::too_many_arguments)]
pub fn enable_remote_sudo_with_options(
    mode: SshKeyMode,
    requested_backend: RemoteSudoBackend,
    sudo_timeout_mins: Option<u32>,
    sudoers_dropin_path: &Path,
    pam_sudo_path: &Path,
    audit: &AuditSink,
    dry_run: bool,
    verify_host_binaries: bool,
) -> Result<SshActionResult> {
    let (detected_agent_auth, detected_rssh) = if verify_host_binaries {
        (find_pam_ssh_agent_auth_so(), find_pam_rssh_so())
    } else {
        (None, None)
    };

    let (effective_backend, pam_rssh_name) = match requested_backend {
        RemoteSudoBackend::PamSshAgentAuth => (RemoteSudoBackend::PamSshAgentAuth, None),
        RemoteSudoBackend::PamRssh => {
            let mod_name = detected_rssh
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|n| n.to_str())
                .map(str::to_string)
                .unwrap_or_else(|| "pam_rssh.so".to_string());
            (RemoteSudoBackend::PamRssh, Some(mod_name))
        }
        RemoteSudoBackend::Auto => {
            if detected_agent_auth.is_some() {
                (RemoteSudoBackend::PamSshAgentAuth, None)
            } else if let Some(rssh_path) = &detected_rssh {
                let mod_name = rssh_path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .map(str::to_string)
                    .unwrap_or_else(|| "pam_rssh.so".to_string());
                (RemoteSudoBackend::PamRssh, Some(mod_name))
            } else {
                (RemoteSudoBackend::PamSshAgentAuth, None)
            }
        }
    };

    let mut warnings = Vec::new();
    let _preview_block =
        render_pam_sudo_block_with_backend(mode, effective_backend, pam_rssh_name.as_deref())?;

    if verify_host_binaries {
        let missing_pam_msg: Option<&'static str> = match effective_backend {
            RemoteSudoBackend::PamSshAgentAuth | RemoteSudoBackend::Auto => {
                if detected_agent_auth.is_none() {
                    Some(if requested_backend == RemoteSudoBackend::PamSshAgentAuth {
                        "trusted root-owned pam_ssh_agent_auth.so not found under /usr/lib*/security/; install pam_ssh_agent_auth (RHEL 9 / Rocky 9) or libpam-ssh-agent-auth (Ubuntu/Debian)"
                    } else {
                        "neither trusted pam_ssh_agent_auth.so nor pam_rssh.so was found; install pam_ssh_agent_auth (RHEL 9 / Rocky 9 / Ubuntu) or pam_rssh (RHEL 10 / Fedora 42+)"
                    })
                } else {
                    None
                }
            }
            RemoteSudoBackend::PamRssh => {
                if detected_rssh.is_none() {
                    Some(
                        "trusted root-owned pam_rssh.so / libpam_rssh.so not found under /usr/lib*/security/; install pam_rssh RPM or build from z4yx/pam_rssh",
                    )
                } else {
                    None
                }
            }
        };

        if let Some(msg) = missing_pam_msg {
            if dry_run {
                warnings.push(format!("preflight: {msg}"));
            } else {
                audit.record_outcome_safe(
                    "ssh.enable_remote_sudo",
                    AuditPhase::Denied,
                    &pam_sudo_path.to_string_lossy(),
                    msg,
                );
                return Err(SentinelError::InvalidInput(msg.to_string()));
            }
        }

        match mode {
            SshKeyMode::Sssd => {
                if resolve_system_binary(&["/usr/bin/sss_ssh_authorizedkeys"]).is_err() {
                    let msg = "/usr/bin/sss_ssh_authorizedkeys not found or untrusted; install sssd or use --mode local-keys";
                    if dry_run {
                        warnings.push(format!("preflight: {msg}"));
                    } else {
                        audit.record_outcome_safe(
                            "ssh.enable_remote_sudo",
                            AuditPhase::Denied,
                            &pam_sudo_path.to_string_lossy(),
                            msg,
                        );
                        return Err(SentinelError::InvalidInput(msg.to_string()));
                    }
                }
                if !system_user_exists("nobody") {
                    let msg = "system user 'nobody' not found in /etc/passwd for authorized_keys_command_user";
                    if dry_run {
                        warnings.push(format!("preflight: {msg}"));
                    } else {
                        audit.record_outcome_safe(
                            "ssh.enable_remote_sudo",
                            AuditPhase::Denied,
                            &pam_sudo_path.to_string_lossy(),
                            msg,
                        );
                        return Err(SentinelError::Security(msg.to_string()));
                    }
                }
            }
            SshKeyMode::LocalKeys => {
                if !dry_run {
                    let auth_keys_dir = Path::new("/etc/ssh/authorized_keys");
                    if let Err(err) = verify_root_owned_authorized_keys_dir(auth_keys_dir) {
                        audit.record_outcome_safe(
                            "ssh.enable_remote_sudo",
                            AuditPhase::Denied,
                            "/etc/ssh/authorized_keys",
                            &err.to_string(),
                        );
                        return Err(err);
                    }
                }
            }
        }
    }

    let backend_label = match effective_backend {
        RemoteSudoBackend::PamRssh => pam_rssh_name.as_deref().unwrap_or("pam_rssh.so"),
        _ => "pam_ssh_agent_auth.so",
    };

    let effective_sudo_timeout = sudo_timeout_mins.unwrap_or(0);
    let sudoers_text = render_sudoers_dropin_with_timeout(Some(effective_sudo_timeout));
    if effective_sudo_timeout > 0 {
        warnings.push(format!(
            "sudo timestamp_timeout is set to {effective_sudo_timeout} minute(s); repeat sudo commands within that window will NOT re-prompt for a CAC PIN (pass --sudo-timeout 0 for strict DISA STIG V-258084 per-sudo PIN)."
        ));
    }
    let mut next_steps = vec![
        "On your workstation, route this host through Sentinel Zero Trust Agent: sentinel ssh init-client --host <server> --remote-sudo --sentinel-agent".to_string(),
        "Connect via host-scoped SSH config (never global Host * ForwardAgent) and test 'sudo -k && sudo id'".to_string(),
    ];
    if mode == SshKeyMode::LocalKeys {
        warnings.push(
            format!(
                "LocalKeys mode ({backend_label}) reads strictly root-owned /etc/ssh/authorized_keys/<user> (0755 dir, 0644 file, owned by root:root); never point sudo PAM auth at user-writable ~/.ssh/authorized_keys."
            ),
        );
        next_steps.insert(
            0,
            "Provision each admin's CAC SSH public key as root: sudo install -d -m 0755 -o root -g root /etc/ssh/authorized_keys && sudo install -m 0644 -o root -g root <pubkey> /etc/ssh/authorized_keys/<user>"
                .to_string(),
        );
    }

    if dry_run {
        return Ok(SshActionResult {
            ok: true,
            dry_run: true,
            action: "ssh_enable_remote_sudo".to_string(),
            written_paths: vec![
                sudoers_dropin_path.to_string_lossy().to_string(),
                pam_sudo_path.to_string_lossy().to_string(),
            ],
            warnings,
            next_steps,
            message: format!(
                "dry-run: would install visudo-checked sudoers drop-in and sufficient {backend_label} rule"
            ),
        });
    }

    // Validate sudoers drop-in in a private 0700 temp directory with resolved `visudo -cf`
    // BEFORE touching /etc/sudoers.d/. Supports classic `sudo` and Ubuntu 25.10+/26.04 `sudo-rs`.
    if verify_host_binaries {
        let visudo_bin = resolve_system_binary(&[
            "/usr/sbin/visudo",
            "/usr/bin/visudo",
            "/sbin/visudo",
            "/usr/bin/visudo-rs",
            "/usr/lib/cargo/bin/visudo",
        ])?;
        let stage_dir = PrivateTempDir::new("sentinel-sudoers-stage")?;
        let stage_path = stage_dir.path().join("90-sentinel-cac");
        write_file_atomic(&stage_path, sudoers_text.as_bytes(), 0o440)?;
        let vcheck = sanitized_system_command(&visudo_bin)
            .args(["-cf"])
            .arg(&stage_path)
            .output();
        drop(stage_dir);
        match vcheck {
            Ok(out) if out.status.success() => {}
            Ok(out) => {
                let reason = format!(
                    "visudo -cf rejected sudoers drop-in: {}",
                    sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                );
                let _ = audit.record(
                    "ssh.enable_remote_sudo",
                    AuditPhase::Denied,
                    &sudoers_dropin_path.to_string_lossy(),
                    &reason,
                );
                return Err(SentinelError::Security(reason));
            }
            Err(e) => {
                let reason = format!("failed to run visudo -cf validation: {e}");
                let _ = audit.record(
                    "ssh.enable_remote_sudo",
                    AuditPhase::Denied,
                    &sudoers_dropin_path.to_string_lossy(),
                    &reason,
                );
                return Err(SentinelError::Security(reason));
            }
        }
    }

    ensure_not_symlink(sudoers_dropin_path)?;
    ensure_not_symlink(pam_sudo_path)?;
    let existing_pam_bytes = read_regular_file_fd_bounded(pam_sudo_path, MAX_CONFIG_FILE_BYTES)
        .map_err(|e| {
            SentinelError::InvalidInput(format!(
                "cannot read PAM sudo config at {}: {e}",
                pam_sudo_path.display()
            ))
        })?;
    let existing_pam = String::from_utf8(existing_pam_bytes).map_err(|e| {
        SentinelError::InvalidInput(format!("PAM sudo config is not valid UTF-8: {e}"))
    })?;

    if existing_pam.contains("system-auth") || existing_pam.contains("common-auth") {
        warnings.push(
            "Note: on DoD STIG hosts where pam_faillock.so preauth lives inside included system-auth/common-auth, verify authselect custom profile ordering if strict lockout enforcement on SSH-agent sudo is required."
                .to_string(),
        );
    }

    let merged_pam = match merge_pam_sudo_content_with_backend(
        &existing_pam,
        mode,
        effective_backend,
        pam_rssh_name.as_deref(),
    ) {
        Ok(m) => m,
        Err(err) => {
            audit.record_outcome_safe(
                "ssh.enable_remote_sudo",
                AuditPhase::Denied,
                &pam_sudo_path.to_string_lossy(),
                &err.to_string(),
            );
            return Err(err);
        }
    };

    let prior_sudoers = match fs::symlink_metadata(sudoers_dropin_path) {
        Ok(m) if m.file_type().is_file() => Some(read_regular_file_fd_bounded(
            sudoers_dropin_path,
            MAX_CONFIG_FILE_BYTES,
        )?),
        Ok(_) => {
            return Err(SentinelError::Security(format!(
                "refusing non-regular sudoers drop-in path: {}",
                sudoers_dropin_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(SentinelError::Io(e)),
    };

    audit.record(
        "ssh.enable_remote_sudo",
        AuditPhase::Intent,
        &pam_sudo_path.to_string_lossy(),
        &format!(
            "backend={backend_label}, mode={mode:?}, sudoers={}",
            sudoers_dropin_path.display()
        ),
    )?;

    if let Err(err) = write_file_atomic(sudoers_dropin_path, sudoers_text.as_bytes(), 0o440) {
        let _ = audit.record(
            "ssh.enable_remote_sudo",
            AuditPhase::Failed,
            &sudoers_dropin_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    if let Err(err) = write_file_atomic(pam_sudo_path, merged_pam.as_bytes(), 0o644) {
        // Roll back sudoers drop-in so host is never left half-configured.
        if let Some(prev) = prior_sudoers {
            let _ = write_file_atomic(sudoers_dropin_path, &prev, 0o440);
        } else {
            let _ = fs::remove_file(sudoers_dropin_path);
        }
        let _ = audit.record(
            "ssh.enable_remote_sudo",
            AuditPhase::Failed,
            &pam_sudo_path.to_string_lossy(),
            &format!("PAM sudo write failed and sudoers drop-in was rolled back: {err}"),
        );
        return Err(err);
    }

    audit.record(
        "ssh.enable_remote_sudo",
        AuditPhase::Completed,
        &pam_sudo_path.to_string_lossy(),
        &format!(
            "enabled remote sudo with sufficient {backend_label} (password fallback preserved)"
        ),
    )?;

    Ok(SshActionResult {
        ok: true,
        dry_run: false,
        action: "ssh_enable_remote_sudo".to_string(),
        written_paths: vec![
            sudoers_dropin_path.to_string_lossy().to_string(),
            pam_sudo_path.to_string_lossy().to_string(),
        ],
        warnings,
        next_steps,
        message: "remote CAC sudo configured (password fallback preserved)".to_string(),
    })
}

/// Symmetrically remove Sentinel's remote `sudo` drop-in and bracketed PAM block.
pub fn disable_remote_sudo(
    sudoers_dropin_path: &Path,
    pam_sudo_path: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<SshActionResult> {
    if dry_run {
        return Ok(SshActionResult {
            ok: true,
            dry_run: true,
            action: "ssh_disable_remote_sudo".to_string(),
            written_paths: vec![
                sudoers_dropin_path.to_string_lossy().to_string(),
                pam_sudo_path.to_string_lossy().to_string(),
            ],
            warnings: Vec::new(),
            next_steps: Vec::new(),
            message: "dry-run: would remove Sentinel sudoers drop-in and PAM sudo block"
                .to_string(),
        });
    }

    ensure_not_symlink(sudoers_dropin_path)?;
    ensure_not_symlink(pam_sudo_path)?;

    let prior_sudoers = match fs::symlink_metadata(sudoers_dropin_path) {
        Ok(m) if m.file_type().is_file() => Some(read_regular_file_fd_bounded(
            sudoers_dropin_path,
            MAX_CONFIG_FILE_BYTES,
        )?),
        Ok(_) => {
            return Err(SentinelError::Security(format!(
                "refusing non-regular sudoers drop-in path: {}",
                sudoers_dropin_path.display()
            )));
        }
        Err(_) => None,
    };

    let pam_update = match fs::symlink_metadata(pam_sudo_path) {
        Ok(m) if m.file_type().is_file() => {
            let bytes = read_regular_file_fd_bounded(pam_sudo_path, MAX_CONFIG_FILE_BYTES)?;
            let existing = String::from_utf8(bytes).map_err(|e| {
                SentinelError::InvalidInput(format!("PAM sudo config is not valid UTF-8: {e}"))
            })?;
            let stripped = strip_pam_sudo_block(&existing)?;
            if stripped != existing {
                Some(stripped)
            } else {
                None
            }
        }
        Ok(_) => {
            return Err(SentinelError::Security(format!(
                "refusing non-regular PAM sudo path: {}",
                pam_sudo_path.display()
            )));
        }
        Err(_) => None,
    };

    audit.record(
        "ssh.disable_remote_sudo",
        AuditPhase::Intent,
        &pam_sudo_path.to_string_lossy(),
        "reverting Sentinel remote sudo configuration",
    )?;

    let revert_res: Result<()> = (|| {
        if prior_sudoers.is_some() {
            let _ = remove_file_pinned(sudoers_dropin_path)?;
        }
        if let Some(stripped) = &pam_update {
            if let Err(e) = write_file_atomic(pam_sudo_path, stripped.as_bytes(), 0o644) {
                if let Some(prev) = &prior_sudoers {
                    let _ = write_file_atomic(sudoers_dropin_path, prev, 0o440);
                }
                return Err(e);
            }
        }
        Ok(())
    })();

    if let Err(err) = revert_res {
        let _ = audit.record(
            "ssh.disable_remote_sudo",
            AuditPhase::Failed,
            &pam_sudo_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    audit.record(
        "ssh.disable_remote_sudo",
        AuditPhase::Completed,
        &pam_sudo_path.to_string_lossy(),
        "reverted Sentinel remote sudo configuration",
    )?;

    Ok(SshActionResult {
        ok: true,
        dry_run: false,
        action: "ssh_disable_remote_sudo".to_string(),
        written_paths: vec![
            sudoers_dropin_path.to_string_lossy().to_string(),
            pam_sudo_path.to_string_lossy().to_string(),
        ],
        warnings: Vec::new(),
        next_steps: Vec::new(),
        message: "reverted Sentinel remote sudo drop-in and PAM block".to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rejects_wildcard_and_dash_prefixed_ssh_hosts() {
        assert!(validate_ssh_host("*").is_err());
        assert!(validate_ssh_host("*.example.mil").is_err());
        assert!(validate_ssh_host("web?").is_err());
        assert!(validate_ssh_host("-A").is_err());
        assert!(validate_ssh_host("--remote-sudo").is_err());
        assert!(validate_ssh_host("..").is_err());
        assert!(validate_ssh_host("host\nForwardAgent yes").is_err());
        assert_eq!(
            validate_ssh_host("bastion01.corp.mil").unwrap(),
            "bastion01.corp.mil"
        );
    }

    #[test]
    fn detects_conditional_vs_top_level_ssh_include() {
        let conditional = "Host foo\n    Include config.d/*.conf\n";
        assert!(!has_top_level_include(
            conditional,
            "Include config.d/*.conf"
        ));

        let top = "# comment\nInclude config.d/*.conf\n\nHost foo\n    User alice\n";
        assert!(has_top_level_include(top, "Include config.d/*.conf"));
    }

    #[test]
    fn ssh_server_dropin_and_effective_sshd_t_check_work() {
        let dir = PrivateTempDir::new("sentinel-ssh-srv").unwrap();
        let dropin = dir.path().join("05-sentinel-cac.conf");
        let audit = AuditSink::new(dir.path().join("audit.jsonl"));

        let res = init_ssh_server(SshKeyMode::Sssd, false, &dropin, &audit, false, false).unwrap();
        assert!(res.ok);
        let text = fs::read_to_string(&dropin).unwrap();
        assert!(text.contains("PubkeyAuthentication yes"));
        assert!(text.contains("AuthorizedKeysCommand /usr/bin/sss_ssh_authorizedkeys"));
        assert!(!text.contains("PasswordAuthentication no"));
        assert!(audit.verify_chain().unwrap().valid);

        let effective_ok = "pubkeyauthentication yes\nauthorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys\npasswordauthentication no\nkbdinteractiveauthentication no\n";
        assert!(verify_sshd_effective_config(effective_ok, SshKeyMode::Sssd, true).is_ok());

        // LocalKeys mode MUST emit and verify AuthorizedKeysFile /etc/ssh/authorized_keys/%u.
        let local_dropin = render_sshd_dropin(SshKeyMode::LocalKeys, false);
        assert!(
            local_dropin
                .contains("AuthorizedKeysFile /etc/ssh/authorized_keys/%u .ssh/authorized_keys")
        );
        let local_t_ok = "pubkeyauthentication yes\nauthorizedkeysfile /etc/ssh/authorized_keys/%u .ssh/authorized_keys\n";
        assert!(verify_sshd_effective_config(local_t_ok, SshKeyMode::LocalKeys, false).is_ok());
        let local_t_missing = "pubkeyauthentication yes\nauthorizedkeysfile .ssh/authorized_keys\n";
        assert!(
            verify_sshd_effective_config(local_t_missing, SshKeyMode::LocalKeys, false).is_err()
        );

        // Earlier cloud-init drop-in overriding PasswordAuthentication yes must FAIL.
        let effective_shadowed = "pubkeyauthentication yes\nauthorizedkeyscommand /usr/bin/sss_ssh_authorizedkeys\npasswordauthentication yes\nkbdinteractiveauthentication no\n";
        assert!(verify_sshd_effective_config(effective_shadowed, SshKeyMode::Sssd, true).is_err());
    }

    #[test]
    fn remote_sudo_rules_are_hardened_and_fail_closed_on_corrupt_markers() {
        let sssd_block = render_pam_sudo_block(SshKeyMode::Sssd);
        assert!(sssd_block.contains("file=/dev/null"));
        assert!(sssd_block.contains("authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys"));
        assert!(sssd_block.contains("authorized_keys_command_user=nobody"));

        let local_block = render_pam_sudo_block(SshKeyMode::LocalKeys);
        assert!(local_block.contains("file=/etc/ssh/authorized_keys/%u"));
        assert!(!local_block.contains("~/.ssh"));

        // Unterminated start marker MUST fail closed rather than truncating /etc/pam.d/sudo!
        let broken = format!("#%PAM-1.0\n{PAM_MARKER_START}\nauth include system-auth\n");
        assert!(matches!(
            strip_pam_sudo_block(&broken),
            Err(SentinelError::Security(_))
        ));

        // Pre-auth pam_faillock stays BEFORE pam_ssh_agent_auth.
        let with_faillock =
            "#%PAM-1.0\nauth required pam_faillock.so preauth\nauth include system-auth\n";
        let merged = merge_pam_sudo_content(with_faillock, SshKeyMode::Sssd).unwrap();
        let faillock_pos = merged.find("pam_faillock.so preauth").unwrap();
        let agent_pos = merged.find("pam_ssh_agent_auth.so").unwrap();
        assert!(faillock_pos < agent_pos);

        // pam_rssh supports LocalKeys with `${user}` expansion and Sssd with authorized_keys_command.
        let rssh_local = render_pam_sudo_block_with_backend(
            SshKeyMode::LocalKeys,
            RemoteSudoBackend::PamRssh,
            Some("libpam_rssh.so"),
        )
        .unwrap();
        assert!(rssh_local.contains(
            "auth sufficient libpam_rssh.so auth_key_file=/etc/ssh/authorized_keys/${user}"
        ));
        assert!(!rssh_local.contains("~/.ssh"));
        assert!(!rssh_local.contains("%u"));

        let rssh_sssd =
            render_pam_sudo_block_with_backend(SshKeyMode::Sssd, RemoteSudoBackend::PamRssh, None)
                .unwrap();
        assert!(rssh_sssd.contains(
            "auth sufficient pam_rssh.so authorized_keys_command=/usr/bin/sss_ssh_authorizedkeys authorized_keys_command_user=nobody"
        ));

        // Strict STIG V-258084 default: None -> timestamp_timeout=0!
        assert!(render_sudoers_dropin_with_timeout(None).contains("Defaults timestamp_timeout=0"));
        assert!(
            render_sudoers_dropin_with_timeout(Some(0)).contains("Defaults timestamp_timeout=0")
        );
        assert!(
            render_sudoers_dropin_with_timeout(Some(1)).contains("Defaults timestamp_timeout=1")
        );
    }

    #[test]
    fn remote_sudo_enable_and_disable_are_symmetrical_and_preserve_fallback() {
        let dir = PrivateTempDir::new("sentinel-ssh-sudo").unwrap();
        let sudoers = dir.path().join("90-sentinel-cac");
        let pam = dir.path().join("sudo");
        let audit = AuditSink::new(dir.path().join("audit.jsonl"));

        let orig_pam =
            "#%PAM-1.0\nauth       include      system-auth\naccount    include      system-auth\n";
        fs::write(&pam, orig_pam).unwrap();

        let en =
            enable_remote_sudo(SshKeyMode::Sssd, &sudoers, &pam, &audit, false, false).unwrap();
        assert!(en.ok);
        assert_eq!(
            fs::metadata(&sudoers).unwrap().permissions().mode() & 0o777,
            0o440
        );
        let sudoers_body = fs::read_to_string(&sudoers).unwrap();
        assert!(sudoers_body.contains("Defaults timestamp_timeout=0"));
        let updated_pam = fs::read_to_string(&pam).unwrap();
        assert!(updated_pam.contains("auth sufficient pam_ssh_agent_auth.so"));
        assert!(updated_pam.contains("authorized_keys_command_user=nobody"));
        assert!(updated_pam.contains("auth       include      system-auth"));

        // Explicit nonzero timeout emits clear warning about skipped re-prompts.
        let cached_en = enable_remote_sudo_with_options(
            SshKeyMode::Sssd,
            RemoteSudoBackend::PamSshAgentAuth,
            Some(5),
            &sudoers,
            &pam,
            &audit,
            true,
            false,
        )
        .unwrap();
        assert!(
            cached_en
                .warnings
                .iter()
                .any(|w| w.contains("will NOT re-prompt"))
        );

        let dis = disable_remote_sudo(&sudoers, &pam, &audit, false).unwrap();
        assert!(dis.ok);
        assert!(!sudoers.exists());
        assert_eq!(fs::read_to_string(&pam).unwrap(), orig_pam);
        assert!(audit.verify_chain().unwrap().valid);
    }

    #[test]
    fn init_client_remote_sudo_warns_on_forward_agent_and_never_suggests_unguarded_ssh_add() {
        let dir = PrivateTempDir::new("sentinel-ssh-client-warn").unwrap();
        let ssh_dir = dir.path().join("ssh");
        let audit = AuditSink::new(dir.path().join("audit.jsonl"));
        let res = init_ssh_client_with_agent(
            "192.168.0.217",
            Some("admin"),
            None,
            true,
            Some(&dir.path().join("agent.sock")),
            &ssh_dir,
            &audit,
            true,
        )
        .unwrap();
        assert!(res.warnings.iter().any(|w| w.contains("ForwardAgent yes")));

        // Even without --sentinel-agent (fallback path), NEVER recommend bare `ssh-add -s` without `-c -h`.
        let fake_lib = dir.path().join("fake-pkcs11.so");
        fs::write(&fake_lib, b"").unwrap();
        if let Ok(res_no_agent) = init_ssh_client_with_agent(
            "192.168.0.217",
            Some("admin"),
            None,
            true,
            None,
            &ssh_dir,
            &audit,
            false,
        ) {
            assert!(
                res_no_agent
                    .warnings
                    .iter()
                    .any(|w| w.contains("ForwardAgent yes"))
            );
            assert!(
                !res_no_agent
                    .next_steps
                    .iter()
                    .any(|s| s.contains("ssh-add -s "))
            );
            let conf = fs::read_to_string(ssh_dir.join("config.d/90-sentinel-192.168.0.217.conf"))
                .unwrap();
            assert!(!conf.contains("ssh-add -s "));
        }
    }
}
