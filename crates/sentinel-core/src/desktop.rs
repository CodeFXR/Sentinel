//! Linux Workstation Smart Card Desktop Integration (`sentinel desktop`).
//!
//! Configures workstation-side CAC capabilities cleanly with `--dry-run` previews,
//! Dread Ledger auditing, and symmetrical rollback:
//! - Firefox and Chromium/Chrome/Brave/Edge NSS PKCS#11 databases (`modutil` + `certutil`
//!   pointing at `p11-kit-proxy.so` or `opensc-pkcs11.so`, plus validated DoD Root CAs /
//!   system `p11-kit-trust.so` awareness).
//! - Omnissa Horizon Client (and legacy VMware Horizon Client) smart card redirection
//!   readiness and atomic root-verified PKCS#11 symlink wiring.
//! - GNOME / KDE / Wayland screen lock on CAC removal (`gsettings` with hardened
//!   `env_clear()` user session env + `gdbus --timeout 3` / `loginctl` session resolution).
//! - `systemd --user` background agent service (`sentinel-agent.service`) with
//!   strict binary validation, `UMask=0077`, and `NoNewPrivileges=true`.

use crate::audit::{AuditPhase, AuditSink};
use crate::error::{Result, SentinelError};
use crate::platform::{DistroFamily, PlatformInfo, current_euid};
use crate::security::{
    ensure_not_symlink, read_regular_file_fd_bounded, remove_file_pinned, resolve_system_binary,
    sanitize_terminal, sanitized_system_command, validate_trusted_system_library,
    verify_root_owned_dir_and_ancestors, write_file_atomic,
};
use crate::ssh::discover_pkcs11_library;
use crate::trust::{PINNED_DOD_ROOT_SHA256, parse_ca_certs_from_bytes};
use serde::Serialize;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

const MODULE_DISPLAY_NAME: &str = "Sentinel DoD CAC";
const MAX_ROOT_CERT_BYTES: u64 = 64 * 1024;

/// Build a hardened command for user-session desktop tools (`gsettings`, `gdbus`, `loginctl`,
/// `modutil`, `certutil`, `systemctl --user`). Starts from `sanitized_system_command`
/// (`env_clear()` + clean `PATH`) and forwards ONLY safe user session variables.
fn user_session_command(binary: &Path) -> Command {
    let mut cmd = sanitized_system_command(binary);
    for key in [
        "HOME",
        "USER",
        "XDG_RUNTIME_DIR",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "XDG_CURRENT_DESKTOP",
        "XDG_SESSION_ID",
        "XDG_SESSION_TYPE",
        "WAYLAND_DISPLAY",
        "DISPLAY",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    cmd
}

/// Check whether OS-wide `p11-kit-trust` provides DoD Root CAs automatically to native NSS
/// browsers (Fedora/RHEL `libnssckbi.so -> p11-kit-trust.so`, plus Debian anchor check).
fn system_p11_kit_has_dod_roots() -> bool {
    const P11_KIT_TRUST_LIBS: &[&str] = &[
        "/usr/lib64/pkcs11/p11-kit-trust.so",
        "/usr/lib/x86_64-linux-gnu/pkcs11/p11-kit-trust.so",
        "/usr/lib/aarch64-linux-gnu/pkcs11/p11-kit-trust.so",
    ];
    if !P11_KIT_TRUST_LIBS.iter().any(|p| Path::new(p).is_file()) {
        return false;
    }

    // Check Sentinel-installed anchors or Red Hat trust bundle comments.
    const ANCHOR_DIRS: &[&str] = &[
        "/etc/pki/ca-trust/source/anchors",
        "/usr/local/share/ca-certificates",
    ];
    for dir in ANCHOR_DIRS {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name.contains("dod") && (name.ends_with(".crt") || name.ends_with(".pem")) {
                    return true;
                }
            }
        }
    }

    const SYSTEM_CA_BUNDLES: &[&str] = &["/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"];
    SYSTEM_CA_BUNDLES.iter().any(|p| {
        fs::read_to_string(p)
            .map(|txt| txt.contains("DoD Root CA") || txt.contains("DoD_Root_CA"))
            .unwrap_or(false)
    })
}

/// Status of a discovered browser NSS database.
#[derive(Debug, Clone, Serialize)]
pub struct BrowserNssStatus {
    pub browser: String,
    pub db_path: String,
    pub pkcs11_registered: bool,
    pub dod_roots_present: bool,
}

/// Status of Omnissa / VMware Horizon Client smart card redirection on this workstation.
#[derive(Debug, Clone, Serialize)]
pub struct OmnissaStatus {
    pub installed: bool,
    pub pkcs11_dir: Option<String>,
    pub opensc_linked: bool,
    pub detail: String,
}

/// Status of desktop screen-lock-on-CAC-removal policy.
#[derive(Debug, Clone, Serialize)]
pub struct LockOnRemovalStatus {
    pub desktop_env: String,
    pub enabled: bool,
    pub current_value: String,
}

/// Status of workstation OS login / lock-screen / local `sudo` smart card PAM configuration.
#[derive(Debug, Clone, Serialize)]
pub struct OsLogonStatus {
    pub enabled: bool,
    pub required: bool,
    pub gdm_smartcard_enabled: bool,
    pub sssd_configured: bool,
    pub summary: String,
}

/// Status of the `systemd --user` background agent service (`sentinel-agent.service`).
#[derive(Debug, Clone, Serialize)]
pub struct BackgroundServiceStatus {
    pub unit_installed: bool,
    pub enabled: bool,
    pub active: bool,
    pub unit_path: String,
    pub detail: String,
}

/// Consolidated workstation desktop CAC status (`sentinel desktop status`).
#[derive(Debug, Clone, Serialize)]
pub struct DesktopStatusReport {
    pub pkcs11_module: Option<String>,
    pub certutil_available: bool,
    pub modutil_available: bool,
    pub browsers: Vec<BrowserNssStatus>,
    pub omnissa: OmnissaStatus,
    pub lock_on_removal: LockOnRemovalStatus,
    pub os_logon: OsLogonStatus,
    pub background_service: BackgroundServiceStatus,
}

/// Action result for `sentinel desktop` mutations.
#[derive(Debug, Clone, Serialize)]
pub struct DesktopActionResult {
    pub ok: bool,
    pub dry_run: bool,
    pub action: String,
    pub targets: Vec<String>,
    pub warnings: Vec<String>,
    pub message: String,
}

/// Prefer `p11-kit-proxy.so` for browsers (prevents PKCS#11 contention with SSSD/OpenSC),
/// falling back to `opensc-pkcs11.so`.
pub fn discover_browser_pkcs11_library() -> Result<String> {
    const CANDIDATES: &[&str] = &[
        "/usr/lib64/p11-kit-proxy.so",
        "/usr/lib/x86_64-linux-gnu/p11-kit-proxy.so",
        "/usr/lib/aarch64-linux-gnu/p11-kit-proxy.so",
        "/usr/lib/p11-kit-proxy.so",
    ];
    for c in CANDIDATES {
        if let Ok(v) = validate_trusted_system_library(c) {
            return Ok(v);
        }
    }
    discover_pkcs11_library(None)
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_dir() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

fn is_real_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file() && !m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Discover user Firefox and Chromium/Chrome/Brave/Edge NSS SQLite (`cert9.db`) databases
/// without traversing symlinks.
pub fn discover_nss_databases(home_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();

    let nssdb = home_dir.join(".pki").join("nssdb");
    if is_real_dir(&nssdb) {
        found.push(("Chromium / Chrome / Brave / Edge".to_string(), nssdb));
    }

    let ff_roots = [
        ("Firefox", home_dir.join(".mozilla").join("firefox")),
        (
            "Firefox (Flatpak)",
            home_dir
                .join(".var")
                .join("app")
                .join("org.mozilla.firefox")
                .join(".mozilla")
                .join("firefox"),
        ),
        (
            "Firefox (Snap)",
            home_dir
                .join("snap")
                .join("firefox")
                .join("common")
                .join(".mozilla")
                .join("firefox"),
        ),
    ];

    for (label, root) in ff_roots {
        if !is_real_dir(&root) {
            continue;
        }
        if let Ok(rd) = fs::read_dir(&root) {
            let mut dirs: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
            dirs.sort();
            for p in dirs {
                if is_real_dir(&p) && is_real_file(&p.join("cert9.db")) {
                    let prof = p.file_name().and_then(|n| n.to_str()).unwrap_or("profile");
                    found.push((format!("{label} ({prof})"), p));
                }
            }
        }
    }

    found
}

fn modutil_lists_cac_module(stdout: &str) -> bool {
    stdout.contains("opensc-pkcs11")
        || stdout.contains("p11-kit-proxy")
        || stdout.contains("CoolKey")
        || stdout.contains(MODULE_DISPLAY_NAME)
}

fn certutil_has_exact_nickname(cert_list_stdout: &str, nick: &str) -> bool {
    for line in cert_list_stdout.lines() {
        let trimmed = line.trim_end();
        if let Some(rest) = trimmed.strip_prefix(nick) {
            if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
                return true;
            }
        }
    }
    false
}

fn validate_cert_nickname(nick: &str) -> bool {
    !nick.is_empty()
        && nick.len() <= 128
        && nick
            .bytes()
            .next()
            .map(|b| b.is_ascii_alphanumeric())
            .unwrap_or(false)
        && nick
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
}

/// Inspect workstation browser NSS, Omnissa Horizon Client, OS logon, background service, and
/// lock-on-removal readiness.
pub fn inspect_desktop_status(home_dir: &Path) -> DesktopStatusReport {
    let pkcs11_module = discover_browser_pkcs11_library().ok();
    let certutil = resolve_system_binary(&["/usr/bin/certutil"]).ok();
    let modutil = resolve_system_binary(&["/usr/bin/modutil"]).ok();
    let os_p11_dod = system_p11_kit_has_dod_roots();

    let mut browsers = Vec::new();
    for (browser, db_path) in discover_nss_databases(home_dir) {
        let db_arg = format!("sql:{}", db_path.display());
        let pkcs11_registered = modutil
            .as_ref()
            .and_then(|bin| {
                user_session_command(bin)
                    .args(["-dbdir", &db_arg, "-list"])
                    .output()
                    .ok()
            })
            .filter(|o| o.status.success())
            .map(|o| modutil_lists_cac_module(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or(false);

        let local_dod_roots = certutil
            .as_ref()
            .and_then(|bin| {
                user_session_command(bin)
                    .args(["-d", &db_arg, "-L"])
                    .output()
                    .ok()
            })
            .filter(|o| o.status.success())
            .map(|o| {
                let txt = String::from_utf8_lossy(&o.stdout);
                txt.contains("DoD Root CA") || txt.contains("DoD_Root_CA")
            })
            .unwrap_or(false);

        // Sandboxed Flatpak/Snap Firefox bundles its own libnssckbi.so and does NOT inherit
        // host p11-kit-trust.so automatically.
        let is_sandboxed_browser = browser.contains("(Flatpak)") || browser.contains("(Snap)");
        let dod_roots_present = if is_sandboxed_browser {
            local_dod_roots
        } else {
            local_dod_roots || os_p11_dod
        };

        browsers.push(BrowserNssStatus {
            browser,
            db_path: db_path.to_string_lossy().to_string(),
            pkcs11_registered,
            dod_roots_present,
        });
    }

    let omnissa = inspect_omnissa_status();
    let lock_on_removal = inspect_lock_on_removal();
    let os_logon = inspect_os_logon_status();
    let background_service = inspect_user_agent_service(home_dir);

    DesktopStatusReport {
        pkcs11_module,
        certutil_available: certutil.is_some(),
        modutil_available: modutil.is_some(),
        browsers,
        omnissa,
        lock_on_removal,
        os_logon,
        background_service,
    }
}

/// Verify that a local DoD root CA directory is a non-symlink directory owned by root or the
/// current user and not group/world-writable before importing roots into browser trust stores.
fn verify_trusted_roots_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(SentinelError::Security(format!(
            "refusing non-directory or symlink DoD roots path: {}",
            dir.display()
        )));
    }
    let euid = current_euid();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(SentinelError::Security(format!(
            "DoD roots directory {} owned by untrusted uid {}",
            dir.display(),
            meta.uid()
        )));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(SentinelError::Security(format!(
            "DoD roots directory {} is group- or world-writable",
            dir.display()
        )));
    }
    Ok(())
}

/// Register DoD CAC PKCS#11 module (`p11-kit-proxy.so` / `opensc-pkcs11.so`) and validated
/// bundled DoD Root CAs into discovered Firefox and Chromium/Chrome/Brave/Edge NSS databases.
pub fn configure_browsers_nss(
    home_dir: &Path,
    dod_roots_dir: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<DesktopActionResult> {
    let pkcs11_lib = discover_browser_pkcs11_library()?;
    let mut dbs = discover_nss_databases(home_dir);
    if dbs.is_empty() {
        let nssdb = home_dir.join(".pki").join("nssdb");
        dbs.push(("Chromium / Chrome / Brave / Edge".to_string(), nssdb));
    }

    let targets: Vec<String> = dbs
        .iter()
        .map(|(b, p)| format!("{b}: {}", p.display()))
        .collect();
    let mut warnings = Vec::new();

    if dry_run {
        return Ok(DesktopActionResult {
            ok: true,
            dry_run: true,
            action: "desktop_configure_browsers".to_string(),
            targets,
            warnings,
            message: format!(
                "dry-run: would verify/register {} and DoD Root CAs into {} browser NSS database(s)",
                pkcs11_lib,
                dbs.len()
            ),
        });
    }

    let certutil = resolve_system_binary(&["/usr/bin/certutil"]).map_err(|_| {
        SentinelError::InvalidInput(
            "/usr/bin/certutil not found; install nss-tools (Fedora/RHEL) or libnss3-tools (Ubuntu/Debian)".into(),
        )
    })?;
    let modutil = resolve_system_binary(&["/usr/bin/modutil"]).map_err(|_| {
        SentinelError::InvalidInput(
            "/usr/bin/modutil not found; install nss-tools (Fedora/RHEL) or libnss3-tools (Ubuntu/Debian)".into(),
        )
    })?;

    audit.record(
        "desktop.browsers",
        AuditPhase::Intent,
        &home_dir.to_string_lossy(),
        &format!(
            "verifying/registering {pkcs11_lib} into {} NSS DB(s)",
            dbs.len()
        ),
    )?;

    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let mut validated_roots: Vec<(String, PathBuf, String)> = Vec::new();
    if fs::symlink_metadata(dod_roots_dir).is_ok() {
        verify_trusted_roots_dir(dod_roots_dir)?;
        let mut entries: Vec<PathBuf> = fs::read_dir(dod_roots_dir)?
            .flatten()
            .map(|e| e.path())
            .collect();
        entries.sort();
        for p in entries {
            if !is_real_file(&p) || p.extension().and_then(|e| e.to_str()) != Some("crt") {
                continue;
            }
            let Some(nick) = p.file_stem().and_then(|s| s.to_str()) else {
                continue;
            };
            if !validate_cert_nickname(nick) {
                warnings.push(format!(
                    "Skipped unsafe root filename '{}'",
                    sanitize_terminal(nick)
                ));
                continue;
            }
            let bytes = match read_regular_file_fd_bounded(&p, MAX_ROOT_CERT_BYTES) {
                Ok(b) => b,
                Err(e) => {
                    warnings.push(format!("Skipped unreadable root cert '{nick}': {e}"));
                    continue;
                }
            };
            match parse_ca_certs_from_bytes(nick, &bytes, true) {
                Ok(parsed) => {
                    if let Some(root_cert) = parsed.into_iter().find(|c| {
                        c.is_self_signed
                            && c.not_before_unix <= now_unix
                            && now_unix <= c.not_after_unix
                    }) {
                        // Pin browser NSS imports strictly to verified DoD Root CA hashes (AxL P0 #10).
                        let pinned_ok = PINNED_DOD_ROOT_SHA256.iter().any(|(_, expected)| {
                            crate::security::constant_time_eq(
                                root_cert.der_sha256.as_bytes(),
                                expected.as_bytes(),
                            )
                        });
                        if pinned_ok {
                            validated_roots.push((nick.to_string(), p, root_cert.der_sha256));
                        } else {
                            warnings.push(format!(
                                "Skipped unpinned root cert '{}' (SHA256:{})",
                                nick, root_cert.der_sha256
                            ));
                        }
                    } else {
                        warnings.push(format!(
                            "Skipped expired or not-yet-valid root cert '{nick}'"
                        ));
                    }
                }
                Err(e) => {
                    warnings.push(format!("Skipped invalid CA root cert '{nick}': {e}"));
                }
            }
        }
    }

    let os_p11_dod = system_p11_kit_has_dod_roots();
    if validated_roots.is_empty() && !os_p11_dod {
        warnings.push(format!(
            "No valid local DoD root certificates found in {} (install sentinel-dod-pki or run 'sudo sentinel trust install').",
            dod_roots_dir.display()
        ));
    }

    let mut added_pkcs11 = 0usize;
    let mut already_pkcs11 = 0usize;
    let mut added_roots = 0usize;

    for (browser, db_path) in &dbs {
        if let Ok(meta) = fs::symlink_metadata(db_path) {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                warnings.push(format!(
                    "{browser}: refused symlinked NSS dir {}",
                    db_path.display()
                ));
                continue;
            }
        } else {
            if let Some(parent) = db_path.parent() {
                if !parent.exists() {
                    fs::DirBuilder::new()
                        .recursive(true)
                        .mode(0o700)
                        .create(parent)?;
                }
            }
            fs::DirBuilder::new().mode(0o700).create(db_path)?;
        }

        let db_arg = format!("sql:{}", db_path.display());
        if !is_real_file(&db_path.join("cert9.db")) {
            let init_out = user_session_command(&certutil)
                .args(["-d", &db_arg, "-N", "--empty-password"])
                .output()?;
            if !init_out.status.success() {
                warnings.push(format!(
                    "{browser}: certutil -N init failed: {}",
                    sanitize_terminal(String::from_utf8_lossy(&init_out.stderr).trim())
                ));
                continue;
            }
        }

        if browser.contains("(Flatpak)") || browser.contains("(Snap)") {
            warnings.push(format!(
                "{browser}: sandboxed Firefox cannot load host {pkcs11_lib} directly; native Firefox or Chromium is recommended for CAC."
            ));
        } else {
            let list_out = user_session_command(&modutil)
                .args(["-dbdir", &db_arg, "-list"])
                .output()?;
            if !list_out.status.success() {
                warnings.push(format!(
                    "{browser}: modutil -list failed (close browser first): {}",
                    sanitize_terminal(String::from_utf8_lossy(&list_out.stderr).trim())
                ));
            } else {
                let list_txt = String::from_utf8_lossy(&list_out.stdout);
                if list_txt.contains(&pkcs11_lib) || modutil_lists_cac_module(&list_txt) {
                    already_pkcs11 += 1;
                } else {
                    let add = user_session_command(&modutil)
                        .args([
                            "-force",
                            "-dbdir",
                            &db_arg,
                            "-add",
                            MODULE_DISPLAY_NAME,
                            "-libfile",
                            &pkcs11_lib,
                        ])
                        .output()?;
                    if add.status.success() {
                        added_pkcs11 += 1;
                    } else {
                        warnings.push(format!(
                            "{browser}: modutil failed (close browser first): {}",
                            sanitize_terminal(String::from_utf8_lossy(&add.stderr).trim())
                        ));
                    }
                }
            }
        }

        let cert_list = user_session_command(&certutil)
            .args(["-d", &db_arg, "-L"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();

        for (nick, root_crt, expected_sha256) in &validated_roots {
            if certutil_has_exact_nickname(&cert_list, nick) {
                // Verify the existing NSS entry's certificate fingerprint matches the pinned DoD root!
                let export_ok = user_session_command(&certutil)
                    .args(["-d", &db_arg, "-L", "-n", nick, "-a"])
                    .output()
                    .ok()
                    .filter(|o| o.status.success())
                    .and_then(|o| parse_ca_certs_from_bytes(nick, &o.stdout, true).ok())
                    .map(|certs| {
                        certs.iter().any(|c| {
                            crate::security::constant_time_eq(
                                c.der_sha256.as_bytes(),
                                expected_sha256.as_bytes(),
                            )
                        })
                    })
                    .unwrap_or(false);
                if export_ok {
                    continue;
                }
                // Replace mismatched/stale cert under this nickname.
                let _ = user_session_command(&certutil)
                    .args(["-d", &db_arg, "-D", "-n", nick])
                    .output();
            }
            let out = user_session_command(&certutil)
                .args(["-d", &db_arg, "-A", "-t", "C,,", "-n", nick, "-i"])
                .arg(root_crt)
                .output()?;
            if out.status.success() {
                added_roots += 1;
            } else {
                warnings.push(format!(
                    "{browser}: failed to import {nick}: {}",
                    sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                ));
            }
        }
    }

    let message = if added_pkcs11 == 0 && added_roots == 0 && warnings.is_empty() {
        format!(
            "All {} browser profile(s) already configured for CAC + DoD roots (no changes needed).",
            dbs.len()
        )
    } else if !warnings.is_empty() {
        format!(
            "Checked {} browser profile(s) (+{} PKCS#11, +{} roots, {} already ready). Warning: {}",
            dbs.len(),
            added_pkcs11,
            added_roots,
            already_pkcs11,
            warnings.join(" | ")
        )
    } else {
        format!(
            "Configured {} browser profile(s) (+{} PKCS#11, +{} DoD roots, {} already ready).",
            dbs.len(),
            added_pkcs11,
            added_roots,
            already_pkcs11
        )
    };

    audit.record(
        "desktop.browsers",
        AuditPhase::Completed,
        &home_dir.to_string_lossy(),
        &message,
    )?;

    Ok(DesktopActionResult {
        ok: warnings.is_empty(),
        dry_run: false,
        action: "desktop_configure_browsers".to_string(),
        targets,
        warnings,
        message,
    })
}

/// Remove Sentinel's registered PKCS#11 smart card module and DoD Root CA entries from
/// discovered user browser NSS databases (symmetric rollback for `configure_browsers_nss`, AxL P0 #10).
pub fn remove_browsers_nss(
    home_dir: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<DesktopActionResult> {
    let dbs = discover_nss_databases(home_dir);
    let targets: Vec<String> = dbs
        .iter()
        .map(|(name, p)| format!("{name}: {}", p.display()))
        .collect();
    if dry_run {
        return Ok(DesktopActionResult {
            ok: true,
            dry_run: true,
            action: "desktop_remove_browsers".to_string(),
            targets,
            warnings: Vec::new(),
            message: format!(
                "dry-run: would remove Sentinel PKCS#11 module and DoD root entries from {} NSS database(s)",
                dbs.len()
            ),
        });
    }
    let certutil = resolve_system_binary(&["/usr/bin/certutil"]).map_err(|_| {
        SentinelError::InvalidInput(
            "/usr/bin/certutil not found; install nss-tools / libnss3-tools".into(),
        )
    })?;
    let modutil = resolve_system_binary(&["/usr/bin/modutil"]).map_err(|_| {
        SentinelError::InvalidInput(
            "/usr/bin/modutil not found; install nss-tools / libnss3-tools".into(),
        )
    })?;

    audit.record(
        "desktop.browsers_remove",
        AuditPhase::Intent,
        &home_dir.to_string_lossy(),
        &format!(
            "removing Sentinel PKCS#11 module/roots from {} NSS DB(s)",
            dbs.len()
        ),
    )?;

    let mut warnings = Vec::new();
    let mut removed_modules = 0usize;
    let mut removed_roots = 0usize;
    let root_nicks = [
        "DoD_Root_CA_3",
        "DoD_Root_CA_4",
        "DoD_Root_CA_5",
        "DoD_Root_CA_6",
    ];

    for (browser, db_path) in &dbs {
        if !is_real_file(&db_path.join("cert9.db")) {
            continue;
        }
        let db_arg = format!("sql:{}", db_path.display());
        if !browser.contains("(Flatpak)") && !browser.contains("(Snap)") {
            let del = user_session_command(&modutil)
                .args(["-force", "-dbdir", &db_arg, "-delete", MODULE_DISPLAY_NAME])
                .output()?;
            if del.status.success() {
                removed_modules += 1;
            }
        }
        let cert_list = user_session_command(&certutil)
            .args(["-d", &db_arg, "-L"])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();
        for nick in root_nicks {
            if certutil_has_exact_nickname(&cert_list, nick) {
                let del_c = user_session_command(&certutil)
                    .args(["-d", &db_arg, "-D", "-n", nick])
                    .output()?;
                if del_c.status.success() {
                    removed_roots += 1;
                } else {
                    warnings.push(format!("{browser}: failed to delete {nick}"));
                }
            }
        }
    }

    let message = format!(
        "Removed {} Sentinel PKCS#11 module(s) and {} DoD root entry(ies) across {} NSS database(s).",
        removed_modules,
        removed_roots,
        dbs.len()
    );
    audit.record(
        "desktop.browsers_remove",
        AuditPhase::Completed,
        &home_dir.to_string_lossy(),
        &message,
    )?;

    Ok(DesktopActionResult {
        ok: warnings.is_empty(),
        dry_run: false,
        action: "desktop_remove_browsers".to_string(),
        targets,
        warnings,
        message,
    })
}

/// Inspect Omnissa Horizon Client (or legacy VMware Horizon Client) PKCS#11 smart card readiness.
pub fn inspect_omnissa_status() -> OmnissaStatus {
    const CLIENT_ROOTS: &[(&str, &str)] = &[
        (
            "/usr/lib/omnissa/horizon",
            "/usr/lib/omnissa/horizon/pkcs11",
        ),
        ("/usr/lib/vmware/view", "/usr/lib/vmware/view/pkcs11"),
    ];
    for (root, p11_dir) in CLIENT_ROOTS {
        if is_real_dir(Path::new(root)) {
            let link_path = Path::new(p11_dir).join("libopensc-pkcs11.so");
            let linked = validate_trusted_system_library(&link_path.to_string_lossy()).is_ok();
            let detail = if linked {
                format!(
                    "Horizon Client found at {root}; trusted OpenSC PKCS#11 link verified at {}",
                    link_path.display()
                )
            } else {
                format!(
                    "Horizon Client found at {root}; run 'sudo sentinel desktop omnissa' to link OpenSC PKCS#11"
                )
            };
            return OmnissaStatus {
                installed: true,
                pkcs11_dir: Some(p11_dir.to_string()),
                opensc_linked: linked,
                detail,
            };
        }
    }
    OmnissaStatus {
        installed: false,
        pkcs11_dir: None,
        opensc_linked: false,
        detail: "Omnissa / VMware Horizon Client not installed on this host".to_string(),
    }
}

/// Wire OpenSC PKCS#11 into Omnissa / VMware Horizon Client (`libopensc-pkcs11.so` symlink)
/// with root-owned ancestor verification and atomic temp-symlink + `rename` replacement.
pub fn configure_omnissa_horizon(audit: &AuditSink, dry_run: bool) -> Result<DesktopActionResult> {
    let status = inspect_omnissa_status();
    let Some(p11_dir) = status.pkcs11_dir else {
        return Err(SentinelError::InvalidInput(
            "Omnissa / VMware Horizon Client not found under /usr/lib/omnissa/horizon or /usr/lib/vmware/view".into(),
        ));
    };
    let opensc_lib = discover_pkcs11_library(None)?;
    let p11_path = Path::new(&p11_dir);
    let link_path = p11_path.join("libopensc-pkcs11.so");

    if dry_run {
        return Ok(DesktopActionResult {
            ok: true,
            dry_run: true,
            action: "desktop_configure_omnissa".to_string(),
            targets: vec![link_path.to_string_lossy().to_string()],
            warnings: Vec::new(),
            message: format!(
                "dry-run: would atomically symlink {} -> {}",
                link_path.display(),
                opensc_lib
            ),
        });
    }

    if let Some(root_dir) = p11_path.parent() {
        verify_root_owned_dir_and_ancestors(root_dir, 0o022)?;
    }
    match fs::symlink_metadata(p11_path) {
        Ok(_) => verify_root_owned_dir_and_ancestors(p11_path, 0o022)?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o755).create(p11_path)?;
        }
        Err(e) => return Err(SentinelError::Io(e)),
    }

    audit.record(
        "desktop.omnissa",
        AuditPhase::Intent,
        &link_path.to_string_lossy(),
        &format!("linking {opensc_lib}"),
    )?;

    // Atomic symlink replacement: create temp symlink in verified dir, then rename over target.
    let tmp_link = p11_path.join(format!(
        ".libopensc-pkcs11.so.sentinel.{}",
        std::process::id()
    ));
    let _ = fs::remove_file(&tmp_link);
    symlink(&opensc_lib, &tmp_link)?;
    if let Err(e) = fs::rename(&tmp_link, &link_path) {
        let _ = fs::remove_file(&tmp_link);
        return Err(SentinelError::Io(e));
    }

    audit.record(
        "desktop.omnissa",
        AuditPhase::Completed,
        &link_path.to_string_lossy(),
        "atomically linked OpenSC PKCS#11 into Omnissa Horizon Client",
    )?;

    Ok(DesktopActionResult {
        ok: true,
        dry_run: false,
        action: "desktop_configure_omnissa".to_string(),
        targets: vec![link_path.to_string_lossy().to_string()],
        warnings: Vec::new(),
        message: format!(
            "linked {} -> {} for Omnissa Horizon smart card auth",
            link_path.display(),
            opensc_lib
        ),
    })
}

/// Inspect GNOME screen-lock-on-CAC-removal policy (`gsettings` against live user `dconf`).
pub fn inspect_lock_on_removal() -> LockOnRemovalStatus {
    let de = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_else(|_| "unknown".to_string());
    if let Ok(gsettings) = resolve_system_binary(&["/usr/bin/gsettings"]) {
        if let Ok(out) = user_session_command(&gsettings)
            .args([
                "get",
                "org.gnome.settings-daemon.peripherals.smartcard",
                "removal-action",
            ])
            .output()
        {
            if out.status.success() {
                let val = String::from_utf8_lossy(&out.stdout)
                    .trim()
                    .trim_matches('\'')
                    .to_string();
                let enabled = matches!(val.as_str(), "lock-screen" | "force-logout");
                return LockOnRemovalStatus {
                    desktop_env: de,
                    enabled,
                    current_value: val,
                };
            }
        }
    }
    LockOnRemovalStatus {
        desktop_env: de,
        enabled: false,
        current_value: "not-configured".to_string(),
    }
}

/// Enable or disable screen lock on CAC removal (`gsettings` on GNOME + Sentinel PC/SC watcher).
pub fn configure_lock_on_removal(
    enable: bool,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<DesktopActionResult> {
    let target_val = if enable { "lock-screen" } else { "none" };
    if dry_run {
        return Ok(DesktopActionResult {
            ok: true,
            dry_run: true,
            action: "desktop_lock_on_removal".to_string(),
            targets: vec![
                "org.gnome.settings-daemon.peripherals.smartcard removal-action".to_string(),
            ],
            warnings: Vec::new(),
            message: format!("dry-run: would set GNOME smartcard removal-action to '{target_val}'"),
        });
    }

    let gsettings = resolve_system_binary(&["/usr/bin/gsettings"]).map_err(|_| {
        SentinelError::InvalidInput(
            "/usr/bin/gsettings not found (requires GNOME gsettings or Sentinel live watcher)"
                .into(),
        )
    })?;

    audit.record(
        "desktop.lock_on_removal",
        AuditPhase::Intent,
        "gsettings:smartcard.removal-action",
        &format!("setting removal-action={target_val}"),
    )?;

    let out = user_session_command(&gsettings)
        .args([
            "set",
            "org.gnome.settings-daemon.peripherals.smartcard",
            "removal-action",
            target_val,
        ])
        .output()?;
    if !out.status.success() {
        let err = sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim());
        audit.record_outcome_safe(
            "desktop.lock_on_removal",
            AuditPhase::Failed,
            "gsettings:smartcard.removal-action",
            &err,
        );
        return Err(SentinelError::Io(std::io::Error::other(format!(
            "gsettings set failed: {err}"
        ))));
    }

    // Verify the live dconf setting actually persisted (catches missing D-Bus/dconf sessions).
    let verified = inspect_lock_on_removal();
    let mut warnings = Vec::new();
    if verified.current_value != target_val {
        warnings.push(format!(
            "GNOME dconf returned '{}' after setting '{}' (check user D-Bus session).",
            verified.current_value, target_val
        ));
    }

    let message = if !warnings.is_empty() {
        format!(
            "Lock-on-removal verification warning: {}",
            warnings.join(" | ")
        )
    } else if enable {
        "Lock screen on CAC removal enabled (GNOME dconf + live PC/SC card/reader pull lock active)."
            .to_string()
    } else {
        "Lock screen on CAC removal disabled.".to_string()
    };

    audit.record(
        "desktop.lock_on_removal",
        AuditPhase::Completed,
        "gsettings:smartcard.removal-action",
        &format!(
            "set removal-action={target_val} (verified={})",
            verified.current_value
        ),
    )?;

    Ok(DesktopActionResult {
        ok: warnings.is_empty(),
        dry_run: false,
        action: "desktop_lock_on_removal".to_string(),
        targets: vec!["org.gnome.settings-daemon.peripherals.smartcard removal-action".to_string()],
        warnings,
        message,
    })
}

fn validate_session_id(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 64 {
        return None;
    }
    if !trimmed
        .bytes()
        .next()
        .map(|b| b.is_ascii_alphanumeric())
        .unwrap_or(false)
    {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Some(trimmed)
    } else {
        None
    }
}

/// Resolve active graphical logind session IDs for the current UID when running inside a
/// `systemd --user` service (where `XDG_SESSION_ID` is unset).
fn discover_user_logind_sessions(loginctl: &Path) -> Vec<String> {
    let my_uid = current_euid().to_string();
    let Ok(out) = user_session_command(loginctl)
        .args(["list-sessions", "--no-legend"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let mut ids = Vec::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Standard columns: SESSION UID USER SEAT TTY ...
        if cols.len() >= 2 && cols[1] == my_uid {
            if let Some(sid) = validate_session_id(cols[0]) {
                ids.push(sid.to_string());
            }
        }
    }
    ids
}

/// Immediately lock the active desktop session (called by the PC/SC hotplug watcher when a CAC
/// is pulled or USB reader unplugged while Lock-on-Removal is enabled). Works inside both
/// graphical app sessions AND `systemd --user` services (even without `XDG_SESSION_ID`).
pub fn lock_current_session() -> Result<()> {
    // 1. GNOME native D-Bus ScreenSaver lock (bounded 3s timeout; works even if XDG_CURRENT_DESKTOP is unset).
    if let Ok(gdbus) = resolve_system_binary(&["/usr/bin/gdbus"]) {
        if let Ok(out) = user_session_command(&gdbus)
            .args([
                "call",
                "--session",
                "--timeout",
                "3",
                "--dest",
                "org.gnome.ScreenSaver",
                "--object-path",
                "/org/gnome/ScreenSaver",
                "--method",
                "org.gnome.ScreenSaver.Lock",
            ])
            .output()
        {
            if out.status.success() {
                return Ok(());
            }
        }
    }

    // 2. systemd-logind session lock (explicit validated XDG_SESSION_ID or discovered UID sessions).
    if let Ok(loginctl) = resolve_system_binary(&["/usr/bin/loginctl"]) {
        if let Ok(raw_sid) = std::env::var("XDG_SESSION_ID") {
            if let Some(sid) = validate_session_id(&raw_sid) {
                if let Ok(out) = user_session_command(&loginctl)
                    .args(["lock-session", "--", sid])
                    .output()
                {
                    if out.status.success() {
                        return Ok(());
                    }
                }
            }
        }

        let sessions = discover_user_logind_sessions(&loginctl);
        if !sessions.is_empty() {
            let mut locked_any = false;
            for sid in sessions {
                if let Ok(out) = user_session_command(&loginctl)
                    .args(["lock-session", "--", &sid])
                    .output()
                {
                    if out.status.success() {
                        locked_any = true;
                    }
                }
            }
            if locked_any {
                return Ok(());
            }
        }

        if let Ok(out) = user_session_command(&loginctl).arg("lock-session").output() {
            if out.status.success() {
                return Ok(());
            }
        }
    }

    // 3. Freedesktop ScreenSaver D-Bus fallback (KDE Plasma / XFCE / Cinnamon), 3s timeout.
    if let Ok(gdbus) = resolve_system_binary(&["/usr/bin/gdbus"]) {
        if let Ok(out) = user_session_command(&gdbus)
            .args([
                "call",
                "--session",
                "--timeout",
                "3",
                "--dest",
                "org.freedesktop.ScreenSaver",
                "--object-path",
                "/ScreenSaver",
                "--method",
                "org.freedesktop.ScreenSaver.Lock",
            ])
            .output()
        {
            if out.status.success() {
                return Ok(());
            }
        }
    }

    Err(SentinelError::Io(std::io::Error::other(
        "failed to lock desktop session via GNOME ScreenSaver, loginctl, or Freedesktop ScreenSaver",
    )))
}

/// Inspect workstation OS login / GDM / lock-screen / local `sudo` smart card readiness.
pub fn inspect_os_logon_status() -> OsLogonStatus {
    let mut pam_smartcard = false;
    let mut pam_required = false;

    if let Ok(authselect) = resolve_system_binary(&["/usr/bin/authselect"]) {
        if let Ok(out) = sanitized_system_command(&authselect)
            .args(["current", "--raw"])
            .output()
        {
            if out.status.success() {
                let raw = String::from_utf8_lossy(&out.stdout);
                let toks: Vec<&str> = raw.split_whitespace().collect();
                pam_smartcard = toks.contains(&"with-smartcard")
                    || toks.contains(&"with-smartcard-required")
                    || toks.contains(&"with-smartcard-lock-on-removal");
                pam_required = toks.contains(&"with-smartcard-required");
            }
        }
    } else if let Ok(common_auth) = fs::read_to_string("/etc/pam.d/common-auth") {
        pam_smartcard = common_auth.contains("pam_sss.so")
            && (common_auth.contains("try_cert_auth") || common_auth.contains("require_cert_auth"));
        pam_required = common_auth.contains("require_cert_auth");
    }

    let gdm_smartcard_enabled = resolve_system_binary(&["/usr/bin/gsettings"])
        .ok()
        .and_then(|bin| {
            user_session_command(&bin)
                .args([
                    "get",
                    "org.gnome.login-screen",
                    "enable-smartcard-authentication",
                ])
                .output()
                .ok()
        })
        .map(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
        .unwrap_or(false);

    let sssd_configured = Path::new("/etc/sssd/conf.d/90-sentinel-cac.conf").is_file()
        || Path::new("/etc/sssd/pki/sssd_auth_ca_db.pem").is_file();

    let enabled = pam_smartcard || gdm_smartcard_enabled;
    let summary = if pam_required {
        "CAC PIN required for workstation login, lock screen, and local sudo.".to_string()
    } else if pam_smartcard && gdm_smartcard_enabled {
        "CAC PIN active for GDM login, lock screen, and local sudo (password/fingerprint fallback kept)."
            .to_string()
    } else if pam_smartcard {
        "PAM smart card authentication active (log out once if GDM has not refreshed yet)."
            .to_string()
    } else {
        "Not configured. Run 'sudo sentinel trust install --sssd-ca-db' and 'sudo sentinel host configure --mode local --user <user> --edipi <10-digits>'."
            .to_string()
    };

    OsLogonStatus {
        enabled,
        required: pam_required,
        gdm_smartcard_enabled,
        sssd_configured,
        summary,
    }
}

/// Path to the per-user systemd background agent unit, honoring absolute `XDG_CONFIG_HOME`
/// when set (`$XDG_CONFIG_HOME/systemd/user/sentinel-agent.service` or `$HOME/.config/...`).
pub fn user_agent_unit_path(home_dir: &Path) -> PathBuf {
    let config_root = std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or_else(|| home_dir.join(".config"));
    config_root
        .join("systemd")
        .join("user")
        .join("sentinel-agent.service")
}

/// Validate a binary path before embedding it in a systemd unit `ExecStart=` line:
/// must be a canonical regular executable file owned by `root` or `current_euid()`, not
/// group/world-writable, with non-group/world-writable ancestor directories (never under `/tmp`).
fn validate_systemd_exec_path(path: &Path) -> Result<String> {
    let canonical = fs::canonicalize(path).map_err(|e| {
        SentinelError::InvalidInput(format!(
            "cannot resolve sentinel CLI binary {}: {e}",
            path.display()
        ))
    })?;
    let meta = fs::symlink_metadata(&canonical)?;
    if !meta.file_type().is_file() || meta.file_type().is_symlink() {
        return Err(SentinelError::InvalidInput(format!(
            "sentinel CLI path {} is not a regular executable file",
            canonical.display()
        )));
    }
    if (meta.mode() & 0o111) == 0 {
        return Err(SentinelError::InvalidInput(format!(
            "sentinel CLI binary {} is not executable",
            canonical.display()
        )));
    }
    let euid = current_euid();
    if meta.uid() != 0 && meta.uid() != euid {
        return Err(SentinelError::Security(format!(
            "refusing sentinel binary {} owned by untrusted uid {}",
            canonical.display(),
            meta.uid()
        )));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(SentinelError::Security(format!(
            "refusing group- or world-writable sentinel binary {}",
            canonical.display()
        )));
    }

    let s = canonical.to_string_lossy().to_string();
    if !s.starts_with('/')
        || s.starts_with("/tmp/")
        || s.starts_with("/var/tmp/")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        return Err(SentinelError::Security(format!(
            "sentinel binary path '{}' is unsafe for systemd ExecStart",
            sanitize_terminal(&s)
        )));
    }

    // Verify parent directories are not group/world-writable.
    let mut cur = canonical.parent();
    while let Some(dir) = cur {
        let dmeta = fs::symlink_metadata(dir)?;
        if (dmeta.mode() & 0o022) != 0 {
            return Err(SentinelError::Security(format!(
                "refusing sentinel binary under group- or world-writable directory {}",
                dir.display()
            )));
        }
        if dir == Path::new("/") {
            break;
        }
        cur = dir.parent();
    }

    Ok(s)
}

/// Render the hardened `systemd --user` unit file for Sentinel's background agent + card watcher.
pub fn render_user_agent_unit(sentinel_bin_clean: &str, pin_timeout_secs: u64) -> String {
    let clamped = pin_timeout_secs.min(3600);
    format!(
        "# Managed by Sentinel (sentinel desktop autostart-enable)\n\
         [Unit]\n\
         Description=Sentinel Zero Trust DoD CAC SSH Agent & Card Watcher\n\
         After=graphical-session.target pcscd.socket\n\
         PartOf=graphical-session.target\n\
         \n\
         [Service]\n\
         Type=simple\n\
         UMask=0077\n\
         NoNewPrivileges=true\n\
         ExecStart={sentinel_bin_clean} agent --pin-timeout {clamped} --max-pin-timeout {clamped} --watch-card\n\
         Restart=on-failure\n\
         RestartSec=2\n\
         \n\
         [Install]\n\
         WantedBy=graphical-session.target\n"
    )
}

/// Inspect the current status of the user's `systemd --user` `sentinel-agent.service`.
pub fn inspect_user_agent_service(home_dir: &Path) -> BackgroundServiceStatus {
    let unit = user_agent_unit_path(home_dir);
    let unit_installed = unit.is_file();
    let unit_path = unit.to_string_lossy().to_string();

    let systemctl = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"]).ok();
    let enabled = systemctl
        .as_ref()
        .and_then(|bin| {
            user_session_command(bin)
                .args(["--user", "is-enabled", "sentinel-agent.service"])
                .output()
                .ok()
        })
        .map(|o| o.status.success())
        .unwrap_or(false);
    let active = systemctl
        .as_ref()
        .and_then(|bin| {
            user_session_command(bin)
                .args(["--user", "is-active", "sentinel-agent.service"])
                .output()
                .ok()
        })
        .map(|o| o.status.success())
        .unwrap_or(false);

    let detail = if active && enabled {
        "Auto-start enabled and running in background (stays active when Sentinel window is closed)."
            .to_string()
    } else if enabled {
        "Auto-start enabled for graphical login (currently stopped).".to_string()
    } else if unit_installed {
        "User service file installed but not enabled.".to_string()
    } else {
        "Not installed. Enable auto-start so Zero Trust SSH PIN and CAC-removal lock run even when the Sentinel window is closed."
            .to_string()
    };

    BackgroundServiceStatus {
        unit_installed,
        enabled,
        active,
        unit_path,
        detail,
    }
}

/// Stop or start the user's installed `systemd --user` `sentinel-agent.service` cleanly.
pub fn control_user_agent_service(start: bool) -> Result<()> {
    let systemctl = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"])?;
    let action = if start { "start" } else { "stop" };
    let out = user_session_command(&systemctl)
        .args(["--user", action, "sentinel-agent.service"])
        .output()?;
    if !out.status.success() {
        return Err(SentinelError::Io(std::io::Error::other(format!(
            "systemctl --user {action} sentinel-agent.service failed: {}",
            sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
        ))));
    }
    Ok(())
}

/// Install, enable, and (re)start the per-user `systemd --user` `sentinel-agent.service`.
pub fn install_user_agent_service(
    sentinel_bin: &Path,
    pin_timeout_secs: u64,
    home_dir: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<DesktopActionResult> {
    if pin_timeout_secs > 3600 {
        return Err(SentinelError::InvalidInput(
            "pin_timeout_secs must be between 0 and 3600".into(),
        ));
    }
    let clean_bin = validate_systemd_exec_path(sentinel_bin)?;
    let unit_path = user_agent_unit_path(home_dir);
    let unit_body = render_user_agent_unit(&clean_bin, pin_timeout_secs);

    if dry_run {
        return Ok(DesktopActionResult {
            ok: true,
            dry_run: true,
            action: "desktop_autostart_enable".to_string(),
            targets: vec![unit_path.to_string_lossy().to_string()],
            warnings: Vec::new(),
            message: format!(
                "dry-run: would install {} (ExecStart={} agent --pin-timeout {} --max-pin-timeout {} --watch-card) and run systemctl --user enable + restart",
                unit_path.display(),
                clean_bin,
                pin_timeout_secs,
                pin_timeout_secs
            ),
        });
    }

    ensure_not_symlink(&unit_path)?;
    audit.record(
        "desktop.autostart.enable",
        AuditPhase::Intent,
        &unit_path.to_string_lossy(),
        &format!("installing user agent unit (bin={clean_bin}, timeout={pin_timeout_secs}s)"),
    )?;

    write_file_atomic(&unit_path, unit_body.as_bytes(), 0o644)?;

    let mut warnings = Vec::new();
    if let Ok(systemctl) = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"]) {
        let reload = user_session_command(&systemctl)
            .args(["--user", "daemon-reload"])
            .output()?;
        if !reload.status.success() {
            warnings.push(format!(
                "systemctl --user daemon-reload failed: {}",
                sanitize_terminal(String::from_utf8_lossy(&reload.stderr).trim())
            ));
        } else {
            let enable = user_session_command(&systemctl)
                .args(["--user", "enable", "sentinel-agent.service"])
                .output()?;
            if !enable.status.success() {
                warnings.push(format!(
                    "systemctl --user enable failed: {}",
                    sanitize_terminal(String::from_utf8_lossy(&enable.stderr).trim())
                ));
            }
            // Use `restart` (not just `--now`) so updating timeout or binary path takes effect immediately.
            let restart = user_session_command(&systemctl)
                .args(["--user", "restart", "sentinel-agent.service"])
                .output()?;
            if !restart.status.success() {
                warnings.push(format!(
                    "systemctl --user restart failed: {}",
                    sanitize_terminal(String::from_utf8_lossy(&restart.stderr).trim())
                ));
            }
        }
    } else {
        warnings.push("systemctl not found; installed unit file only.".to_string());
    }

    let message = if warnings.is_empty() {
        "Sentinel background agent enabled and started (stays active when the window is closed)."
            .to_string()
    } else {
        format!(
            "Installed {} with warning: {}",
            unit_path.display(),
            warnings.join(" | ")
        )
    };

    audit.record(
        "desktop.autostart.enable",
        AuditPhase::Completed,
        &unit_path.to_string_lossy(),
        &message,
    )?;

    Ok(DesktopActionResult {
        ok: warnings.is_empty(),
        dry_run: false,
        action: "desktop_autostart_enable".to_string(),
        targets: vec![unit_path.to_string_lossy().to_string()],
        warnings,
        message,
    })
}

/// Disable, stop, and remove the per-user `systemd --user` `sentinel-agent.service`.
pub fn remove_user_agent_service(
    home_dir: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<DesktopActionResult> {
    let unit_path = user_agent_unit_path(home_dir);
    if dry_run {
        return Ok(DesktopActionResult {
            ok: true,
            dry_run: true,
            action: "desktop_autostart_disable".to_string(),
            targets: vec![unit_path.to_string_lossy().to_string()],
            warnings: Vec::new(),
            message: format!(
                "dry-run: would disable/stop sentinel-agent.service and remove {}",
                unit_path.display()
            ),
        });
    }

    audit.record(
        "desktop.autostart.disable",
        AuditPhase::Intent,
        &unit_path.to_string_lossy(),
        "disabling and removing user agent service",
    )?;

    let mut warnings = Vec::new();
    if let Ok(systemctl) = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"]) {
        let dis = user_session_command(&systemctl)
            .args(["--user", "disable", "--now", "sentinel-agent.service"])
            .output()?;
        if !dis.status.success() {
            let err = sanitize_terminal(String::from_utf8_lossy(&dis.stderr).trim());
            if !err.is_empty() && !err.contains("does not exist") {
                warnings.push(format!("systemctl --user disable --now warning: {err}"));
            }
        }
    } else {
        warnings.push("systemctl not found; removing unit file only.".to_string());
    }

    // Call `remove_file_pinned` unconditionally so dangling symlinks are refused cleanly.
    let _ = remove_file_pinned(&unit_path)?;

    if let Ok(systemctl) = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"]) {
        let _ = user_session_command(&systemctl)
            .args(["--user", "daemon-reload"])
            .output();
    }

    let message = if warnings.is_empty() {
        "Sentinel background agent disabled and stopped.".to_string()
    } else {
        format!("Removed user unit with warning: {}", warnings.join(" | "))
    };
    audit.record(
        "desktop.autostart.disable",
        AuditPhase::Completed,
        &unit_path.to_string_lossy(),
        &message,
    )?;

    Ok(DesktopActionResult {
        ok: warnings.is_empty(),
        dry_run: false,
        action: "desktop_autostart_disable".to_string(),
        targets: vec![unit_path.to_string_lossy().to_string()],
        warnings,
        message,
    })
}

/// Hint for installing missing browser NSS tools (`nss-tools` vs `libnss3-tools`).
pub fn nss_tools_package_hint(platform: &PlatformInfo) -> &'static str {
    match platform.family {
        DistroFamily::Debian => "sudo apt install libnss3-tools",
        _ => "sudo dnf install nss-tools",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::PrivateTempDir;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn discovers_chromium_and_firefox_nss_profiles_in_isolated_home() {
        let tmp = PrivateTempDir::new("sentinel-desktop-test").unwrap();
        let nssdb = tmp.path().join(".pki/nssdb");
        let ff_prof = tmp.path().join(".mozilla/firefox/abc123.default-release");
        fs::create_dir_all(&nssdb).unwrap();
        fs::create_dir_all(&ff_prof).unwrap();
        fs::write(nssdb.join("cert9.db"), b"sqlite").unwrap();
        fs::write(ff_prof.join("cert9.db"), b"sqlite").unwrap();

        let found = discover_nss_databases(tmp.path());
        assert_eq!(found.len(), 2);
        assert!(found[0].0.contains("Chromium"));
        assert!(found[1].0.contains("Firefox"));
    }

    #[test]
    fn renders_hardened_user_agent_unit_and_rejects_unsafe_paths() {
        let unit = render_user_agent_unit("/usr/bin/sentinel", 60);
        assert!(unit.contains(
            "ExecStart=/usr/bin/sentinel agent --pin-timeout 60 --max-pin-timeout 60 --watch-card"
        ));
        let strict_unit = render_user_agent_unit("/usr/bin/sentinel", 0);
        assert!(strict_unit.contains(
            "ExecStart=/usr/bin/sentinel agent --pin-timeout 0 --max-pin-timeout 0 --watch-card"
        ));
        assert!(unit.contains("UMask=0077"));
        assert!(unit.contains("NoNewPrivileges=true"));
        assert!(unit.contains("PartOf=graphical-session.target"));
        assert!(unit.contains("WantedBy=graphical-session.target"));

        // Non-existent / /tmp / non-executable paths must all fail validation.
        assert!(validate_systemd_exec_path(Path::new("/nonexistent/sentinel;rm -rf")).is_err());
        let tmp = PrivateTempDir::new("sentinel-systemd-unit-test").unwrap();
        let tmp_bin = tmp.path().join("sentinel");
        fs::write(&tmp_bin, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&tmp_bin, fs::Permissions::from_mode(0o700)).unwrap();
        // `/tmp/...` is explicitly refused for systemd ExecStart persistence!
        assert!(validate_systemd_exec_path(&tmp_bin).is_err());

        // Real executable outside `/tmp` (e.g. current test binary in target/) passes dry-run.
        let exe = std::env::current_exe().unwrap();
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
        let res = install_user_agent_service(&exe, 0, tmp.path(), &audit, true).unwrap();
        assert!(res.ok);
        assert!(res.dry_run);
        assert!(!user_agent_unit_path(tmp.path()).exists());
    }

    #[test]
    fn validates_session_id_and_cert_nicknames_strictly() {
        assert_eq!(validate_session_id("42"), Some("42"));
        assert_eq!(validate_session_id("c2"), Some("c2"));
        assert_eq!(validate_session_id("--help"), None);
        assert_eq!(validate_session_id("-x"), None);
        assert_eq!(validate_session_id("1;rm"), None);

        assert!(validate_cert_nickname("DoD_Root_CA_6"));
        assert!(!validate_cert_nickname("-malicious-flag"));
        assert!(certutil_has_exact_nickname(
            "DoD_Root_CA_3  CT,C,C\n",
            "DoD_Root_CA_3"
        ));
        assert!(!certutil_has_exact_nickname(
            "DoD_Root_CA_30  CT,C,C\n",
            "DoD_Root_CA_3"
        ));
    }
}
