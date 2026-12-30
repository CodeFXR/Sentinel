//! Linux Workstation Smart Card Desktop Integration (`sentinel desktop`).
//!
//! Configures workstation-side CAC capabilities cleanly with `--dry-run` previews,
//! Dread Ledger auditing, and symmetrical rollback:
//! - Firefox and Chromium/Chrome/Edge NSS PKCS#11 databases (`modutil` + `certutil`
//!   pointing at `p11-kit-proxy.so` or `opensc-pkcs11.so`, plus DoD Root CAs).
//! - Omnissa Horizon Client (and legacy VMware Horizon Client) smart card redirection
//!   readiness and PKCS#11 symlink wiring (`/usr/lib/omnissa/horizon/pkcs11/` or
//!   `/usr/lib/vmware/view/pkcs11/`).
//! - GNOME / KDE screen lock on CAC removal (`org.gnome.settings-daemon.peripherals.smartcard`
//!   `removal-action = 'lock-screen'`).

use crate::audit::{AuditPhase, AuditSink};
use crate::error::{Result, SentinelError};
use crate::platform::{DistroFamily, PlatformInfo};
use crate::security::{
    resolve_system_binary, sanitize_terminal, sanitized_system_command,
    validate_trusted_system_library,
};
use crate::ssh::discover_pkcs11_library;
use serde::Serialize;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

const MODULE_DISPLAY_NAME: &str = "Sentinel DoD CAC";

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

/// Consolidated workstation desktop CAC status (`sentinel desktop status`).
#[derive(Debug, Clone, Serialize)]
pub struct DesktopStatusReport {
    pub pkcs11_module: Option<String>,
    pub certutil_available: bool,
    pub modutil_available: bool,
    pub browsers: Vec<BrowserNssStatus>,
    pub omnissa: OmnissaStatus,
    pub lock_on_removal: LockOnRemovalStatus,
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

/// Discover user Firefox and Chromium/Chrome/Edge NSS SQLite (`cert9.db`) databases.
pub fn discover_nss_databases(home_dir: &Path) -> Vec<(String, PathBuf)> {
    let mut found = Vec::new();

    // Chromium / Google Chrome / Microsoft Edge / Brave shared Linux NSS database.
    let nssdb = home_dir.join(".pki").join("nssdb");
    if nssdb.join("cert9.db").is_file() || nssdb.is_dir() {
        found.push(("Chromium / Chrome / Edge".to_string(), nssdb));
    }

    // Standard Firefox + Flatpak + Snap profile roots.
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
        if let Ok(rd) = fs::read_dir(&root) {
            let mut dirs: Vec<PathBuf> = rd.filter_map(|e| e.ok()).map(|e| e.path()).collect();
            dirs.sort();
            for p in dirs {
                if p.is_dir() && p.join("cert9.db").is_file() {
                    let prof = p.file_name().and_then(|n| n.to_str()).unwrap_or("profile");
                    found.push((format!("{label} ({prof})"), p));
                }
            }
        }
    }

    found
}

/// Inspect workstation browser NSS, Omnissa Horizon Client, and lock-on-removal readiness.
pub fn inspect_desktop_status(home_dir: &Path) -> DesktopStatusReport {
    let pkcs11_module = discover_browser_pkcs11_library().ok();
    let certutil = resolve_system_binary(&["/usr/bin/certutil"]).ok();
    let modutil = resolve_system_binary(&["/usr/bin/modutil"]).ok();

    let mut browsers = Vec::new();
    for (browser, db_path) in discover_nss_databases(home_dir) {
        let db_arg = format!("sql:{}", db_path.display());
        let pkcs11_registered = modutil
            .as_ref()
            .and_then(|bin| {
                sanitized_system_command(bin)
                    .args(["-dbdir", &db_arg, "-list"])
                    .output()
                    .ok()
            })
            .map(|o| {
                let txt = String::from_utf8_lossy(&o.stdout);
                txt.contains("opensc-pkcs11")
                    || txt.contains("p11-kit-proxy")
                    || txt.contains(MODULE_DISPLAY_NAME)
            })
            .unwrap_or(false);

        let dod_roots_present = certutil
            .as_ref()
            .and_then(|bin| {
                sanitized_system_command(bin)
                    .args(["-d", &db_arg, "-L"])
                    .output()
                    .ok()
            })
            .map(|o| {
                let txt = String::from_utf8_lossy(&o.stdout);
                txt.contains("DoD Root CA") || txt.contains("DoD_Root_CA")
            })
            .unwrap_or(false);

        browsers.push(BrowserNssStatus {
            browser,
            db_path: db_path.to_string_lossy().to_string(),
            pkcs11_registered,
            dod_roots_present,
        });
    }

    let omnissa = inspect_omnissa_status();
    let lock_on_removal = inspect_lock_on_removal();

    DesktopStatusReport {
        pkcs11_module,
        certutil_available: certutil.is_some(),
        modutil_available: modutil.is_some(),
        browsers,
        omnissa,
        lock_on_removal,
    }
}

/// Register DoD CAC PKCS#11 module (`p11-kit-proxy.so` / `opensc-pkcs11.so`) and bundled DoD
/// Root CAs into discovered Firefox and Chromium/Chrome/Edge NSS databases.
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
        dbs.push(("Chromium / Chrome / Edge".to_string(), nssdb));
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
                "dry-run: would register {} and DoD Root CAs into {} browser NSS database(s)",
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
        &format!("registering {pkcs11_lib} into {} NSS DB(s)", dbs.len()),
    )?;

    let mut root_files: Vec<PathBuf> = Vec::new();
    if dod_roots_dir.is_dir() {
        for entry in fs::read_dir(dod_roots_dir)?.flatten() {
            let p = entry.path();
            if p.is_file() && p.extension().and_then(|e| e.to_str()) == Some("crt") {
                root_files.push(p);
            }
        }
        root_files.sort();
    }

    for (browser, db_path) in &dbs {
        if !db_path.exists() {
            fs::create_dir_all(db_path)?;
        }
        let db_arg = format!("sql:{}", db_path.display());
        if !db_path.join("cert9.db").is_file() {
            let _ = sanitized_system_command(&certutil)
                .args(["-d", &db_arg, "-N", "--empty-password"])
                .output();
        }

        // Check if already registered.
        let list_out = sanitized_system_command(&modutil)
            .args(["-dbdir", &db_arg, "-list"])
            .output()?;
        let list_txt = String::from_utf8_lossy(&list_out.stdout);
        if !list_txt.contains(&pkcs11_lib) && !list_txt.contains(MODULE_DISPLAY_NAME) {
            let add = sanitized_system_command(&modutil)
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
            if !add.status.success() {
                warnings.push(format!(
                    "{browser}: modutil failed (close browser first): {}",
                    sanitize_terminal(String::from_utf8_lossy(&add.stderr).trim())
                ));
            }
        }

        for root_crt in &root_files {
            let nick = root_crt
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("DoD Root CA");
            let _ = sanitized_system_command(&certutil)
                .args(["-d", &db_arg, "-A", "-t", "C,,", "-n", nick, "-i"])
                .arg(root_crt)
                .output();
        }
    }

    audit.record(
        "desktop.browsers",
        AuditPhase::Completed,
        &home_dir.to_string_lossy(),
        &format!("configured {} browser NSS database(s)", dbs.len()),
    )?;

    Ok(DesktopActionResult {
        ok: true,
        dry_run: false,
        action: "desktop_configure_browsers".to_string(),
        targets,
        warnings,
        message: format!(
            "configured {} browser NSS database(s) with {}",
            dbs.len(),
            pkcs11_lib
        ),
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
        if Path::new(root).is_dir() {
            let link_path = Path::new(p11_dir).join("libopensc-pkcs11.so");
            let linked = fs::symlink_metadata(&link_path)
                .map(|m| m.file_type().is_symlink() || m.file_type().is_file())
                .unwrap_or(false);
            let detail = if linked {
                format!(
                    "Horizon Client found at {root}; OpenSC PKCS#11 link present at {}",
                    link_path.display()
                )
            } else {
                format!(
                    "Horizon Client found at {root}; run 'sudo sentinel desktop configure-omnissa' to link OpenSC PKCS#11"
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

/// Wire OpenSC PKCS#11 into Omnissa / VMware Horizon Client (`libopensc-pkcs11.so` symlink).
pub fn configure_omnissa_horizon(audit: &AuditSink, dry_run: bool) -> Result<DesktopActionResult> {
    let status = inspect_omnissa_status();
    let Some(p11_dir) = status.pkcs11_dir else {
        return Err(SentinelError::InvalidInput(
            "Omnissa / VMware Horizon Client not found under /usr/lib/omnissa/horizon or /usr/lib/vmware/view".into(),
        ));
    };
    let opensc_lib = discover_pkcs11_library(None)?;
    let link_path = Path::new(&p11_dir).join("libopensc-pkcs11.so");

    if dry_run {
        return Ok(DesktopActionResult {
            ok: true,
            dry_run: true,
            action: "desktop_configure_omnissa".to_string(),
            targets: vec![link_path.to_string_lossy().to_string()],
            warnings: Vec::new(),
            message: format!(
                "dry-run: would symlink {} -> {}",
                link_path.display(),
                opensc_lib
            ),
        });
    }

    audit.record(
        "desktop.omnissa",
        AuditPhase::Intent,
        &link_path.to_string_lossy(),
        &format!("linking {opensc_lib}"),
    )?;

    fs::create_dir_all(&p11_dir)?;
    if fs::symlink_metadata(&link_path).is_ok() {
        fs::remove_file(&link_path)?;
    }
    symlink(&opensc_lib, &link_path)?;

    audit.record(
        "desktop.omnissa",
        AuditPhase::Completed,
        &link_path.to_string_lossy(),
        "linked OpenSC PKCS#11 into Omnissa Horizon Client",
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

/// Inspect GNOME screen-lock-on-CAC-removal policy (`gsettings`).
pub fn inspect_lock_on_removal() -> LockOnRemovalStatus {
    let de = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_else(|_| "unknown".to_string());
    if let Ok(gsettings) = resolve_system_binary(&["/usr/bin/gsettings"]) {
        if let Ok(out) = sanitized_system_command(&gsettings)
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

/// Enable or disable screen lock on CAC removal (`gsettings` on GNOME).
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
            "/usr/bin/gsettings not found (currently supports GNOME smartcard removal-action)"
                .into(),
        )
    })?;

    audit.record(
        "desktop.lock_on_removal",
        AuditPhase::Intent,
        "gsettings:smartcard.removal-action",
        &format!("setting removal-action={target_val}"),
    )?;

    let out = sanitized_system_command(&gsettings)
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

    audit.record(
        "desktop.lock_on_removal",
        AuditPhase::Completed,
        "gsettings:smartcard.removal-action",
        &format!("set removal-action={target_val}"),
    )?;

    Ok(DesktopActionResult {
        ok: true,
        dry_run: false,
        action: "desktop_lock_on_removal".to_string(),
        targets: vec!["org.gnome.settings-daemon.peripherals.smartcard removal-action".to_string()],
        warnings: Vec::new(),
        message: format!("set GNOME smartcard removal-action to '{target_val}'"),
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
}
