//! Enterprise Linux CAC/PIV diagnostics engine (`sentinel doctor`).
//!
//! Surfaces real-world workstation and headless server failure modes:
//! - Tier-1 OS & SSSD local domain mode (`shadowutils` vs `implicit_files`)
//! - Kernel FIPS 140-3 mode and live OpenSSL 3 `libcrypto.so.3` EVP verification
//! - DoD PKI bundle validity, rejected/tampered CA checks, expirations, and OS trust status
//! - `pcscd` socket/service health and active `libpcsclite.so.1` holders via `/proc/*/maps`
//! - RHEL 9/10 & Fedora Polkit `org.debian.pcsc-lite.access_pcsc` / `access_card` denials
//! - OpenSC `< 0.27.0` CVE baseline warnings (anchored parser immune to GCC version strings)
//! - `opensc.conf` SSSD `use_file_caching = no|false|0` and block-scoped driver-override checks
//! - `p11-kit` module trust and duplicate `opensc.module` detection (honoring basename override)
//! - GnuPG `scdaemon` CCID lock conflicts (respecting `$GNUPGHOME`)
//! - OpenSSH `sss_ssh_authorizedkeys` and `pam_ssh_agent_auth` remote-sudo readiness
//! - SSSD `p11_child` readiness and Dread Ledger audit hash-chain integrity

use crate::audit::{AuditSink, format_unix_rfc3339};
use crate::fips::is_openssl_fips_digest_active;
use crate::host::{find_p11_child_binary, is_cockpit_cac_enabled_in_text};
use crate::platform::{
    PathLayout, PlatformInfo, SupportTier, detect_platform, is_fips_enabled_checked,
};
use crate::security::{
    read_regular_file_fd_bounded, resolve_system_binary, sanitize_terminal,
    sanitized_system_command, validate_trusted_system_library,
};
use crate::ssh::{discover_pkcs11_library, find_pam_rssh_so, find_pam_ssh_agent_auth_so};
use crate::trust::{inspect_pki_bundle, validate_crl_pem_file};
use serde::Serialize;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Outcome severity of a single diagnostic check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Info,
}

/// One structured diagnostic finding emitted by `sentinel doctor`.
#[derive(Debug, Clone, Serialize)]
pub struct DiagnosticCheck {
    pub id: String,
    pub category: String,
    pub status: CheckStatus,
    pub summary: String,
    pub remediation: Option<String>,
}

/// Aggregated report returned by `run_doctor()`.
#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub platform: PlatformInfo,
    pub pass_count: usize,
    pub warn_count: usize,
    pub fail_count: usize,
    pub info_count: usize,
    pub healthy: bool,
    pub degraded: bool,
    pub checks: Vec<DiagnosticCheck>,
}

/// Execute all non-destructive host diagnostics.
pub fn run_doctor(paths: &PathLayout) -> DoctorReport {
    let platform = detect_platform();
    let checks = vec![
        check_platform(&platform),
        check_fips(&platform),
        check_dod_pki(paths, &platform),
        check_pcscd(),
        check_polkit_pcsc_denials(),
        check_opensc_version(),
        check_opensc_conf(),
        check_p11_kit_hygiene(),
        check_scdaemon_conflict(),
        check_ssh_remote_sudo_readiness(paths),
        check_sssd_p11_child(paths),
        check_host_sssd_logon(paths),
        check_cockpit_cac(paths),
        check_audit_chain(paths),
    ];

    let pass_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Pass)
        .count();
    let warn_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Warn)
        .count();
    let fail_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Fail)
        .count();
    let info_count = checks
        .iter()
        .filter(|c| c.status == CheckStatus::Info)
        .count();

    DoctorReport {
        platform,
        pass_count,
        warn_count,
        fail_count,
        info_count,
        healthy: fail_count == 0,
        degraded: warn_count > 0 || fail_count > 0,
        checks,
    }
}

fn check_platform(plat: &PlatformInfo) -> DiagnosticCheck {
    let status = if plat.support_tier == SupportTier::Tier1 {
        CheckStatus::Pass
    } else {
        CheckStatus::Warn
    };
    DiagnosticCheck {
        id: "platform_tier".to_string(),
        category: "platform".to_string(),
        status,
        summary: format!(
            "{} ({:?}, {:?}, SSSD local mode: {:?})",
            sanitize_terminal(&plat.pretty_name),
            plat.family,
            plat.support_tier,
            plat.sssd_local_mode
        ),
        remediation: if status == CheckStatus::Warn {
            Some("Tier-1 automated support targets RHEL 9/10 (Rocky/Alma/Fedora) and Ubuntu 22.04/24.04 (Debian 12+).".to_string())
        } else {
            None
        },
    }
}

fn check_fips(_plat: &PlatformInfo) -> DiagnosticCheck {
    let kernel_fips = match is_fips_enabled_checked() {
        Ok(v) => v,
        Err(e) => {
            return DiagnosticCheck {
                id: "fips_crypto".to_string(),
                category: "crypto".to_string(),
                status: CheckStatus::Fail,
                summary: format!("Kernel FIPS marker unreadable or malformed (fail-closed): {e}"),
                remediation: Some(
                    "Inspect /proc/sys/crypto/fips_enabled permissions and kernel FIPS policy."
                        .to_string(),
                ),
            };
        }
    };
    let fips_fetch_ok = is_openssl_fips_digest_active();
    match (kernel_fips, fips_fetch_ok) {
        (true, true) => DiagnosticCheck {
            id: "fips_crypto".to_string(),
            category: "crypto".to_string(),
            status: CheckStatus::Pass,
            summary:
                "Kernel FIPS 140-3 mode ENABLED; OpenSSL 3 EVP_default_properties_is_fips_enabled=1 and EVP_MD_fetch('fips=yes') verified"
                    .to_string(),
            remediation: None,
        },
        (true, false) => DiagnosticCheck {
            id: "fips_crypto".to_string(),
            category: "crypto".to_string(),
            status: CheckStatus::Fail,
            summary: "Kernel FIPS 140-3 mode ENABLED, but OpenSSL 3 FIPS default properties or EVP_MD_fetch('fips=yes') failed verification"
                .to_string(),
            remediation: Some(
                "Verify OpenSSL 3 runtime libraries (openssl-libs / libssl3), fips.so provider, and system FIPS crypto-policies."
                    .to_string(),
            ),
        },
        (false, true) => DiagnosticCheck {
            id: "fips_crypto".to_string(),
            category: "crypto".to_string(),
            status: CheckStatus::Info,
            summary: "Kernel FIPS mode disabled; OpenSSL 3 EVP_MD_fetch('fips=yes') active"
                .to_string(),
            remediation: None,
        },
        (false, false) => DiagnosticCheck {
            id: "fips_crypto".to_string(),
            category: "crypto".to_string(),
            status: CheckStatus::Info,
            summary: "Kernel FIPS mode disabled; standard non-FIPS SHA-256 path in use"
                .to_string(),
            remediation: None,
        },
    }
}

fn check_dod_pki(paths: &PathLayout, plat: &PlatformInfo) -> DiagnosticCheck {
    let dod_dir = paths.pki_dir.join("dod");
    if !dod_dir.is_dir() {
        return DiagnosticCheck {
            id: "dod_pki_bundle".to_string(),
            category: "trust".to_string(),
            status: CheckStatus::Fail,
            summary: format!("DoD PKI bundle directory missing at {}", dod_dir.display()),
            remediation: Some("Install sentinel-dod-pki or import a DISA .p7b bundle with 'sentinel trust import'.".to_string()),
        };
    }

    match inspect_pki_bundle(&dod_dir, plat, &paths.sssd_ca_db, 180) {
        Ok((rep, _, _)) => {
            if rep.valid_roots == 0 || !rep.rejected.is_empty() {
                DiagnosticCheck {
                    id: "dod_pki_bundle".to_string(),
                    category: "trust".to_string(),
                    status: CheckStatus::Fail,
                    summary: format!(
                        "{}/{} DoD roots valid, {}/{} intermediates valid, {} REJECTED (first: {})",
                        rep.valid_roots,
                        rep.total_roots,
                        rep.valid_intermediates,
                        rep.total_intermediates,
                        rep.rejected.len(),
                        rep.rejected
                            .first()
                            .map(|s| sanitize_terminal(s))
                            .unwrap_or_else(|| "none".to_string())
                    ),
                    remediation: Some(
                        "Inspect tampered or unanchored certificates with 'sentinel trust verify' and reinstall sentinel-dod-pki."
                            .to_string(),
                    ),
                }
            } else if !rep.expired.is_empty()
                || !rep.expiring_soon.is_empty()
                || !rep.system_trust_installed
            {
                DiagnosticCheck {
                    id: "dod_pki_bundle".to_string(),
                    category: "trust".to_string(),
                    status: CheckStatus::Warn,
                    summary: format!(
                        "{}/{} roots valid, {}/{} intermediates valid, {} expiring <=180d, {} expired; OS trust={}",
                        rep.valid_roots,
                        rep.total_roots,
                        rep.valid_intermediates,
                        rep.total_intermediates,
                        rep.expiring_soon.len(),
                        rep.expired.len(),
                        if rep.system_trust_installed {
                            "installed"
                        } else {
                            "not_installed"
                        }
                    ),
                    remediation: Some(if !rep.system_trust_installed {
                        "Run 'sudo sentinel trust install' to install DoD Root CAs into system trust.".to_string()
                    } else {
                        "Refresh sentinel-dod-pki with the latest DISA PKI PKCS#7 bundle before CAs expire.".to_string()
                    }),
                }
            } else {
                DiagnosticCheck {
                    id: "dod_pki_bundle".to_string(),
                    category: "trust".to_string(),
                    status: CheckStatus::Pass,
                    summary: format!(
                        "{}/{} roots and {}/{} intermediates valid; OS trust installed",
                        rep.valid_roots,
                        rep.total_roots,
                        rep.valid_intermediates,
                        rep.total_intermediates
                    ),
                    remediation: None,
                }
            }
        }
        Err(e) => DiagnosticCheck {
            id: "dod_pki_bundle".to_string(),
            category: "trust".to_string(),
            status: CheckStatus::Fail,
            summary: format!("Failed to inspect DoD PKI bundle: {e}"),
            remediation: Some(
                "Verify sentinel-dod-pki installation and manifest.json.".to_string(),
            ),
        },
    }
}

fn check_pcscd() -> DiagnosticCheck {
    let systemctl = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"]).ok();
    let (socket_active, svc_active) = if let Some(bin) = systemctl {
        let sock = sanitized_system_command(&bin)
            .args(["is-active", "--quiet", "pcscd.socket"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        let svc = sanitized_system_command(&bin)
            .args(["is-active", "--quiet", "pcscd.service"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        (sock, svc)
    } else {
        (false, false)
    };
    let holders = find_pcsc_client_processes();

    if socket_active || svc_active {
        DiagnosticCheck {
            id: "pcscd_daemon".to_string(),
            category: "hardware".to_string(),
            status: CheckStatus::Pass,
            summary: format!(
                "pcscd active (socket={socket_active}, service={svc_active}; {} process(es) mapping libpcsclite.so.1)",
                holders.len()
            ),
            remediation: None,
        }
    } else {
        DiagnosticCheck {
            id: "pcscd_daemon".to_string(),
            category: "hardware".to_string(),
            status: CheckStatus::Warn,
            summary: "pcscd socket/service is inactive (normal on headless servers without local USB readers)"
                .to_string(),
            remediation: Some(
                "On workstations or console-attached servers, run: sudo systemctl enable --now pcscd.socket pcscd.service"
                    .to_string(),
            ),
        }
    }
}

/// Enumerate readable processes currently mapping `libpcsclite.so.1` via `/proc/[0-9]*/maps`.
pub fn find_pcsc_client_processes() -> Vec<String> {
    let mut found = Vec::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return found;
    };
    for entry in entries.flatten() {
        let fname = entry.file_name();
        let pid_str = fname.to_string_lossy();
        if !pid_str.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let maps_path = entry.path().join("maps");
        if let Ok(maps) = fs::read_to_string(&maps_path) {
            if maps.contains("libpcsclite.so.1") {
                let comm = fs::read_to_string(entry.path().join("comm"))
                    .unwrap_or_else(|_| "unknown".to_string());
                found.push(format!("{}:{}", pid_str, sanitize_terminal(comm.trim())));
            }
        }
    }
    found
}

fn check_polkit_pcsc_denials() -> DiagnosticCheck {
    let Ok(journalctl) = resolve_system_binary(&["/usr/bin/journalctl", "/bin/journalctl"]) else {
        return DiagnosticCheck {
            id: "polkit_pcsc_denials".to_string(),
            category: "polkit".to_string(),
            status: CheckStatus::Info,
            summary: "journalctl not installed; skipped Polkit PC/SC denial check".to_string(),
            remediation: None,
        };
    };
    let out = sanitized_system_command(&journalctl)
        .args(["-u", "pcscd", "-n", "200", "--no-pager"])
        .output();
    match out {
        Ok(res) if res.status.success() => {
            let text = String::from_utf8_lossy(&res.stdout);
            let denials = count_polkit_pcsc_denials(&text);
            if denials > 0 {
                DiagnosticCheck {
                    id: "polkit_pcsc_denials".to_string(),
                    category: "polkit".to_string(),
                    status: CheckStatus::Warn,
                    summary: format!(
                        "Detected {denials} Polkit pcsc-lite authorization denial(s) in recent pcscd journal logs"
                    ),
                    remediation: Some(
                        "Add a scoped rule in /etc/polkit-1/rules.d/90-sentinel-pcsc.rules for org.debian.pcsc-lite.access_pcsc and access_card."
                            .to_string(),
                    ),
                }
            } else {
                DiagnosticCheck {
                    id: "polkit_pcsc_denials".to_string(),
                    category: "polkit".to_string(),
                    status: CheckStatus::Pass,
                    summary: "No Polkit org.debian.pcsc-lite access denials found in recent pcscd logs"
                        .to_string(),
                    remediation: None,
                }
            }
        }
        _ => DiagnosticCheck {
            id: "polkit_pcsc_denials".to_string(),
            category: "polkit".to_string(),
            status: CheckStatus::Info,
            summary: "Could not read pcscd journal logs (run as root or systemd-journal group to inspect Polkit PC/SC denials)"
                .to_string(),
            remediation: None,
        },
    }
}

/// Count RHEL 9/10 & Fedora Polkit `pcsc-lite` authorization denials in journal text.
pub fn count_polkit_pcsc_denials(journal_text: &str) -> usize {
    journal_text
        .lines()
        .filter(|l| {
            l.contains("NOT authorized for action: access_pcsc")
                || l.contains("NOT authorized for action: access_card")
        })
        .count()
}

fn check_opensc_version() -> DiagnosticCheck {
    let Ok(opensc_tool) = resolve_system_binary(&["/usr/bin/opensc-tool", "/bin/opensc-tool"])
    else {
        return DiagnosticCheck {
            id: "opensc_cve_floor".to_string(),
            category: "middleware".to_string(),
            status: CheckStatus::Info,
            summary: "opensc-tool not installed (optional on pure SSH-only headless servers)"
                .to_string(),
            remediation: Some(
                "On workstations or local smart card hosts, install the 'opensc' package."
                    .to_string(),
            ),
        };
    };
    let out = sanitized_system_command(&opensc_tool)
        .arg("--version")
        .output();
    match out {
        Ok(res) if res.status.success() => {
            let stdout = String::from_utf8_lossy(&res.stdout);
            let combined = format!("{stdout} {}", String::from_utf8_lossy(&res.stderr));
            if let Some((maj, min, pat)) = parse_opensc_semver(&combined) {
                if (maj, min, pat) < (0, 27, 0) {
                    DiagnosticCheck {
                        id: "opensc_cve_floor".to_string(),
                        category: "middleware".to_string(),
                        status: CheckStatus::Warn,
                        summary: format!(
                            "OpenSC {maj}.{min}.{pat} is below 0.27.0 (check distro backports for CVE-2025-49010 / CVE-2025-66037 / CVE-2025-66215)"
                        ),
                        remediation: Some("Upgrade opensc to >= 0.27.0 or verify vendor security backports via rpm -q --changelog opensc / apt changelog opensc.".to_string()),
                    }
                } else {
                    DiagnosticCheck {
                        id: "opensc_cve_floor".to_string(),
                        category: "middleware".to_string(),
                        status: CheckStatus::Pass,
                        summary: format!(
                            "OpenSC {maj}.{min}.{pat} meets >= 0.27.0 security baseline"
                        ),
                        remediation: None,
                    }
                }
            } else {
                DiagnosticCheck {
                    id: "opensc_cve_floor".to_string(),
                    category: "middleware".to_string(),
                    status: CheckStatus::Info,
                    summary: format!("OpenSC installed ({})", sanitize_terminal(combined.trim())),
                    remediation: None,
                }
            }
        }
        _ => DiagnosticCheck {
            id: "opensc_cve_floor".to_string(),
            category: "middleware".to_string(),
            status: CheckStatus::Info,
            summary: "opensc-tool returned non-zero status".to_string(),
            remediation: None,
        },
    }
}

/// Extract `(major, minor, patch)` from `opensc-tool --version` output, anchored to the
/// OpenSC prefix (or first line before `[` / `,`) so compiler strings like `[gcc 11.4.1]`
/// can never be misparsed as OpenSC versions.
pub fn parse_opensc_semver(text: &str) -> Option<(u32, u32, u32)> {
    let first_line = text.lines().next()?.trim();
    let head = first_line
        .split(['[', ','])
        .next()
        .unwrap_or(first_line)
        .trim();

    let candidate_slice = if let Some(idx) = head.to_ascii_lowercase().find("opensc") {
        &head[idx + "opensc".len()..]
    } else {
        head
    };

    for token in candidate_slice.split(|c: char| !c.is_ascii_digit() && c != '.') {
        if token.is_empty() {
            continue;
        }
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() == 3 {
            if let (Ok(a), Ok(b), Ok(c)) = (
                parts[0].parse::<u32>(),
                parts[1].parse::<u32>(),
                parts[2].parse::<u32>(),
            ) {
                return Some((a, b, c));
            }
        }
    }
    None
}

/// Parse `opensc.conf` (`scconf` format) stripping `#`, `//`, and `/* ... */` comments
/// and tracking block depth so per-app overrides are distinguished from global defaults.
pub fn analyze_opensc_conf(content: &str) -> (bool, bool) {
    // Strip `/* ... */` block comments first.
    let mut no_block = String::with_capacity(content.len());
    let bytes = content.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                if bytes[i] == b'\n' {
                    no_block.push('\n');
                }
                i += 1;
            }
            if i + 1 < bytes.len() {
                i += 2;
            }
        } else {
            no_block.push(bytes[i] as char);
            i += 1;
        }
    }

    let mut has_global_driver_lock = false;
    let mut has_sssd_no_cache = false;
    let mut brace_depth: usize = 0;
    let mut in_default_app = false;
    let mut default_app_depth: usize = 0;

    for raw_line in no_block.lines() {
        let mut active = raw_line;
        if let Some(pos) = active.find('#') {
            active = &active[..pos];
        }
        if let Some(pos) = active.find("//") {
            active = &active[..pos];
        }
        let line = active.trim();
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("app default") {
            in_default_app = true;
            default_app_depth = brace_depth;
        }

        if let Some((lhs, rhs)) = lower.split_once('=') {
            let key = lhs.trim();
            let val = rhs.trim().trim_end_matches(';').trim();
            if key == "card_drivers" && !val.is_empty() && (brace_depth == 0 || in_default_app) {
                has_global_driver_lock = true;
            }
            if key == "use_file_caching" && matches!(val, "no" | "false" | "0") {
                has_sssd_no_cache = true;
            }
        }

        for ch in line.chars() {
            if ch == '{' {
                brace_depth += 1;
            } else if ch == '}' {
                brace_depth = brace_depth.saturating_sub(1);
                if in_default_app && brace_depth <= default_app_depth {
                    in_default_app = false;
                }
            }
        }
    }

    (has_global_driver_lock, has_sssd_no_cache)
}

fn check_opensc_conf() -> DiagnosticCheck {
    let conf_path = ["/etc/opensc/opensc.conf", "/etc/opensc.conf"]
        .iter()
        .map(Path::new)
        .find(|p| p.is_file());

    let Some(path) = conf_path else {
        return DiagnosticCheck {
            id: "opensc_conf_sssd".to_string(),
            category: "middleware".to_string(),
            status: CheckStatus::Info,
            summary: "No /etc/opensc.conf found".to_string(),
            remediation: None,
        };
    };

    let content = fs::read_to_string(path).unwrap_or_default();
    let (has_global_driver_lock, has_sssd_no_cache) = analyze_opensc_conf(&content);

    if has_global_driver_lock {
        DiagnosticCheck {
            id: "opensc_conf_sssd".to_string(),
            category: "middleware".to_string(),
            status: CheckStatus::Warn,
            summary: format!(
                "{} sets global card_drivers (can break YubiKey/non-CAC tokens); sssd_no_cache={has_sssd_no_cache}",
                path.display()
            ),
            remediation: Some(
                "Avoid restricting global card_drivers if non-CAC tokens are used; add an 'app /usr/libexec/sssd/p11_child { framework pkcs15 { use_file_caching = no; } }' block for SSSD."
                    .to_string(),
            ),
        }
    } else if !has_sssd_no_cache {
        DiagnosticCheck {
            id: "opensc_conf_sssd".to_string(),
            category: "middleware".to_string(),
            status: CheckStatus::Info,
            summary: format!(
                "{} present; per-app SSSD use_file_caching = no block not configured",
                path.display()
            ),
            remediation: Some(
                "For SSSD smart card logon hosts, disable PKCS#15 file caching under 'app /usr/libexec/sssd/p11_child'."
                    .to_string(),
            ),
        }
    } else {
        DiagnosticCheck {
            id: "opensc_conf_sssd".to_string(),
            category: "middleware".to_string(),
            status: CheckStatus::Pass,
            summary: format!(
                "{} sets SSSD-safe use_file_caching = no without global driver lock",
                path.display()
            ),
            remediation: None,
        }
    }
}

fn check_p11_kit_hygiene() -> DiagnosticCheck {
    let lib_res = discover_pkcs11_library(None);
    // Per pkcs11.conf(5), `/etc/pkcs11/modules/<name>.module` overrides
    // `/usr/share/p11-kit/modules/<name>.module` by basename (not a duplicate).
    // Deduplicate by basename so only DISTINCT module files pointing to opensc-pkcs11.so are flagged.
    let mut effective_modules: BTreeMap<String, (PathBuf, String)> = BTreeMap::new();
    for dir in ["/usr/share/p11-kit/modules", "/etc/pkcs11/modules"] {
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.extension().and_then(|s| s.to_str()) == Some("module") {
                    if let (Some(fname), Ok(txt)) = (
                        p.file_name().and_then(|n| n.to_str()),
                        fs::read_to_string(&p),
                    ) {
                        effective_modules.insert(fname.to_string(), (p, txt));
                    }
                }
            }
        }
    }

    let dup_opensc_modules: Vec<String> = effective_modules
        .values()
        .filter(|(_, txt)| {
            txt.lines().any(|l| {
                let active = l.split('#').next().unwrap_or("").trim();
                active.starts_with("module:") && active.contains("opensc-pkcs11.so")
            })
        })
        .map(|(p, _)| sanitize_terminal(&p.to_string_lossy()))
        .collect();

    match lib_res {
        Ok(lib) => {
            let verified = validate_trusted_system_library(&lib).is_ok();
            if dup_opensc_modules.len() > 1 {
                DiagnosticCheck {
                    id: "p11_kit_hygiene".to_string(),
                    category: "middleware".to_string(),
                    status: CheckStatus::Warn,
                    summary: format!(
                        "Trusted PKCS#11 library found ({lib}), but {} overlapping p11-kit opensc module files detected: {}",
                        dup_opensc_modules.len(),
                        dup_opensc_modules.join(", ")
                    ),
                    remediation: Some("Remove duplicate /etc/pkcs11/modules/*opensc*.module files to avoid duplicate slots and double PIN prompts.".to_string()),
                }
            } else {
                DiagnosticCheck {
                    id: "p11_kit_hygiene".to_string(),
                    category: "middleware".to_string(),
                    status: if verified {
                        CheckStatus::Pass
                    } else {
                        CheckStatus::Fail
                    },
                    summary: format!("Verified root-owned PKCS#11 library: {lib}"),
                    remediation: None,
                }
            }
        }
        Err(e) => DiagnosticCheck {
            id: "p11_kit_hygiene".to_string(),
            category: "middleware".to_string(),
            status: CheckStatus::Info,
            summary: format!("No root-owned system PKCS#11 library detected ({e})"),
            remediation: Some(
                "Install opensc and p11-kit on workstations or local-reader hosts.".to_string(),
            ),
        },
    }
}

fn check_scdaemon_conflict() -> DiagnosticCheck {
    let running = resolve_system_binary(&["/usr/bin/pgrep", "/bin/pgrep"])
        .ok()
        .and_then(|bin| {
            sanitized_system_command(&bin)
                .args(["-x", "scdaemon"])
                .output()
                .ok()
        })
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !running {
        return DiagnosticCheck {
            id: "gnupg_scdaemon".to_string(),
            category: "hardware".to_string(),
            status: CheckStatus::Pass,
            summary: "No active GnuPG scdaemon CCID lock conflict".to_string(),
            remediation: None,
        };
    }

    let gnupg_home = std::env::var_os("GNUPGHOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".gnupg")));
    let mut candidates = vec![PathBuf::from("/etc/gnupg/scdaemon.conf")];
    if let Some(gh) = gnupg_home {
        candidates.insert(0, gh.join("scdaemon.conf"));
    }

    let has_disable_ccid = candidates.iter().any(|p| {
        fs::read_to_string(p)
            .map(|c| {
                c.lines()
                    .any(|l| l.split('#').next().unwrap_or("").trim() == "disable-ccid")
            })
            .unwrap_or(false)
    });

    if has_disable_ccid {
        DiagnosticCheck {
            id: "gnupg_scdaemon".to_string(),
            category: "hardware".to_string(),
            status: CheckStatus::Pass,
            summary: "GnuPG scdaemon running with disable-ccid configured".to_string(),
            remediation: None,
        }
    } else {
        DiagnosticCheck {
            id: "gnupg_scdaemon".to_string(),
            category: "hardware".to_string(),
            status: CheckStatus::Warn,
            summary: "GnuPG scdaemon is active without 'disable-ccid'; may exclusively lock USB CCID reader"
                .to_string(),
            remediation: Some("Add 'disable-ccid' to ~/.gnupg/scdaemon.conf and run 'gpgconf --kill scdaemon'.".to_string()),
        }
    }
}

fn sshd_dropin_has_cac_directives(path: &Path) -> Option<bool> {
    if !path.is_file() {
        return None;
    }
    let bytes = read_regular_file_fd_bounded(path, 256 * 1024).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let mut pubkey_yes = false;
    let mut auth_keys_ok = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        let parts: Vec<&str> = lower.split_whitespace().collect();
        if parts.len() >= 2 && parts[0] == "pubkeyauthentication" && parts[1] == "yes" {
            pubkey_yes = true;
        }
        if parts.len() >= 2
            && ((parts[0] == "authorizedkeyscommand"
                && parts[1] == "/usr/bin/sss_ssh_authorizedkeys")
                || (parts[0] == "authorizedkeysfile"
                    && parts[1..].contains(&"/etc/ssh/authorized_keys/%u")))
        {
            auth_keys_ok = true;
        }
    }
    Some(pubkey_yes && auth_keys_ok)
}

fn check_ssh_remote_sudo_readiness(paths: &PathLayout) -> DiagnosticCheck {
    let sss_keys = resolve_system_binary(&["/usr/bin/sss_ssh_authorizedkeys"]).is_ok();
    let pam_agent = find_pam_ssh_agent_auth_so().is_some();
    let pam_rssh = find_pam_rssh_so().is_some();
    let sshd_dropin_state = sshd_dropin_has_cac_directives(&paths.sshd_dropin);
    let sshd_configured = sshd_dropin_state == Some(true);
    let sudo_configured = paths.sudoers_dropin.is_file();
    let pam_sudo_wired = fs::read_to_string("/etc/pam.d/sudo")
        .map(|t| t.contains("pam_ssh_agent_auth.so") || t.contains("pam_rssh.so"))
        .unwrap_or(false);

    let (status, remediation) = if sshd_dropin_state == Some(false) {
        (
            CheckStatus::Warn,
            Some(format!(
                "{} exists but is missing required PubkeyAuthentication/AuthorizedKeys directives; re-run 'sudo sentinel ssh init-server'.",
                paths.sshd_dropin.display()
            )),
        )
    } else if sudo_configured && (!pam_agent && !pam_rssh) {
        (
            CheckStatus::Warn,
            Some(
                "sudoers drop-in exists, but no trusted root-owned pam_ssh_agent_auth.so or pam_rssh.so was found."
                    .to_string(),
            ),
        )
    } else if sshd_configured || (sudo_configured && pam_sudo_wired && (pam_agent || pam_rssh)) {
        (CheckStatus::Pass, None)
    } else {
        (
            CheckStatus::Info,
            Some(
                "Configure headless server CAC SSH via 'sudo sentinel ssh init-server --dry-run'."
                    .to_string(),
            ),
        )
    };

    DiagnosticCheck {
        id: "ssh_remote_sudo".to_string(),
        category: "server_ssh".to_string(),
        status,
        summary: format!(
            "sss_ssh_authorizedkeys={sss_keys}, pam_ssh_agent_auth={pam_agent}, pam_rssh={pam_rssh}, sshd_dropin_valid={sshd_configured}, sudoers_dropin={sudo_configured}, pam_sudo={pam_sudo_wired}"
        ),
        remediation,
    }
}

fn check_host_sssd_logon(paths: &PathLayout) -> DiagnosticCheck {
    use std::os::unix::fs::MetadataExt;
    match fs::symlink_metadata(&paths.sssd_dropin) {
        Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_file() => {
            DiagnosticCheck {
                id: "host_sssd_logon".to_string(),
                category: "sssd".to_string(),
                status: CheckStatus::Fail,
                summary: format!(
                    "SSSD drop-in {} is not a regular file (symlink or special file refused)",
                    paths.sssd_dropin.display()
                ),
                remediation: Some(
                    "Replace with a regular 0600 root-owned file via 'sudo sentinel host configure'."
                        .to_string(),
                ),
            }
        }
        Ok(meta) => {
            let mode = meta.mode() & 0o777;
            if meta.uid() != 0 {
                DiagnosticCheck {
                    id: "host_sssd_logon".to_string(),
                    category: "sssd".to_string(),
                    status: CheckStatus::Fail,
                    summary: format!(
                        "{} is owned by uid={} (SSSD requires root ownership)",
                        paths.sssd_dropin.display(),
                        meta.uid()
                    ),
                    remediation: Some(format!(
                        "Fix ownership: sudo chown root:root {}",
                        paths.sssd_dropin.display()
                    )),
                }
            } else if (mode & 0o077) != 0 {
                DiagnosticCheck {
                    id: "host_sssd_logon".to_string(),
                    category: "sssd".to_string(),
                    status: CheckStatus::Fail,
                    summary: format!(
                        "{} has mode {:o} (SSSD ignores drop-ins unless 0600)",
                        paths.sssd_dropin.display(),
                        mode
                    ),
                    remediation: Some(format!(
                        "Fix permissions: sudo chmod 0600 {}",
                        paths.sssd_dropin.display()
                    )),
                }
            } else if paths.sssd_crl_file.is_file() {
                let verify_ca = paths.sssd_ca_db.is_file().then_some(paths.sssd_ca_db.as_path());
                match validate_crl_pem_file(&paths.sssd_crl_file, verify_ca) {
                    Ok(crl_sum) => {
                        let exp_str = crl_sum
                            .earliest_next_update_unix
                            .map(|ts| format_unix_rfc3339(ts.max(0) as u64))
                            .unwrap_or_else(|| "unknown".to_string());
                        let issuers: Vec<&str> = crl_sum
                            .entries
                            .iter()
                            .map(|e| e.issuer.as_str())
                            .take(4)
                            .collect();
                        let sig_note = if verify_ca.is_some() {
                            "sig=verified"
                        } else {
                            "sig=unverified(no ca_db)"
                        };
                        DiagnosticCheck {
                            id: "host_sssd_logon".to_string(),
                            category: "sssd".to_string(),
                            status: if verify_ca.is_some() {
                                CheckStatus::Pass
                            } else {
                                CheckStatus::Warn
                            },
                            summary: format!(
                                "SSSD drop-in present at {} (uid=0, mode={:o}, crls={}, {sig_note}, earliest_nextUpdate={exp_str}, issuers=[{}])",
                                paths.sssd_dropin.display(),
                                mode,
                                crl_sum.crls_validated,
                                issuers.join("; ")
                            ),
                            remediation: if verify_ca.is_none() {
                                Some("Deploy SSSD CA DB via 'sudo sentinel trust install --sssd-ca-db' so CRL signatures can be verified.".to_string())
                            } else {
                                None
                            },
                        }
                    }
                    Err(e) => DiagnosticCheck {
                        id: "host_sssd_logon".to_string(),
                        category: "sssd".to_string(),
                        status: CheckStatus::Fail,
                        summary: format!(
                            "SSSD drop-in present, but CRL cache {} is invalid, unsigned, or EXPIRED: {e}",
                            paths.sssd_crl_file.display()
                        ),
                        remediation: Some(
                            "Refresh CRL cache with 'sudo sentinel trust crl-install <fresh.crl> --verify-ca /etc/sssd/pki/sssd_auth_ca_db.pem'."
                                .to_string(),
                        ),
                    },
                }
            } else {
                DiagnosticCheck {
                    id: "host_sssd_logon".to_string(),
                    category: "sssd".to_string(),
                    status: CheckStatus::Pass,
                    summary: format!(
                        "SSSD smart card drop-in present at {} (uid=0, mode={:o}, crl_cache=false)",
                        paths.sssd_dropin.display(),
                        mode
                    ),
                    remediation: None,
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => DiagnosticCheck {
            id: "host_sssd_logon".to_string(),
            category: "sssd".to_string(),
            status: CheckStatus::Info,
            summary: format!(
                "Sentinel SSSD drop-in {} not configured yet",
                paths.sssd_dropin.display()
            ),
            remediation: Some(
                "Configure SSSD smart card logon with 'sudo sentinel host configure --mode ad|idm|local --dry-run'."
                    .to_string(),
            ),
        },
        Err(e) => DiagnosticCheck {
            id: "host_sssd_logon".to_string(),
            category: "sssd".to_string(),
            status: CheckStatus::Warn,
            summary: format!(
                "Cannot inspect {}: {e}",
                paths.sssd_dropin.display()
            ),
            remediation: None,
        },
    }
}

fn check_cockpit_cac(paths: &PathLayout) -> DiagnosticCheck {
    let cockpit_installed = Path::new("/usr/libexec/cockpit-ws").is_file()
        || Path::new("/usr/lib/cockpit/cockpit-ws").is_file()
        || Path::new("/usr/sbin/cockpit-tls").is_file();
    if !cockpit_installed {
        return DiagnosticCheck {
            id: "cockpit_cac".to_string(),
            category: "server_web".to_string(),
            status: CheckStatus::Info,
            summary: "Cockpit web console not installed".to_string(),
            remediation: None,
        };
    }

    let enabled = read_regular_file_fd_bounded(&paths.cockpit_conf, 1024 * 1024)
        .ok()
        .and_then(|b| String::from_utf8(b).ok())
        .map(|txt| is_cockpit_cac_enabled_in_text(&txt))
        .unwrap_or(false);

    if enabled {
        DiagnosticCheck {
            id: "cockpit_cac".to_string(),
            category: "server_web".to_string(),
            status: CheckStatus::Pass,
            summary: format!(
                "Cockpit installed with [WebService] ClientCertAuthentication enabled ({})",
                paths.cockpit_conf.display()
            ),
            remediation: None,
        }
    } else {
        DiagnosticCheck {
            id: "cockpit_cac".to_string(),
            category: "server_web".to_string(),
            status: CheckStatus::Info,
            summary:
                "Cockpit web console installed; smart card ClientCertAuthentication not enabled"
                    .to_string(),
            remediation: Some(
                "Enable CAC login for Cockpit via 'sudo sentinel host enable-cockpit-cac --dry-run'."
                    .to_string(),
            ),
        }
    }
}

fn check_sssd_p11_child(paths: &PathLayout) -> DiagnosticCheck {
    let p11_child = find_p11_child_binary().is_ok();
    let ca_db = paths.sssd_ca_db.is_file();
    let status = if p11_child && ca_db {
        CheckStatus::Pass
    } else {
        CheckStatus::Info
    };
    DiagnosticCheck {
        id: "sssd_p11_child".to_string(),
        category: "sssd".to_string(),
        status,
        summary: format!(
            "sssd p11_child={}, sssd_auth_ca_db={}",
            if p11_child { "present" } else { "missing" },
            if ca_db { "present" } else { "missing" }
        ),
        remediation: if p11_child && !ca_db {
            Some("Run 'sudo sentinel trust install --sssd-ca-db' to deploy the DoD full chain for SSSD.".to_string())
        } else {
            None
        },
    }
}

fn check_audit_chain(paths: &PathLayout) -> DiagnosticCheck {
    let sink = AuditSink::new(paths.audit_log.clone());
    match sink.verify_chain() {
        Ok(rep) if rep.valid && !rep.exists => DiagnosticCheck {
            id: "audit_chain".to_string(),
            category: "audit".to_string(),
            status: CheckStatus::Warn,
            summary: format!(
                "Security audit log does not exist yet or was removed (path={})",
                sanitize_terminal(&rep.path)
            ),
            remediation: Some(
                "No audit history present yet; if Sentinel actions were previously run, investigate unexpected log deletion."
                    .to_string(),
            ),
        },
        Ok(rep) if rep.valid => DiagnosticCheck {
            id: "audit_chain".to_string(),
            category: "audit".to_string(),
            status: CheckStatus::Pass,
            summary: format!(
                "Security audit hash chain valid ({} record(s), path={})",
                rep.record_count,
                sanitize_terminal(&rep.path)
            ),
            remediation: None,
        },
        Ok(rep) => DiagnosticCheck {
            id: "audit_chain".to_string(),
            category: "audit".to_string(),
            status: CheckStatus::Fail,
            summary: format!(
                "Security audit hash chain INVALID: {}",
                sanitize_terminal(&rep.errors.join("; "))
            ),
            remediation: Some(
                "Investigate tampering or permissions on the security audit log immediately."
                    .to_string(),
            ),
        },
        Err(e) => DiagnosticCheck {
            id: "audit_chain".to_string(),
            category: "audit".to_string(),
            status: CheckStatus::Fail,
            summary: format!("Audit verification error: {e}"),
            remediation: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::PrivateTempDir;

    #[test]
    fn parses_opensc_semver_strings_without_gcc_confusion() {
        assert_eq!(parse_opensc_semver("OpenSC 0.25.1"), Some((0, 25, 1)));
        assert_eq!(parse_opensc_semver("0.27.0\n"), Some((0, 27, 0)));
        assert_eq!(
            parse_opensc_semver("OpenSC 0.25 [rev 123, gcc 11.4.1]"),
            None
        );
        assert_eq!(
            parse_opensc_semver("OpenSC 0.27.1 [gcc 14.2.1]"),
            Some((0, 27, 1))
        );
        assert_eq!(parse_opensc_semver("invalid"), None);
    }

    #[test]
    fn analyzes_opensc_conf_with_comments_and_app_blocks() {
        let conf = r#"
/* card_drivers = piv; */
// card_drivers = cac;
app /usr/libexec/sssd/p11_child {
    card_drivers = cac;
    framework pkcs15 {
        use_file_caching = false;
    }
}
"#;
        let (global_lock, no_cache) = analyze_opensc_conf(conf);
        assert!(!global_lock);
        assert!(no_cache);
    }

    #[test]
    fn counts_polkit_pcsc_denials_in_journal_output() {
        let sample = "\
Dec 29 10:00:01 host pcscd[912]: auth.c:146:IsClientAuthorized() Process 4201 (user: 1000) is NOT authorized for action: access_pcsc
Dec 29 10:00:02 host pcscd[912]: normal log line
Dec 29 10:00:03 host pcscd[912]: auth.c:146:IsClientAuthorized() Process 4201 (user: 1000) is NOT authorized for action: access_card
";
        assert_eq!(count_polkit_pcsc_denials(sample), 2);
    }

    #[test]
    fn doctor_runs_cleanly_in_isolated_layout() {
        let tmp = PrivateTempDir::new("sentinel-doctor-test").unwrap();
        let mut paths = PathLayout::resolve_default();
        paths.pki_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("pki");
        paths.audit_log = tmp.path().join("audit.jsonl");
        paths.sssd_dropin = tmp.path().join("90-sentinel-cac.conf");
        paths.sssd_crl_file = tmp.path().join("sssd_auth_crl.pem");
        paths.sshd_dropin = tmp.path().join("05-sentinel-cac.conf");
        paths.sudoers_dropin = tmp.path().join("90-sentinel-cac");
        paths.cockpit_conf = tmp.path().join("cockpit.conf");

        // Record one valid audit entry so audit_chain is Pass.
        let sink = AuditSink::new(paths.audit_log.clone());
        sink.record(
            "test.init",
            crate::audit::AuditPhase::Completed,
            "test",
            "ok",
        )
        .unwrap();

        let rep = run_doctor(&paths);
        assert!(rep.checks.len() >= 10);
        assert!(rep.checks.iter().any(|c| c.id == "dod_pki_bundle"));
        let audit_chk = rep.checks.iter().find(|c| c.id == "audit_chain").unwrap();
        assert_eq!(audit_chk.status, CheckStatus::Pass);
        assert!(rep.healthy, "unexpected fail checks: {:?}", rep.checks);
    }

    #[test]
    fn doctor_warns_on_missing_audit_log_and_bogus_sshd_dropin() {
        let tmp = PrivateTempDir::new("sentinel-doctor-cop").unwrap();
        let mut paths = PathLayout::resolve_default();
        paths.pki_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("pki");
        // 1. Missing audit log MUST report Warn (never Pass!), Copilot #3.
        paths.audit_log = tmp.path().join("missing-audit.jsonl");
        let audit_chk = check_audit_chain(&paths);
        assert_eq!(audit_chk.status, CheckStatus::Warn);

        // 2. Empty/bogus sshd drop-in MUST report Warn (never Pass!), Copilot #4.
        paths.sshd_dropin = tmp.path().join("05-sentinel-cac.conf");
        paths.sudoers_dropin = tmp.path().join("no-sudoers");
        fs::write(&paths.sshd_dropin, b"# empty bogus file\n").unwrap();
        let ssh_chk = check_ssh_remote_sudo_readiness(&paths);
        assert_eq!(ssh_chk.status, CheckStatus::Warn);

        // Valid CAC sshd drop-in passes directive inspection.
        fs::write(
            &paths.sshd_dropin,
            b"PubkeyAuthentication yes\nAuthorizedKeysFile /etc/ssh/authorized_keys/%u\n",
        )
        .unwrap();
        let ssh_ok = check_ssh_remote_sudo_readiness(&paths);
        assert_eq!(ssh_ok.status, CheckStatus::Pass);
    }
}
