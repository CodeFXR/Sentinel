//! Enterprise Linux host smart card logon, Cockpit CAC web console, Polkit PC/SC access
//! control, and SSSD OCSP/CRL policy engine (`sentinel host`).
//!
//! Security and operational invariants:
//! - Union-merges existing `[sssd]` `services` and `domains` from `/etc/sssd/sssd.conf` and
//!   lower `/etc/sssd/conf.d/*.conf` drop-ins so Sentinel NEVER clobbers `sudo`, `autofs`,
//!   `pac`, `ifp` (required by Cockpit CAC), or joined AD/IdM domains.
//! - Generates strict POSIX ERE (`regex(7)`) for `sss-certmap(5)` anchored to DoD issuers
//!   (`^CN=.*,OU=PKI,OU=DoD,O=U\.S\. Government,C=US$`) with `<KU>digitalSignature<EKU>clientAuth`.
//! - Branches cleanly between SSSD 2.10+ (`[domain/shadowutils]` proxy provider with
//!   `enabled = True`) and legacy `enable_files_domain = True` (`implicit_files`).
//! - Verifies `/etc/sssd/conf.d` ownership/mode (`0700`/`0711`), writes `90-sentinel-cac.conf`
//!   mode `0600`, validates `sssd_ca_db` parses valid CA certs, validates `p11_child --pre`
//!   stdout actually returned verified certificate tuples (never failing open on exit 0 with
//!   zero certs), tracks `pam_modified` for safe rollback, verifies Ubuntu 22.04 `pam-auth-update`
//!   profile existence, and disables PAM enforcement BEFORE removing `90-sentinel-cac.conf` on rollback.
//! - Cockpit INI management handles Cockpit's last-value-wins semantics, preserves pre-existing
//!   admin `[Basic] action = none` hardening unless explicitly overridden, and prunes empty sections.
//! - Polkit PC/SC rules enforce `subject.local && subject.active` (tightened by `&& subject.isInGroup`,
//!   never `||` which would permit remote/background card hijacking).

use crate::audit::{AuditPhase, AuditSink};
use crate::error::{Result, SentinelError};
use crate::platform::{DistroFamily, PlatformInfo, SssdLocalMode, current_euid};
use crate::security::{
    ensure_not_symlink, read_regular_file_fd_bounded, remove_file_pinned, resolve_system_binary,
    sanitize_terminal, sanitized_system_command, verify_root_owned_dir_and_ancestors,
    write_file_atomic,
};
use crate::trust::{parse_ca_certs_from_bytes, validate_crl_pem_file};
use serde::Serialize;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use x509_parser::prelude::*;

const MAX_HOST_CONFIG_BYTES: u64 = 1024 * 1024;
const MAX_CA_DB_BYTES: u64 = 10 * 1024 * 1024;
const SENTINEL_SSSD_DROPIN_MARKER: &str = "# Managed by Sentinel";

/// Identity directory mode for SSSD host smart card authentication.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostAuthMode {
    /// Active Directory domain joined via `realm` / `adcli` + SSSD.
    Ad,
    /// FreeIPA / Red Hat Identity Management domain.
    Idm,
    /// Standalone server or workstation mapping a local Linux user to a DoD CAC EDIPI.
    Local,
}

/// Revocation checking posture in SSSD `[pam]` (`pam_cert_verification`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OcspPolicy {
    /// Strict online OCSP with SHA-256 digest (fail closed if responder unreachable).
    Strict,
    /// Soft OCSP: checks OCSP when reachable, falls back cleanly when off-VPN / disconnected.
    SoftOcsp,
    /// Offline / air-gapped CRL cache (`no_ocsp, crl_file=<path>, soft_crl`).
    CrlOnly,
    /// Explicitly disable OCSP checks (lab / disconnected testing only; emits warning).
    Disabled,
}

/// PAM smart card enforcement level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PamEnforcement {
    /// CAC or password fallback preserved (safe default).
    Optional,
    /// Smart card required for login services (disables password login on login/gdm).
    Required,
}

/// Configuration parameters for `sentinel host configure`.
#[derive(Debug, Clone)]
pub struct HostConfigureOptions {
    pub mode: HostAuthMode,
    pub domain: Option<String>,
    pub local_user: Option<String>,
    pub edipi: Option<String>,
    pub ocsp_policy: OcspPolicy,
    pub crl_file: PathBuf,
    pub sssd_ca_db: PathBuf,
    pub p11_uri: Option<String>,
    pub enforcement: PamEnforcement,
    pub allow_sddm: bool,
    pub p11_timeout_secs: u32,
    pub skip_preflight: bool,
    pub accept_lockout_risk: bool,
    pub no_restart: bool,
    pub dry_run: bool,
}

/// Structured result returned by `sentinel host` operations.
#[derive(Debug, Clone, Serialize)]
pub struct HostActionResult {
    pub ok: bool,
    pub dry_run: bool,
    pub action: String,
    pub written_paths: Vec<String>,
    pub warnings: Vec<String>,
    pub next_steps: Vec<String>,
    pub message: String,
}

/// Discover SSSD's `p11_child` helper across RHEL/Fedora and Debian/Ubuntu multiarch paths.
pub fn find_p11_child_binary() -> Result<PathBuf> {
    resolve_system_binary(&[
        "/usr/libexec/sssd/p11_child",
        "/usr/lib/x86_64-linux-gnu/sssd/p11_child",
        "/usr/lib/aarch64-linux-gnu/sssd/p11_child",
    ])
}

/// Validate a POSIX Linux username (`[a-z_][a-z0-9_.-]{0,63}`).
pub fn validate_posix_username(name: &str) -> Result<&str> {
    let bytes = name.as_bytes();
    let first_ok = bytes
        .first()
        .map(|b| b.is_ascii_lowercase() || *b == b'_')
        .unwrap_or(false);
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'));
    if !first_ok || !rest_ok || name.len() > 64 || name.contains("..") {
        return Err(SentinelError::InvalidInput(format!(
            "invalid Linux username '{}' (must match [a-z_][a-z0-9_.-]*)",
            sanitize_terminal(name)
        )));
    }
    Ok(name)
}

/// Validate a Linux group name (`[a-z_][a-z0-9_-]{0,63}`) safe for Polkit JS rule interpolation.
pub fn validate_posix_group(group: &str) -> Result<&str> {
    let bytes = group.as_bytes();
    let first_ok = bytes
        .first()
        .map(|b| b.is_ascii_lowercase() || *b == b'_')
        .unwrap_or(false);
    let rest_ok = bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-'));
    if !first_ok || !rest_ok || group.len() > 64 {
        return Err(SentinelError::InvalidInput(format!(
            "invalid Linux group name '{}' (must match [a-z_][a-z0-9_-]*)",
            sanitize_terminal(group)
        )));
    }
    Ok(group)
}

/// Validate a strict 10-digit DoD EDIPI number.
pub fn validate_edipi(edipi: &str) -> Result<&str> {
    if edipi.len() != 10 || !edipi.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SentinelError::InvalidInput(format!(
            "invalid DoD EDIPI '{}' (expected exactly 10 ASCII digits)",
            sanitize_terminal(edipi)
        )));
    }
    Ok(edipi)
}

/// Validate an AD / IdM domain name (`[A-Za-z0-9.-]`, no leading/trailing dot or dash).
pub fn validate_domain_name(domain: &str) -> Result<&str> {
    let trimmed = domain.trim();
    let starts_ok = trimmed
        .bytes()
        .next()
        .map(|b| b.is_ascii_alphanumeric())
        .unwrap_or(false);
    let ends_ok = trimmed
        .bytes()
        .last()
        .map(|b| b.is_ascii_alphanumeric())
        .unwrap_or(false);
    let chars_ok = trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'));
    if !starts_ok || !ends_ok || !chars_ok || trimmed.len() > 128 || trimmed.contains("..") {
        return Err(SentinelError::InvalidInput(format!(
            "invalid AD/IdM domain name '{}'",
            sanitize_terminal(trimmed)
        )));
    }
    Ok(trimmed)
}

/// Validate an RFC 7512 `pkcs11:` URI against INI/Unicode/control injection (strict printable ASCII).
pub fn validate_p11_uri(uri: &str) -> Result<&str> {
    let trimmed = uri.trim();
    if !trimmed.starts_with("pkcs11:") || trimmed.len() > 512 {
        return Err(SentinelError::InvalidInput(
            "p11_uri must start with 'pkcs11:' and be <= 512 bytes".to_string(),
        ));
    }
    if !trimmed.bytes().all(|b| {
        (0x21..=0x7E).contains(&b) && !matches!(b, b'#' | b'"' | b'\'' | b'\\' | b'$' | b'`')
    }) {
        return Err(SentinelError::Security(
            "p11_uri must contain only printable ASCII characters without quotes, '#', '\\', '$', or '`'"
                .to_string(),
        ));
    }
    Ok(trimmed)
}

fn validate_clean_ini_path(path: &Path, label: &str) -> Result<String> {
    let s = path.to_string_lossy().to_string();
    if !s.starts_with('/')
        || s.split('/').any(|seg| seg == "..")
        || !s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b'+'))
    {
        return Err(SentinelError::Security(format!(
            "{label} path '{}' must be an absolute path containing only [A-Za-z0-9/._+-] without '..'",
            sanitize_terminal(&s)
        )));
    }
    Ok(s)
}

/// Format the SSSD `pam_cert_verification` directive value for the chosen [`OcspPolicy`].
pub fn format_cert_verification(policy: OcspPolicy, crl_file: &Path) -> Result<String> {
    match policy {
        OcspPolicy::Strict => Ok("ocsp_dgst=sha256".to_string()),
        OcspPolicy::SoftOcsp => Ok("soft_ocsp, ocsp_dgst=sha256".to_string()),
        OcspPolicy::CrlOnly => {
            let clean_crl = validate_clean_ini_path(crl_file, "crl_file")?;
            Ok(format!("no_ocsp, crl_file={clean_crl}, soft_crl"))
        }
        OcspPolicy::Disabled => Ok("no_ocsp".to_string()),
    }
}

/// Extract existing `[sssd]` `services` and `domains` lists from `/etc/sssd/sssd.conf` and
/// lower-numbered `/etc/sssd/conf.d/*.conf` drop-ins (skipping `skip_dropin`) so Sentinel
/// union-merges instead of clobbering `sudo`, `autofs`, `pac`, `ifp`, or joined AD/IdM domains.
pub fn collect_existing_sssd_lists(
    sssd_root_dir: &Path,
    skip_dropin: &Path,
) -> (Vec<String>, Vec<String>) {
    let mut files: Vec<PathBuf> = Vec::new();
    let main_conf = sssd_root_dir.join("sssd.conf");
    if main_conf.is_file() {
        files.push(main_conf);
    }
    let conf_d = sssd_root_dir.join("conf.d");
    if let Ok(rd) = fs::read_dir(&conf_d) {
        let mut dropins: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf") && p != skip_dropin)
            .collect();
        dropins.sort();
        files.extend(dropins);
    }

    let mut services: Vec<String> = Vec::new();
    let mut domains: Vec<String> = Vec::new();
    for f in files {
        let Ok(bytes) = read_regular_file_fd_bounded(&f, MAX_HOST_CONFIG_BYTES) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let mut in_sssd = false;
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_sssd = trimmed.eq_ignore_ascii_case("[sssd]");
                continue;
            }
            if in_sssd {
                if let Some((k, v)) = trimmed.split_once('=') {
                    let key = k.trim().to_ascii_lowercase();
                    let items: Vec<String> = v
                        .split(',')
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                        .collect();
                    if key == "services" {
                        services = items;
                    } else if key == "domains" {
                        domains = items;
                    }
                }
            }
        }
    }
    (services, domains)
}

fn is_safe_sssd_token(tok: &str) -> bool {
    !tok.is_empty()
        && tok.len() <= 128
        && tok
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
}

/// Detect any `/etc/sssd/conf.d/*.conf` drop-in that sorts lexicographically AFTER Sentinel's
/// `90-sentinel-cac.conf` (e.g., `99-local.conf`) and sets `[sssd]`, `[pam]`, or `pam_cert_auth`
/// directives that could silently override Sentinel's configuration (AxL P0 #9).
pub fn find_higher_precedence_sssd_overrides(
    sssd_root_dir: &Path,
    sentinel_dropin: &Path,
) -> Vec<String> {
    let sentinel_name = sentinel_dropin
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("90-sentinel-cac.conf");
    let conf_d = sssd_root_dir.join("conf.d");
    let Ok(rd) = fs::read_dir(&conf_d) else {
        return Vec::new();
    };
    let mut higher: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.extension().and_then(|s| s.to_str()) == Some("conf")
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .map(|n| n > sentinel_name)
                    .unwrap_or(false)
        })
        .collect();
    higher.sort();

    let mut overrides = Vec::new();
    for path in higher {
        let Ok(bytes) = read_regular_file_fd_bounded(&path, MAX_HOST_CONFIG_BYTES) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let lower = text.to_ascii_lowercase();
        if lower.contains("[pam]")
            || lower.contains("[sssd]")
            || lower.contains("pam_cert_auth")
            || lower.contains("pam_cert_verification")
        {
            overrides.push(sanitize_terminal(&path.to_string_lossy()));
        }
    }
    overrides
}

fn union_csv(existing: &[String], required: &[&str]) -> Vec<String> {
    let mut merged: Vec<String> = existing
        .iter()
        .filter(|t| is_safe_sssd_token(t))
        .cloned()
        .collect();
    for &req in required {
        if !merged.iter().any(|e| e.eq_ignore_ascii_case(req)) {
            merged.push(req.to_string());
        }
    }
    merged
}

/// Render `/etc/sssd/conf.d/90-sentinel-cac.conf` without existing host lists (for pure unit tests).
pub fn render_sssd_dropin(opts: &HostConfigureOptions, platform: &PlatformInfo) -> Result<String> {
    render_sssd_dropin_merged(opts, platform, &[], &[])
}

/// Render `/etc/sssd/conf.d/90-sentinel-cac.conf`, union-merging existing `[sssd]` `services`
/// and `domains` so `sudo`, `ifp` (Cockpit CAC), `autofs`, `pac`, and AD/IdM domains are never dropped.
pub fn render_sssd_dropin_merged(
    opts: &HostConfigureOptions,
    platform: &PlatformInfo,
    existing_services: &[String],
    existing_domains: &[String],
) -> Result<String> {
    render_sssd_dropin_merged_with_ifp(opts, platform, existing_services, existing_domains, true)
}

fn sssd_ifp_responder_installed() -> bool {
    const CANDIDATES: &[&str] = &[
        "/usr/libexec/sssd/sssd_ifp",
        "/usr/lib/x86_64-linux-gnu/sssd/sssd_ifp",
        "/usr/lib/aarch64-linux-gnu/sssd/sssd_ifp",
        "/usr/lib/powerpc64le-linux-gnu/sssd/sssd_ifp",
        "/usr/lib/s390x-linux-gnu/sssd/sssd_ifp",
        "/usr/lib/sssd/sssd_ifp",
    ];
    CANDIDATES.iter().any(|p| Path::new(p).is_file())
}

fn sssd_proxy_provider_installed() -> bool {
    const CANDIDATES: &[&str] = &[
        "/usr/lib64/sssd/libsss_proxy.so",
        "/usr/lib/x86_64-linux-gnu/sssd/libsss_proxy.so",
        "/usr/lib/aarch64-linux-gnu/sssd/libsss_proxy.so",
        "/usr/lib/powerpc64le-linux-gnu/sssd/libsss_proxy.so",
        "/usr/lib/s390x-linux-gnu/sssd/libsss_proxy.so",
        "/usr/lib/sssd/libsss_proxy.so",
    ];
    CANDIDATES.iter().any(|p| Path::new(p).is_file())
}

const PRIOR_AUTHSELECT_STATE_PATH: &str = "/var/lib/sentinel/prior-authselect-profile";
const GDM_PASSWORD_SUBSTACK_VENDOR: &str = "/usr/lib/pam.d/gdm-password-auth-substack";
const GDM_PASSWORD_SUBSTACK_OVERRIDE: &str = "/etc/pam.d/gdm-password-auth-substack";
const SENTINEL_GDM_PAM_MARKER: &str = "# Managed by Sentinel (sentinel host configure)";

fn render_sssd_dropin_merged_with_ifp(
    opts: &HostConfigureOptions,
    platform: &PlatformInfo,
    existing_services: &[String],
    existing_domains: &[String],
    include_ifp: bool,
) -> Result<String> {
    let ca_db = validate_clean_ini_path(&opts.sssd_ca_db, "sssd_ca_db")?;
    let cert_verif = format_cert_verification(opts.ocsp_policy, &opts.crl_file)?;
    let timeout = opts.p11_timeout_secs.clamp(5, 120);

    let clean_uri = match &opts.p11_uri {
        Some(u) => Some(validate_p11_uri(u)?),
        None => None,
    };

    // Include `ifp` (InfoPipe) only when `sssd_ifp` (`sssd-dbus`) is installed (or already
    // present in existing services), preventing SSSD startup failures on Fedora Workstations.
    let required_services: &[&str] = if include_ifp {
        &["nss", "pam", "ssh", "ifp"]
    } else {
        &["nss", "pam", "ssh"]
    };
    let merged_services = union_csv(existing_services, required_services);

    let mut out = String::new();
    out.push_str("# Managed by Sentinel (sentinel host configure)\n");
    out.push_str("# Permissions MUST remain 0600 root:root or SSSD will ignore this drop-in.\n\n");

    match opts.mode {
        HostAuthMode::Local => {
            let user = opts
                .local_user
                .as_deref()
                .ok_or_else(|| {
                    SentinelError::InvalidInput(
                        "local mode requires --user <linux_username>".to_string(),
                    )
                })
                .and_then(validate_posix_username)?;
            let edipi = opts
                .edipi
                .as_deref()
                .ok_or_else(|| {
                    SentinelError::InvalidInput(
                        "local mode requires --edipi <10-digit-EDIPI>".to_string(),
                    )
                })
                .and_then(validate_edipi)?;

            match platform.sssd_local_mode {
                SssdLocalMode::ShadowutilsProxy => {
                    let merged_domains = union_csv(existing_domains, &["shadowutils"]);
                    out.push_str("[sssd]\n");
                    out.push_str(&format!("services = {}\n", merged_services.join(", ")));
                    out.push_str(&format!("domains = {}\n\n", merged_domains.join(", ")));
                    out.push_str("[domain/shadowutils]\n");
                    out.push_str("enabled = True\n");
                    out.push_str("id_provider = proxy\n");
                    out.push_str("proxy_lib_name = files\n");
                    out.push_str("auth_provider = none\n");
                    out.push_str("local_auth_policy = only\n\n");
                    out.push_str(&format!("[certmap/shadowutils/{user}]\n"));
                }
                SssdLocalMode::ImplicitFiles => {
                    out.push_str("[sssd]\n");
                    out.push_str(&format!("services = {}\n", merged_services.join(", ")));
                    out.push_str("enable_files_domain = True\n\n");
                    out.push_str(&format!("[certmap/implicit_files/{user}]\n"));
                }
            }
            // Strict POSIX ERE per sss-certmap(5) anchored to DoD PKI issuer hierarchy.
            out.push_str(&format!(
                "matchrule = &&<SUBJECT>^CN=[^,]*\\.{edipi}(,|$)<ISSUER>^CN=.*,OU=PKI,OU=DoD,O=U\\.S\\. Government,C=US$<KU>digitalSignature<EKU>clientAuth\n\n"
            ));
        }
        HostAuthMode::Ad => {
            let domain = opts
                .domain
                .as_deref()
                .ok_or_else(|| {
                    SentinelError::InvalidInput(
                        "AD mode requires --domain <ad.domain.mil>".to_string(),
                    )
                })
                .and_then(validate_domain_name)?;
            out.push_str("[sssd]\n");
            out.push_str(&format!("services = {}\n\n", merged_services.join(", ")));
            out.push_str(&format!("[certmap/{domain}/dod_cac]\n"));
            out.push_str(
                "matchrule = &&<ISSUER>^CN=.*,OU=PKI,OU=DoD,O=U\\.S\\. Government,C=US$<KU>digitalSignature<EKU>clientAuth\n",
            );
            out.push_str(
                "maprule = (|(userPrincipalName={subject_nt_principal})(altSecurityIdentities=X509:<I>{issuer_dn!ad_x500}<S>{subject_dn!ad_x500}))\n\n",
            );
        }
        HostAuthMode::Idm => {
            let domain = opts
                .domain
                .as_deref()
                .ok_or_else(|| {
                    SentinelError::InvalidInput(
                        "IdM mode requires --domain <idm.domain.mil>".to_string(),
                    )
                })
                .and_then(validate_domain_name)?;
            out.push_str("[sssd]\n");
            out.push_str(&format!("services = {}\n\n", merged_services.join(", ")));
            out.push_str(&format!("[certmap/{domain}/dod_cac]\n"));
            out.push_str(
                "matchrule = &&<ISSUER>^CN=.*,OU=PKI,OU=DoD,O=U\\.S\\. Government,C=US$<KU>digitalSignature<EKU>clientAuth\n\n",
            );
        }
    }

    out.push_str("[pam]\n");
    out.push_str("pam_cert_auth = True\n");
    out.push_str(&format!("pam_cert_db_path = {ca_db}\n"));
    out.push_str(&format!("pam_cert_verification = {cert_verif}\n"));
    out.push_str(&format!("p11_child_timeout = {timeout}\n"));
    if let Some(uri) = clean_uri {
        out.push_str(&format!("p11_uri = {uri}\n"));
    }
    if platform.family == DistroFamily::Rhel
        && matches!(opts.mode, HostAuthMode::Ad | HostAuthMode::Idm)
    {
        // Enable GNOME GDM switchable authentication JSON protocol for AD/IdM domain users
        // so inserting a CAC auto-selects Smartcard while keeping password fallback.
        out.push_str("pam_json_services = gdm-switchable-auth\n");
    }
    let mut allowed_services: Vec<&str> = Vec::new();
    if platform.family == DistroFamily::Rhel
        && opts.mode == HostAuthMode::Local
        && opts.enforcement == PamEnforcement::Optional
    {
        // Allow GDM's default `gdm-password` PAM stack to auto-detect an inserted CAC via
        // `pam_sss.so try_cert_auth` on GNOME 50/51 without clicking the gear menu.
        allowed_services.push("+gdm-password");
    }
    if opts.allow_sddm {
        allowed_services.push("+sddm");
    }
    if !allowed_services.is_empty() {
        out.push_str(&format!(
            "pam_p11_allowed_services = {}\n",
            allowed_services.join(", ")
        ));
    }

    Ok(out)
}

/// Update `pam_cert_verification` (and optionally `p11_child_timeout`) in an existing
/// SSSD drop-in file without discarding `[sssd]`, `[domain/*]`, or `[certmap/*]` sections.
pub fn update_sssd_ocsp_policy_text(
    existing: &str,
    policy: OcspPolicy,
    crl_file: &Path,
    timeout_secs: Option<u32>,
) -> Result<String> {
    let cert_verif = format_cert_verification(policy, crl_file)?;
    let verif_line = format!("pam_cert_verification = {cert_verif}");
    let timeout_line = timeout_secs.map(|t| format!("p11_child_timeout = {}", t.clamp(5, 120)));

    let mut out = Vec::new();
    let mut in_pam = false;
    let mut saw_pam = false;
    let mut wrote_verif = false;
    let mut wrote_timeout = timeout_line.is_none();

    for raw in existing.lines() {
        let trimmed = raw.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_pam {
                if !wrote_verif {
                    out.push(verif_line.clone());
                    wrote_verif = true;
                }
                if !wrote_timeout {
                    if let Some(tl) = &timeout_line {
                        out.push(tl.clone());
                    }
                    wrote_timeout = true;
                }
            }
            in_pam = trimmed.eq_ignore_ascii_case("[pam]");
            if in_pam {
                saw_pam = true;
            }
            out.push(raw.to_string());
            continue;
        }

        if in_pam {
            if let Some((k, _)) = trimmed.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                if key == "pam_cert_verification" {
                    if !wrote_verif {
                        out.push(verif_line.clone());
                        wrote_verif = true;
                    }
                    continue;
                }
                if key == "p11_child_timeout" && timeout_line.is_some() {
                    if !wrote_timeout {
                        if let Some(tl) = &timeout_line {
                            out.push(tl.clone());
                        }
                        wrote_timeout = true;
                    }
                    continue;
                }
            }
        }
        out.push(raw.to_string());
    }

    if in_pam {
        if !wrote_verif {
            out.push(verif_line.clone());
        }
        if !wrote_timeout {
            if let Some(tl) = &timeout_line {
                out.push(tl.clone());
            }
        }
    }

    if !saw_pam {
        if !out.is_empty() && !out.last().map(|l| l.is_empty()).unwrap_or(true) {
            out.push(String::new());
        }
        out.push("[pam]".to_string());
        out.push("pam_cert_auth = True".to_string());
        out.push(verif_line);
        if let Some(tl) = timeout_line {
            out.push(tl);
        }
    }

    Ok(format!("{}\n", out.join("\n")))
}

fn decode_base64_standard(input: &str) -> Result<Vec<u8>> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if bytes.is_empty() || bytes.len() % 4 != 0 {
        return Err(SentinelError::InvalidInput("invalid base64 length".into()));
    }
    let val = |c: u8| -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for chunk in bytes.chunks_exact(4) {
        let a = val(chunk[0]).ok_or_else(|| SentinelError::InvalidInput("bad base64".into()))?;
        let b = val(chunk[1]).ok_or_else(|| SentinelError::InvalidInput("bad base64".into()))?;
        out.push((a << 2) | (b >> 4));
        if chunk[2] != b'=' {
            let c =
                val(chunk[2]).ok_or_else(|| SentinelError::InvalidInput("bad base64".into()))?;
            out.push((b << 4) | (c >> 2));
            if chunk[3] != b'=' {
                let d = val(chunk[3])
                    .ok_or_else(|| SentinelError::InvalidInput("bad base64".into()))?;
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

/// Validate `p11_child --pre` stdout strictly: require line 1 == `"0"` (success) AND at least
/// one complete verified certificate tuple.
pub fn parse_p11_child_pre_stdout(stdout: &str) -> Result<usize> {
    let lines: Vec<&str> = stdout.lines().collect();
    if lines.first().map(|l| l.trim()) != Some("0") {
        return Err(SentinelError::Security(
            "p11_child --pre did not report status 0 on stdout".to_string(),
        ));
    }
    let body: Vec<&str> = lines[1..]
        .iter()
        .copied()
        .filter(|l| !l.trim().is_empty())
        .collect();
    let cert_blocks = body
        .iter()
        .filter(|l| {
            let t = l.trim();
            t.len() >= 128
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        })
        .count();
    if body.len() < 4 || cert_blocks == 0 {
        return Err(SentinelError::Security(
            "p11_child --pre exited 0 but returned ZERO verified smart card certificates (card missing, untrusted CA chain, expired, or revoked)"
                .to_string(),
        ));
    }
    Ok(cert_blocks)
}

/// Cryptographically parse every base64 DER certificate returned by `p11_child --pre` and prove
/// that at least one certificate matches the expected DoD issuer hierarchy AND (when configured
/// in `--mode local`) the exact 10-digit `--edipi` (AxL P0 #6 lockout interlock).
pub fn verify_p11_child_pre_certs(stdout: &str, expected_edipi: Option<&str>) -> Result<usize> {
    let _ = parse_p11_child_pre_stdout(stdout)?;
    let mut parsed_certs = 0usize;
    let mut matched_identity = false;
    let mut dod_issuer_matched = false;

    for line in stdout.lines().skip(1) {
        let t = line.trim();
        if t.len() < 128
            || !t
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='))
        {
            continue;
        }
        let Ok(der) = decode_base64_standard(t) else {
            continue;
        };
        let Ok((_, cert)) = X509Certificate::from_der(&der) else {
            continue;
        };
        parsed_certs += 1;
        let issuer_str = cert.issuer().to_string();
        let is_dod_issuer = issuer_str.contains("OU=PKI")
            && issuer_str.contains("OU=DoD")
            && issuer_str.contains("C=US");
        if is_dod_issuer {
            dod_issuer_matched = true;
        }

        if let Some(edipi) = expected_edipi {
            let subj_cn = cert
                .subject()
                .iter_common_name()
                .next()
                .and_then(|a| a.as_str().ok())
                .unwrap_or("");
            let cn_matches = subj_cn.ends_with(&format!(".{edipi}")) || subj_cn == edipi;
            let san_matches = cert
                .subject_alternative_name()
                .ok()
                .flatten()
                .map(|ext| {
                    ext.value.general_names.iter().any(|gn| match gn {
                        GeneralName::OtherName(_, raw) => {
                            let s = String::from_utf8_lossy(raw);
                            // Strict token match: 10-digit EDIPI followed by optional 6-digit
                            // agency/POA suffix and `@mil`, not preceded by another ASCII digit.
                            let needle = edipi.as_bytes();
                            let bytes = s.as_bytes();
                            bytes.windows(needle.len()).enumerate().any(|(i, w)| {
                                if w != needle {
                                    return false;
                                }
                                let prev_ok = i == 0 || !bytes[i - 1].is_ascii_digit();
                                let tail = &bytes[i + needle.len()..];
                                let tail_ok = tail.starts_with(b"@mil")
                                    || (tail.len() >= 10
                                        && tail[..6].iter().all(|b| b.is_ascii_digit())
                                        && tail[6..].starts_with(b"@mil"));
                                prev_ok && tail_ok
                            })
                        }
                        _ => false,
                    })
                })
                .unwrap_or(false);
            if is_dod_issuer && (cn_matches || san_matches) {
                matched_identity = true;
            }
        } else if is_dod_issuer {
            matched_identity = true;
        }
    }

    if parsed_certs == 0 {
        return Err(SentinelError::Security(
            "p11_child --pre output contained no valid DER X.509 certificates; refusing --require-smartcard"
                .to_string(),
        ));
    }
    if !dod_issuer_matched {
        return Err(SentinelError::Security(
            "p11_child --pre returned certificate(s), but NONE were issued by a DoD PKI CA (OU=PKI,OU=DoD,C=US); refusing --require-smartcard to prevent lockout"
                .to_string(),
        ));
    }
    if let Some(edipi) = expected_edipi {
        if !matched_identity {
            return Err(SentinelError::Security(format!(
                "p11_child --pre returned {parsed_certs} certificate(s), but NONE match configured EDIPI '{edipi}' under a DoD issuer; refusing --require-smartcard to prevent lockout"
            )));
        }
    }
    Ok(parsed_certs)
}

/// Verify an AD or IdM domain is actually joined on this host before enforcing `--require-smartcard`
/// (AxL residual #5): requires BOTH an explicit `[domain/<domain>]` section with `id_provider = ad|ipa`
/// inside `/etc/sssd/sssd.conf` or `conf.d/` AND a non-empty Kerberos host keytab (`keytab_path`).
pub fn verify_domain_joined_in_sssd(
    sssd_root_dir: &Path,
    domain: &str,
    keytab_path: &Path,
) -> Result<()> {
    let mut files: Vec<PathBuf> = Vec::new();
    let main_conf = sssd_root_dir.join("sssd.conf");
    if main_conf.is_file() {
        files.push(main_conf);
    }
    if let Ok(rd) = fs::read_dir(sssd_root_dir.join("conf.d")) {
        let mut dropins: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("conf"))
            .collect();
        dropins.sort();
        files.extend(dropins);
    }

    let target_section = format!("[domain/{}]", domain.to_ascii_lowercase());
    let mut found_section = false;
    let mut found_provider = false;
    for f in files {
        let Ok(bytes) = read_regular_file_fd_bounded(&f, MAX_HOST_CONFIG_BYTES) else {
            continue;
        };
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        let mut in_target = false;
        for raw in text.lines() {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
                continue;
            }
            if trimmed.starts_with('[') && trimmed.ends_with(']') {
                in_target = trimmed.to_ascii_lowercase() == target_section;
                if in_target {
                    found_section = true;
                }
                continue;
            }
            if in_target {
                if let Some((k, v)) = trimmed.split_once('=') {
                    if k.trim().eq_ignore_ascii_case("id_provider")
                        && matches!(v.trim().to_ascii_lowercase().as_str(), "ad" | "ipa")
                    {
                        found_provider = true;
                    }
                }
            }
        }
    }

    if !found_section || !found_provider {
        return Err(SentinelError::Security(format!(
            "domain '{}' lacks an active [domain/{}] section with id_provider=ad|ipa in {}; join the AD/IdM realm before enforcing --require-smartcard",
            sanitize_terminal(domain),
            sanitize_terminal(domain),
            sssd_root_dir.display()
        )));
    }

    match fs::symlink_metadata(keytab_path) {
        Ok(m) if m.file_type().is_file() && m.len() > 0 => Ok(()),
        _ => Err(SentinelError::Security(format!(
            "host Kerberos keytab {} is missing or empty; domain '{}' does not appear joined (run 'realm join' or 'ipa-client-install' before --require-smartcard)",
            keytab_path.display(),
            sanitize_terminal(domain)
        ))),
    }
}

/// Verify a local Linux user exists in `/etc/passwd` before enforcing smart-card-required login.
pub fn verify_local_user_exists_in_passwd(username: &str, passwd_path: &Path) -> Result<()> {
    let prefix = format!("{username}:");
    let raw = fs::read_to_string(passwd_path).map_err(|e| {
        SentinelError::Security(format!(
            "cannot read {} to verify user '{}': {e}",
            passwd_path.display(),
            sanitize_terminal(username)
        ))
    })?;
    if raw.lines().any(|l| l.starts_with(&prefix)) {
        Ok(())
    } else {
        Err(SentinelError::Security(format!(
            "local user '{}' does not exist in {}; refusing --require-smartcard to prevent lockout",
            sanitize_terminal(username),
            passwd_path.display()
        )))
    }
}

fn validate_sssd_ca_db_file(ca_db: &Path) -> Result<()> {
    let bytes = read_regular_file_fd_bounded(ca_db, MAX_CA_DB_BYTES).map_err(|e| {
        SentinelError::InvalidInput(format!(
            "cannot read SSSD CA database {} (run 'sudo sentinel trust install --sssd-ca-db' first): {e}",
            ca_db.display()
        ))
    })?;
    let certs = parse_ca_certs_from_bytes("sssd_auth_ca_db.pem", &bytes, false)?;
    if certs.is_empty() {
        return Err(SentinelError::Security(format!(
            "SSSD CA database {} contains zero valid CA certificates",
            ca_db.display()
        )));
    }
    Ok(())
}

fn validate_crl_file_cryptographically(crl_file: &Path, ca_db: &Path) -> Result<()> {
    let summary = validate_crl_pem_file(crl_file, Some(ca_db)).map_err(|e| {
        SentinelError::Security(format!(
            "CRL validation failed for {} against CA DB {} (run 'sudo sentinel trust crl-install <crl> --verify-ca {}'): {e}",
            crl_file.display(),
            ca_db.display(),
            ca_db.display()
        ))
    })?;
    if summary.crls_validated == 0 {
        return Err(SentinelError::Security(format!(
            "CRL file {} contains zero valid X.509 CRLs",
            crl_file.display()
        )));
    }
    Ok(())
}

fn lookup_system_uid(username: &str) -> Option<u32> {
    let prefix = format!("{username}:");
    let passwd = fs::read_to_string("/etc/passwd").ok()?;
    for line in passwd.lines() {
        if line.starts_with(&prefix) {
            let uid = line.split(':').nth(2)?.parse::<u32>().ok()?;
            // Only accept dedicated system service accounts (never human UIDs >= 1000).
            if uid > 0 && uid < 1000 {
                return Some(uid);
            }
        }
    }
    None
}

/// Verify `/etc/sssd/conf.d` (and `/etc/sssd`) are non-symlink directories owned by `root` (uid 0)
/// OR the system `sssd` service user (as packaged on RHEL 9 / Rocky 9 / Fedora, where `sssd-common`
/// owns `/etc/sssd` 0700 and `/etc/sssd/conf.d` 0711 as `sssd:sssd`; Ubuntu 24.04 ships `root:root`
/// 0711 `/etc/sssd` and 0755 `/etc/sssd/conf.d`), with zero group/world write bits (`& 0o022 == 0`),
/// and all ancestor directories above strictly root-owned (`& 0o022 == 0`).
fn verify_sssd_conf_dir(conf_d: &Path) -> Result<()> {
    let sssd_uid = lookup_system_uid("sssd");
    let is_trusted_sssd_owner = |uid: u32| uid == 0 || sssd_uid == Some(uid);

    let conf_meta = fs::symlink_metadata(conf_d)?;
    if conf_meta.file_type().is_symlink() || !conf_meta.file_type().is_dir() {
        return Err(SentinelError::Security(format!(
            "SSSD drop-in path {} is not a real directory (symlink or non-dir refused)",
            conf_d.display()
        )));
    }
    if !is_trusted_sssd_owner(conf_meta.uid()) {
        return Err(SentinelError::Security(format!(
            "SSSD drop-in directory {} has untrusted owner uid={} (expected root or sssd)",
            conf_d.display(),
            conf_meta.uid()
        )));
    }
    if (conf_meta.mode() & 0o022) != 0 {
        return Err(SentinelError::Security(format!(
            "SSSD drop-in directory {} is group- or world-writable (mode {:o})",
            conf_d.display(),
            conf_meta.mode() & 0o777
        )));
    }

    if let Some(parent) = conf_d.parent() {
        let p_meta = fs::symlink_metadata(parent)?;
        if p_meta.file_type().is_symlink() || !p_meta.file_type().is_dir() {
            return Err(SentinelError::Security(format!(
                "SSSD parent path {} is not a real directory",
                parent.display()
            )));
        }
        let allow_sssd_parent = parent
            .file_name()
            .and_then(|n| n.to_str())
            .map(|n| n == "sssd")
            .unwrap_or(false);
        let owner_ok = if allow_sssd_parent {
            is_trusted_sssd_owner(p_meta.uid())
        } else {
            p_meta.uid() == 0
        };
        if !owner_ok {
            return Err(SentinelError::Security(format!(
                "SSSD parent directory {} has untrusted owner uid={}",
                parent.display(),
                p_meta.uid()
            )));
        }
        if (p_meta.mode() & 0o022) != 0 {
            return Err(SentinelError::Security(format!(
                "SSSD parent directory {} is group- or world-writable (mode {:o})",
                parent.display(),
                p_meta.mode() & 0o777
            )));
        }
        if let Some(grandparent) = parent.parent() {
            verify_root_owned_dir_and_ancestors(grandparent, 0o022)?;
        }
    }
    Ok(())
}

/// Apply SSSD + PAM host smart card authentication with union-merged `services`/`domains`,
/// strict `0600` drop-in, `sssctl config-check`, strict `p11_child --pre` stdout validation,
/// and automatic rollback on syntax/PAM/restart failure.
pub fn configure_host_logon(
    opts: &HostConfigureOptions,
    platform: &PlatformInfo,
    sssd_dropin_path: &Path,
    audit: &AuditSink,
    apply_host_services: bool,
) -> Result<HostActionResult> {
    let sssd_root = sssd_dropin_path
        .parent()
        .and_then(Path::parent)
        .unwrap_or_else(|| Path::new("/etc/sssd"));
    let (existing_services, existing_domains) =
        collect_existing_sssd_lists(sssd_root, sssd_dropin_path);
    let include_ifp = !apply_host_services || sssd_ifp_responder_installed();
    let dropin_content = render_sssd_dropin_merged_with_ifp(
        opts,
        platform,
        &existing_services,
        &existing_domains,
        include_ifp,
    )?;

    let mut warnings = Vec::new();
    if apply_host_services && !include_ifp {
        warnings.push(
            "SSSD InfoPipe responder (sssd_ifp / sssd-dbus) is not installed; omitted 'ifp' from [sssd] services (install sssd-dbus if enabling Cockpit CAC)."
                .to_string(),
        );
    }
    if opts.mode == HostAuthMode::Local
        && platform.sssd_local_mode == SssdLocalMode::ShadowutilsProxy
        && apply_host_services
        && !sssd_proxy_provider_installed()
    {
        let install_hint = if platform.package_manager == "apt" {
            "sudo apt install -y sssd-proxy sssd-tools"
        } else {
            "sudo dnf install -y sssd-proxy sssd-tools"
        };
        if opts.dry_run {
            warnings.push(format!(
                "SSSD local proxy provider (libsss_proxy.so) is not installed; run '{install_hint}' before applying without --dry-run."
            ));
        } else {
            return Err(SentinelError::InvalidInput(format!(
                "SSSD local proxy provider (libsss_proxy.so) is not installed; run: {install_hint}"
            )));
        }
    }
    if opts.ocsp_policy == OcspPolicy::Disabled {
        warnings.push(
            "OCSP verification is disabled (no_ocsp); use only in isolated labs or pair with a cached CRL file via --ocsp-policy crl-only."
                .to_string(),
        );
    }
    if opts.ocsp_policy == OcspPolicy::SoftOcsp {
        warnings.push(
            "Soft-OCSP (soft_ocsp) fails OPEN if OCSP responders are unreachable; use --ocsp-policy strict or crl-only for fail-closed revocation checking."
                .to_string(),
        );
    }
    if opts.enforcement == PamEnforcement::Required {
        warnings.push(
            "Smart card login is REQUIRED; keep an active root recovery shell open until smart card logon is verified."
                .to_string(),
        );
    }

    // Detect lexicographically higher SSSD drop-ins (> 90-sentinel-cac.conf, e.g. 99-*) that
    // could silently override Sentinel's [pam] / [sssd] configuration (AxL P0 #9).
    let higher_overrides = find_higher_precedence_sssd_overrides(sssd_root, sssd_dropin_path);
    if !higher_overrides.is_empty() {
        let msg = format!(
            "Higher-precedence SSSD drop-in(s) sort after {} and may override [sssd]/[pam]: {}",
            sssd_dropin_path.display(),
            higher_overrides.join(", ")
        );
        if opts.enforcement == PamEnforcement::Required && !opts.dry_run {
            audit.record_outcome_safe(
                "host.configure",
                AuditPhase::Denied,
                &sssd_dropin_path.to_string_lossy(),
                &msg,
            );
            return Err(SentinelError::Security(msg));
        }
        warnings.push(msg);
    }

    // Lockout interlocks for --require-smartcard (AxL P0 #6), evaluated before writing.
    if opts.enforcement == PamEnforcement::Required && !opts.dry_run {
        if opts.no_restart {
            let msg = "refusing --require-smartcard combined with --no-restart: PAM enforcement must not be enabled without restarting and verifying SSSD";
            audit.record_outcome_safe(
                "host.configure",
                AuditPhase::Denied,
                &sssd_dropin_path.to_string_lossy(),
                msg,
            );
            return Err(SentinelError::Security(msg.to_string()));
        }
        if opts.skip_preflight && !opts.accept_lockout_risk {
            let msg = "refusing --require-smartcard with --skip-preflight unless --accept-lockout-risk is also explicitly passed";
            audit.record_outcome_safe(
                "host.configure",
                AuditPhase::Denied,
                &sssd_dropin_path.to_string_lossy(),
                msg,
            );
            return Err(SentinelError::Security(msg.to_string()));
        }
        if opts.mode == HostAuthMode::Local {
            if let Some(ref user) = opts.local_user {
                if let Err(err) = verify_local_user_exists_in_passwd(user, Path::new("/etc/passwd"))
                {
                    audit.record_outcome_safe(
                        "host.configure",
                        AuditPhase::Denied,
                        &sssd_dropin_path.to_string_lossy(),
                        &err.to_string(),
                    );
                    return Err(err);
                }
            }
        }
        if matches!(opts.mode, HostAuthMode::Ad | HostAuthMode::Idm) {
            if let Some(ref dom) = opts.domain {
                if let Err(err) =
                    verify_domain_joined_in_sssd(sssd_root, dom, Path::new("/etc/krb5.keytab"))
                {
                    audit.record_outcome_safe(
                        "host.configure",
                        AuditPhase::Denied,
                        &sssd_dropin_path.to_string_lossy(),
                        &err.to_string(),
                    );
                    return Err(err);
                }
            }
        }
    }

    let next_steps = vec![
        format!(
            "Verify CA chain against card: sudo /usr/libexec/sssd/p11_child --pre -d 10 --debug-fd=2 --ca_db={}",
            opts.sssd_ca_db.display()
        ),
        "Verify mapping rule safely with: sssctl cert-eval-rule <cert.pem>".to_string(),
        "Test authentication without logging out: pamtester -v login \"$USER\" authenticate"
            .to_string(),
    ];

    if opts.dry_run {
        return Ok(HostActionResult {
            ok: true,
            dry_run: true,
            action: "host_configure".to_string(),
            written_paths: vec![sssd_dropin_path.to_string_lossy().to_string()],
            warnings,
            next_steps,
            message: format!(
                "dry-run: would write {} (0600) for {:?} mode ({:?}) and configure host PAM ({:?})",
                sssd_dropin_path.display(),
                opts.mode,
                platform.sssd_local_mode,
                opts.enforcement
            ),
        });
    }

    ensure_not_symlink(sssd_dropin_path)?;
    ensure_not_symlink(&opts.sssd_ca_db)?;

    if apply_host_services {
        if let Some(conf_d) = sssd_dropin_path.parent() {
            match fs::symlink_metadata(conf_d) {
                Ok(_) => {
                    if let Err(err) = verify_sssd_conf_dir(conf_d) {
                        audit.record_outcome_safe(
                            "host.configure",
                            AuditPhase::Denied,
                            &conf_d.to_string_lossy(),
                            &err.to_string(),
                        );
                        return Err(err);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if let Some(parent) = conf_d.parent() {
                        if fs::symlink_metadata(parent).is_ok() {
                            verify_sssd_conf_dir(parent)?;
                        }
                    }
                    fs::create_dir_all(conf_d)?;
                    fs::set_permissions(conf_d, fs::Permissions::from_mode(0o700))?;
                }
                Err(e) => return Err(SentinelError::Io(e)),
            }
        }
        if let Err(err) = validate_sssd_ca_db_file(&opts.sssd_ca_db) {
            audit.record_outcome_safe(
                "host.configure",
                AuditPhase::Denied,
                &opts.sssd_ca_db.to_string_lossy(),
                &err.to_string(),
            );
            return Err(err);
        }
        if opts.ocsp_policy == OcspPolicy::CrlOnly {
            if let Err(err) = validate_crl_file_cryptographically(&opts.crl_file, &opts.sssd_ca_db)
            {
                audit.record_outcome_safe(
                    "host.configure",
                    AuditPhase::Denied,
                    &opts.crl_file.to_string_lossy(),
                    &err.to_string(),
                );
                return Err(err);
            }
        }
        // Fail-closed lockout guard: never enforce smart-card-required unless `p11_child --pre`
        // returns >= 1 valid DoD X.509 certificate matching the configured EDIPI (in local mode).
        if opts.enforcement == PamEnforcement::Required && !opts.skip_preflight {
            if let Err(err) = run_p11_child_preflight(
                &opts.sssd_ca_db,
                opts.ocsp_policy,
                &opts.crl_file,
                opts.p11_uri.as_deref(),
                if opts.mode == HostAuthMode::Local {
                    opts.edipi.as_deref()
                } else {
                    None
                },
            ) {
                audit.record_outcome_safe(
                    "host.configure",
                    AuditPhase::Denied,
                    &sssd_dropin_path.to_string_lossy(),
                    &err.to_string(),
                );
                return Err(err);
            }
        }
    }

    let prior_sssd = match fs::symlink_metadata(sssd_dropin_path) {
        Ok(m) if m.file_type().is_file() => {
            let bytes = read_regular_file_fd_bounded(sssd_dropin_path, MAX_HOST_CONFIG_BYTES)?;
            if !String::from_utf8_lossy(&bytes).starts_with(SENTINEL_SSSD_DROPIN_MARKER) {
                let msg = format!(
                    "refusing to overwrite existing {} because it does not carry Sentinel's '{}' header (preserve administrator-authored SSSD config)",
                    sssd_dropin_path.display(),
                    SENTINEL_SSSD_DROPIN_MARKER
                );
                audit.record_outcome_safe(
                    "host.configure",
                    AuditPhase::Denied,
                    &sssd_dropin_path.to_string_lossy(),
                    &msg,
                );
                return Err(SentinelError::Security(msg));
            }
            Some(bytes)
        }
        Ok(_) => {
            audit.record_outcome_safe(
                "host.configure",
                AuditPhase::Denied,
                &sssd_dropin_path.to_string_lossy(),
                "refused non-regular SSSD drop-in path",
            );
            return Err(SentinelError::Security(format!(
                "refusing non-regular SSSD drop-in path: {}",
                sssd_dropin_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(SentinelError::Io(e)),
    };

    let prior_authselect = if apply_host_services && platform.family == DistroFamily::Rhel {
        snapshot_authselect_profile()
    } else {
        None
    };

    audit.record(
        "host.configure",
        AuditPhase::Intent,
        &sssd_dropin_path.to_string_lossy(),
        &format!(
            "mode={:?}, local_mode={:?}, ocsp={:?}, enforcement={:?}, skip_preflight={}, no_restart={}",
            opts.mode,
            platform.sssd_local_mode,
            opts.ocsp_policy,
            opts.enforcement,
            opts.skip_preflight,
            opts.no_restart
        ),
    )?;

    let mut pam_modified = false;
    let mut gdm_override_written = false;
    let apply_res: Result<()> = (|| {
        write_file_atomic(sssd_dropin_path, dropin_content.as_bytes(), 0o600)?;

        if apply_host_services {
            // 1. Validate SSSD config syntax before touching PAM or restarting sssd.
            run_sssctl_config_check(opts.skip_preflight, &mut warnings)?;
            // 2. Mark PAM modified BEFORE the first mutating call so partial failure triggers rollback (AxL P0 #9).
            pam_modified = true;
            apply_pam_smartcard_profile(platform, opts.mode, opts.enforcement)?;
            // 3. On RHEL/Fedora local-optional workstations with vendor `gdm-password-auth-substack`,
            //    enable zero-click CAC auto-detection inside GDM's default login/unlock stack
            //    (with automatic password fallback when no card is inserted).
            if platform.family == DistroFamily::Rhel {
                if opts.mode == HostAuthMode::Local && opts.enforcement == PamEnforcement::Optional
                {
                    gdm_override_written = apply_gdm_password_autodetect_at(
                        Path::new(GDM_PASSWORD_SUBSTACK_VENDOR),
                        Path::new(GDM_PASSWORD_SUBSTACK_OVERRIDE),
                        &mut warnings,
                    )?;
                } else {
                    let _ = remove_gdm_password_autodetect_at(Path::new(
                        GDM_PASSWORD_SUBSTACK_OVERRIDE,
                    ));
                }
            }
            // 4. Enable + restart SSSD (or warn cleanly in non-systemd containers / --no-restart).
            restart_and_verify_sssd(opts.no_restart, true, &mut warnings)?;
        }
        Ok(())
    })();

    if let Err(err) = apply_res {
        // Automatic rollback of GDM override, PAM (only if touched!), and SSSD drop-in.
        if gdm_override_written {
            let _ = remove_gdm_password_autodetect_at(Path::new(GDM_PASSWORD_SUBSTACK_OVERRIDE));
        }
        if apply_host_services && pam_modified {
            if platform.family == DistroFamily::Rhel {
                if let Some(prev_prof) = &prior_authselect {
                    let _ = restore_authselect_profile(prev_prof);
                } else {
                    let _ = disable_rhel_pam_smartcard();
                }
            } else if platform.family == DistroFamily::Debian {
                let _ = disable_debian_pam_smartcard();
            }
        }
        match &prior_sssd {
            Some(prev) => {
                let _ = write_file_atomic(sssd_dropin_path, prev, 0o600);
            }
            None => {
                let _ = remove_file_pinned(sssd_dropin_path);
            }
        }
        if apply_host_services {
            let mut rb_warns = Vec::new();
            let _ = restart_and_verify_sssd(opts.no_restart, false, &mut rb_warns);
        }
        audit.record_outcome_safe(
            "host.configure",
            AuditPhase::Failed,
            &sssd_dropin_path.to_string_lossy(),
            &format!("host smart card setup failed and rolled back: {err}"),
        );
        return Err(err);
    }

    audit.record(
        "host.configure",
        AuditPhase::Completed,
        &sssd_dropin_path.to_string_lossy(),
        &format!(
            "configured {:?} smart card logon ({:?}, ocsp={:?})",
            opts.mode, opts.enforcement, opts.ocsp_policy
        ),
    )?;

    Ok(HostActionResult {
        ok: true,
        dry_run: false,
        action: "host_configure".to_string(),
        written_paths: vec![sssd_dropin_path.to_string_lossy().to_string()],
        warnings,
        next_steps,
        message: format!(
            "configured host smart card authentication at {}",
            sssd_dropin_path.display()
        ),
    })
}

/// Options for updating only the SSSD OCSP/CRL revocation policy (`sentinel host ocsp-policy`).
#[derive(Debug, Clone)]
pub struct OcspPolicyOptions {
    pub policy: OcspPolicy,
    pub crl_file: PathBuf,
    pub timeout_secs: Option<u32>,
    pub dry_run: bool,
    pub no_restart: bool,
}

/// Update only the OCSP/CRL revocation policy inside `/etc/sssd/conf.d/90-sentinel-cac.conf`
/// with `sssctl config-check` validation and automatic rollback.
pub fn set_host_ocsp_policy(
    opts: &OcspPolicyOptions,
    sssd_dropin_path: &Path,
    audit: &AuditSink,
    apply_host_services: bool,
) -> Result<HostActionResult> {
    let policy = opts.policy;
    let crl_file = opts.crl_file.as_path();
    let timeout_secs = opts.timeout_secs;
    let dry_run = opts.dry_run;
    let no_restart = opts.no_restart;
    ensure_not_symlink(sssd_dropin_path)?;
    if policy == OcspPolicy::CrlOnly && apply_host_services {
        let ca_db = Path::new("/etc/sssd/pki/sssd_auth_ca_db.pem");
        if let Err(err) = validate_crl_file_cryptographically(crl_file, ca_db) {
            audit.record_outcome_safe(
                "host.ocsp_policy",
                AuditPhase::Denied,
                &crl_file.to_string_lossy(),
                &err.to_string(),
            );
            return Err(err);
        }
    }

    let prior_bytes = read_regular_file_fd_bounded(sssd_dropin_path, MAX_HOST_CONFIG_BYTES)
        .map_err(|e| {
            SentinelError::InvalidInput(format!(
                "cannot read existing SSSD drop-in {} (run 'sentinel host configure' first): {e}",
                sssd_dropin_path.display()
            ))
        })?;
    let existing = String::from_utf8(prior_bytes.clone()).map_err(|e| {
        SentinelError::InvalidInput(format!("SSSD drop-in is not valid UTF-8: {e}"))
    })?;

    let updated = update_sssd_ocsp_policy_text(&existing, policy, crl_file, timeout_secs)?;

    let mut warnings = Vec::new();
    if policy == OcspPolicy::Disabled {
        warnings.push("OCSP verification disabled (no_ocsp).".to_string());
    }
    if policy == OcspPolicy::SoftOcsp {
        warnings.push(
            "Soft-OCSP (soft_ocsp) fails OPEN if OCSP responders are unreachable; use --policy strict or crl-only for fail-closed revocation checking."
                .to_string(),
        );
    }

    if dry_run {
        return Ok(HostActionResult {
            ok: true,
            dry_run: true,
            action: "host_ocsp_policy".to_string(),
            written_paths: vec![sssd_dropin_path.to_string_lossy().to_string()],
            warnings,
            next_steps: vec!["Restart SSSD after applying: systemctl restart sssd".to_string()],
            message: format!(
                "dry-run: would set OCSP policy {:?} in {}",
                policy,
                sssd_dropin_path.display()
            ),
        });
    }

    audit.record(
        "host.ocsp_policy",
        AuditPhase::Intent,
        &sssd_dropin_path.to_string_lossy(),
        &format!("policy={policy:?}, crl={}", crl_file.display()),
    )?;

    let res: Result<()> = (|| {
        write_file_atomic(sssd_dropin_path, updated.as_bytes(), 0o600)?;
        if apply_host_services {
            run_sssctl_config_check(false, &mut warnings)?;
            restart_and_verify_sssd(no_restart, false, &mut warnings)?;
        }
        Ok(())
    })();

    if let Err(err) = res {
        let _ = write_file_atomic(sssd_dropin_path, &prior_bytes, 0o600);
        if apply_host_services {
            let mut rb_warns = Vec::new();
            let _ = restart_and_verify_sssd(no_restart, false, &mut rb_warns);
        }
        audit.record_outcome_safe(
            "host.ocsp_policy",
            AuditPhase::Failed,
            &sssd_dropin_path.to_string_lossy(),
            &format!("OCSP policy update failed and rolled back: {err}"),
        );
        return Err(err);
    }

    audit.record(
        "host.ocsp_policy",
        AuditPhase::Completed,
        &sssd_dropin_path.to_string_lossy(),
        &format!("updated OCSP policy to {policy:?}"),
    )?;

    Ok(HostActionResult {
        ok: true,
        dry_run: false,
        action: "host_ocsp_policy".to_string(),
        written_paths: vec![sssd_dropin_path.to_string_lossy().to_string()],
        warnings,
        next_steps: Vec::new(),
        message: format!("updated SSSD OCSP/CRL policy to {policy:?}"),
    })
}

/// Symmetrically revert Sentinel's host PAM smart card features FIRST (fail-closed so a PAM
/// rollback error can never leave `with-smartcard-required` active without SSSD config),
/// then remove Sentinel's SSSD drop-in via pinned `unlinkat`, and restart SSSD.
pub fn rollback_host_logon(
    platform: &PlatformInfo,
    sssd_dropin_path: &Path,
    audit: &AuditSink,
    dry_run: bool,
    no_restart: bool,
    apply_host_services: bool,
) -> Result<HostActionResult> {
    if dry_run {
        return Ok(HostActionResult {
            ok: true,
            dry_run: true,
            action: "host_rollback".to_string(),
            written_paths: vec![sssd_dropin_path.to_string_lossy().to_string()],
            warnings: Vec::new(),
            next_steps: Vec::new(),
            message: format!(
                "dry-run: would disable PAM smartcard features and remove {}",
                sssd_dropin_path.display()
            ),
        });
    }

    ensure_not_symlink(sssd_dropin_path)?;
    audit.record(
        "host.rollback",
        AuditPhase::Intent,
        &sssd_dropin_path.to_string_lossy(),
        "reverting Sentinel PAM smart card features and SSSD drop-in",
    )?;

    let mut warnings = Vec::new();
    let res: Result<()> = (|| {
        // 1. Disable PAM smart card enforcement FIRST (and restore pre-migration authselect
        //    profile if Sentinel migrated from e.g. Fedora Workstation `local`) so password login
        //    is guaranteed restored before removing SSSD configuration.
        if apply_host_services {
            match platform.family {
                DistroFamily::Rhel => {
                    remove_gdm_password_autodetect_at(Path::new(GDM_PASSWORD_SUBSTACK_OVERRIDE))?;
                    disable_rhel_pam_smartcard()?;
                }
                DistroFamily::Debian => disable_debian_pam_smartcard()?,
                DistroFamily::Other => {}
            }
        }
        // 2. Remove Sentinel's SSSD drop-in via pinned unlinkat ONLY if it carries Sentinel's header
        //    (never delete an administrator-authored file, Copilot #5 / AxL P0 #9).
        if let Ok(meta) = fs::symlink_metadata(sssd_dropin_path) {
            if meta.file_type().is_file() {
                let bytes = read_regular_file_fd_bounded(sssd_dropin_path, MAX_HOST_CONFIG_BYTES)?;
                if String::from_utf8_lossy(&bytes).starts_with(SENTINEL_SSSD_DROPIN_MARKER) {
                    let _ = remove_file_pinned(sssd_dropin_path)?;
                } else {
                    warnings.push(format!(
                        "Preserved {} during rollback because it does not carry Sentinel's '{}' header",
                        sssd_dropin_path.display(),
                        SENTINEL_SSSD_DROPIN_MARKER
                    ));
                }
            }
        }
        // 3. Only restart SSSD if another SSSD config file still exists; on Fedora Workstation
        //    where 90-sentinel-cac.conf was the sole SSSD config, restarting empty SSSD would fail.
        if apply_host_services {
            let sssd_root = sssd_dropin_path
                .parent()
                .and_then(Path::parent)
                .unwrap_or_else(|| Path::new("/etc/sssd"));
            if has_remaining_sssd_config(sssd_root) {
                restart_and_verify_sssd(no_restart, false, &mut warnings)?;
            } else if !no_restart && Path::new("/run/systemd/system").is_dir() {
                if let Ok(systemctl) =
                    resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"])
                {
                    let _ = sanitized_system_command(&systemctl)
                        .args(["stop", "sssd"])
                        .output();
                }
            }
        }
        Ok(())
    })();

    if let Err(err) = res {
        audit.record_outcome_safe(
            "host.rollback",
            AuditPhase::Failed,
            &sssd_dropin_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    audit.record(
        "host.rollback",
        AuditPhase::Completed,
        &sssd_dropin_path.to_string_lossy(),
        "reverted Sentinel host smart card configuration",
    )?;

    Ok(HostActionResult {
        ok: true,
        dry_run: false,
        action: "host_rollback".to_string(),
        written_paths: vec![sssd_dropin_path.to_string_lossy().to_string()],
        warnings,
        next_steps: Vec::new(),
        message: "reverted Sentinel host PAM smart card features and SSSD drop-in".to_string(),
    })
}

/// Losslessly update `/etc/cockpit/cockpit.conf` honoring Cockpit's last-value-wins INI parser.
/// Preserves existing admin `[Basic] action = none` hardening when `disable_passwords` is false.
pub fn merge_cockpit_conf(existing: &str, disable_passwords: bool) -> String {
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    upsert_ini_key_dedup(&mut lines, "WebService", "ClientCertAuthentication", "yes");
    if disable_passwords {
        upsert_ini_key_dedup(&mut lines, "Basic", "action", "none");
    }
    let joined = lines.join("\n");
    if joined.ends_with('\n') {
        joined
    } else {
        format!("{joined}\n")
    }
}

/// Remove Sentinel's Cockpit CAC directive (`ClientCertAuthentication = yes|true|1`) while
/// preserving existing admin hardening unless `restore_passwords` is explicitly true.
/// Also prunes orphaned empty `[WebService]` / `[Basic]` sections left behind by removal.
pub fn strip_cockpit_cac_conf(existing: &str, restore_passwords: bool) -> String {
    let mut lines: Vec<String> = existing.lines().map(str::to_string).collect();
    remove_ini_key_matching(&mut lines, "WebService", "ClientCertAuthentication", |v| {
        matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1")
    });
    if restore_passwords {
        remove_ini_key_matching(&mut lines, "Basic", "action", |v| {
            v.eq_ignore_ascii_case("none")
        });
    }
    prune_empty_ini_sections(&mut lines, &["WebService", "Basic"]);
    let joined = lines.join("\n");
    if joined.is_empty() || joined.ends_with('\n') {
        joined
    } else {
        format!("{joined}\n")
    }
}

/// Update ALL occurrences of `key` inside `[section]` (removing duplicates so Cockpit's
/// last-value-wins parser always resolves our canonical `key = value`).
fn upsert_ini_key_dedup(lines: &mut Vec<String>, section: &str, key: &str, value: &str) {
    let section_header = format!("[{section}]");
    let desired = format!("{key} = {value}");
    let mut in_section = false;
    let mut last_section_end: Option<usize> = None;
    let mut kept = Vec::with_capacity(lines.len() + 2);

    for line in lines.drain(..) {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            if in_section {
                last_section_end = Some(kept.len());
                in_section = false;
            }
            if trimmed.eq_ignore_ascii_case(&section_header) {
                in_section = true;
            }
            kept.push(line);
            continue;
        }
        if in_section {
            if let Some((k, _)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) {
                    // Drop all prior occurrences; insert one authoritative value at end of last section.
                    continue;
                }
            }
        }
        kept.push(line);
    }

    if in_section {
        last_section_end = Some(kept.len());
    }

    if let Some(pos) = last_section_end {
        kept.insert(pos, desired);
    } else {
        if !kept.is_empty() && !kept.last().map(|l| l.is_empty()).unwrap_or(true) {
            kept.push(String::new());
        }
        kept.push(section_header);
        kept.push(desired);
    }
    *lines = kept;
}

fn remove_ini_key_matching<F>(lines: &mut Vec<String>, section: &str, key: &str, pred: F)
where
    F: Fn(&str) -> bool,
{
    let section_header = format!("[{section}]");
    let mut in_section = false;
    let mut kept = Vec::with_capacity(lines.len());

    for line in lines.drain(..) {
        let trimmed = line.trim();
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_section = trimmed.eq_ignore_ascii_case(&section_header);
            kept.push(line);
            continue;
        }
        if in_section {
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case(key) && pred(v.trim()) {
                    continue;
                }
            }
        }
        kept.push(line);
    }
    *lines = kept;
}

fn prune_empty_ini_sections(lines: &mut Vec<String>, target_sections: &[&str]) {
    let mut result: Vec<String> = Vec::with_capacity(lines.len());
    let mut idx = 0usize;
    while idx < lines.len() {
        let trimmed = lines[idx].trim();
        let is_target_hdr = trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && target_sections
                .iter()
                .any(|s| trimmed.eq_ignore_ascii_case(&format!("[{s}]")));
        if is_target_hdr {
            // Check whether any non-empty, non-comment key line follows before next header.
            let mut look = idx + 1;
            let mut has_content = false;
            while look < lines.len() {
                let lt = lines[look].trim();
                if lt.starts_with('[') && lt.ends_with(']') {
                    break;
                }
                if !lt.is_empty() && !lt.starts_with('#') && !lt.starts_with(';') {
                    has_content = true;
                    break;
                }
                look += 1;
            }
            if !has_content {
                idx = look;
                continue;
            }
        }
        result.push(lines[idx].clone());
        idx += 1;
    }
    while result.last().map(|l| l.trim().is_empty()).unwrap_or(false) {
        result.pop();
    }
    *lines = result;
}

/// Parse Cockpit INI text honoring Cockpit's section-scoped last-value-wins semantics
/// (full-line `#` comments only; no inline `#` stripping).
pub fn is_cockpit_cac_enabled_in_text(text: &str) -> bool {
    let mut in_webservice = false;
    let mut enabled = false;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if trimmed.starts_with('[') && trimmed.ends_with(']') {
            in_webservice = trimmed.eq_ignore_ascii_case("[WebService]");
            continue;
        }
        if in_webservice {
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("ClientCertAuthentication") {
                    enabled =
                        matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "true" | "1");
                }
            }
        }
    }
    enabled
}

/// Configure Cockpit web console smart card client-certificate authentication (`cockpit.conf`).
pub fn enable_cockpit_cac(
    cockpit_conf_path: &Path,
    disable_passwords: bool,
    audit: &AuditSink,
    dry_run: bool,
    restart_service: bool,
) -> Result<HostActionResult> {
    enable_cockpit_cac_checked(
        cockpit_conf_path,
        disable_passwords,
        false,
        audit,
        dry_run,
        restart_service,
    )
}

/// Configure Cockpit CAC with an explicit `accept_lockout_risk` interlock when `--disable-passwords` is set.
pub fn enable_cockpit_cac_checked(
    cockpit_conf_path: &Path,
    disable_passwords: bool,
    accept_lockout_risk: bool,
    audit: &AuditSink,
    dry_run: bool,
    restart_service: bool,
) -> Result<HostActionResult> {
    enable_cockpit_cac_with_prereqs(
        cockpit_conf_path,
        disable_passwords,
        accept_lockout_risk,
        None,
        None,
        audit,
        dry_run,
        restart_service,
    )
}

/// Configure Cockpit CAC, requiring verified SSSD smart-card configuration (`sssd_dropin` +
/// valid `sssd_ca_db`) AND `--accept-lockout-risk` before allowing `--disable-passwords` (AxL #5).
#[allow(clippy::too_many_arguments)]
pub fn enable_cockpit_cac_with_prereqs(
    cockpit_conf_path: &Path,
    disable_passwords: bool,
    accept_lockout_risk: bool,
    sssd_dropin: Option<&Path>,
    sssd_ca_db: Option<&Path>,
    audit: &AuditSink,
    dry_run: bool,
    restart_service: bool,
) -> Result<HostActionResult> {
    if disable_passwords && !dry_run {
        if !accept_lockout_risk {
            let msg = "refusing Cockpit --disable-passwords without explicit --accept-lockout-risk acknowledgement";
            audit.record_outcome_safe(
                "host.cockpit_cac.enable",
                AuditPhase::Denied,
                &cockpit_conf_path.to_string_lossy(),
                msg,
            );
            return Err(SentinelError::Security(msg.to_string()));
        }
        if let Some(dropin) = sssd_dropin {
            let dropin_ok = read_regular_file_fd_bounded(dropin, MAX_HOST_CONFIG_BYTES)
                .ok()
                .and_then(|b| String::from_utf8(b).ok())
                .map(|t| t.contains("pam_cert_auth = True") && t.contains("ifp"))
                .unwrap_or(false);
            if !dropin_ok {
                let msg = format!(
                    "refusing Cockpit --disable-passwords: SSSD smart card drop-in {} is missing or does not enable pam_cert_auth + ifp responder (run 'sudo sentinel host configure' first)",
                    dropin.display()
                );
                audit.record_outcome_safe(
                    "host.cockpit_cac.enable",
                    AuditPhase::Denied,
                    &cockpit_conf_path.to_string_lossy(),
                    &msg,
                );
                return Err(SentinelError::Security(msg));
            }
        }
        if let Some(ca_db) = sssd_ca_db {
            if let Err(err) = validate_sssd_ca_db_file(ca_db) {
                let msg =
                    format!("refusing Cockpit --disable-passwords: SSSD CA DB check failed: {err}");
                audit.record_outcome_safe(
                    "host.cockpit_cac.enable",
                    AuditPhase::Denied,
                    &cockpit_conf_path.to_string_lossy(),
                    &msg,
                );
                return Err(SentinelError::Security(msg));
            }
        }
    }
    let mut warnings = Vec::new();
    if disable_passwords {
        warnings.push(
            "Cockpit password login ([Basic] action = none) is disabled; ensure SSSD certmap + browser CAC login works before closing SSH admin sessions."
                .to_string(),
        );
    }
    let next_steps = vec![
        "Ensure SSSD 'ifp' responder is active (included automatically by 'sentinel host configure')."
            .to_string(),
        "Open https://<server>:9090 in a CAC-configured browser and select your PIV Authentication certificate."
            .to_string(),
    ];

    if dry_run {
        return Ok(HostActionResult {
            ok: true,
            dry_run: true,
            action: "host_enable_cockpit_cac".to_string(),
            written_paths: vec![cockpit_conf_path.to_string_lossy().to_string()],
            warnings,
            next_steps,
            message: format!(
                "dry-run: would enable ClientCertAuthentication = yes in {}",
                cockpit_conf_path.display()
            ),
        });
    }

    ensure_not_symlink(cockpit_conf_path)?;
    if current_euid() == 0 {
        if let Some(parent) = cockpit_conf_path.parent() {
            if parent.exists() {
                verify_root_owned_dir_and_ancestors(parent, 0o022)?;
            }
        }
    }
    let existing = match fs::symlink_metadata(cockpit_conf_path) {
        Ok(m) if m.file_type().is_file() => {
            let b = read_regular_file_fd_bounded(cockpit_conf_path, MAX_HOST_CONFIG_BYTES)?;
            String::from_utf8(b).map_err(|e| {
                SentinelError::InvalidInput(format!("cockpit.conf is not valid UTF-8: {e}"))
            })?
        }
        Ok(_) => {
            audit.record_outcome_safe(
                "host.cockpit_cac.enable",
                AuditPhase::Denied,
                &cockpit_conf_path.to_string_lossy(),
                "refused non-regular cockpit.conf path",
            );
            return Err(SentinelError::Security(format!(
                "refusing non-regular cockpit.conf path: {}",
                cockpit_conf_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(SentinelError::Io(e)),
    };

    let updated = merge_cockpit_conf(&existing, disable_passwords);

    audit.record(
        "host.cockpit_cac.enable",
        AuditPhase::Intent,
        &cockpit_conf_path.to_string_lossy(),
        &format!("disable_passwords={disable_passwords}"),
    )?;

    if let Err(err) = write_file_atomic(cockpit_conf_path, updated.as_bytes(), 0o644) {
        audit.record_outcome_safe(
            "host.cockpit_cac.enable",
            AuditPhase::Failed,
            &cockpit_conf_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    if restart_service {
        reload_cockpit_best_effort(&mut warnings);
    }

    audit.record(
        "host.cockpit_cac.enable",
        AuditPhase::Completed,
        &cockpit_conf_path.to_string_lossy(),
        "enabled Cockpit smart card ClientCertAuthentication",
    )?;

    Ok(HostActionResult {
        ok: true,
        dry_run: false,
        action: "host_enable_cockpit_cac".to_string(),
        written_paths: vec![cockpit_conf_path.to_string_lossy().to_string()],
        warnings,
        next_steps,
        message: format!(
            "enabled Cockpit smart card authentication in {}",
            cockpit_conf_path.display()
        ),
    })
}

/// Symmetrically disable Sentinel's Cockpit CAC settings in `/etc/cockpit/cockpit.conf`.
pub fn disable_cockpit_cac(
    cockpit_conf_path: &Path,
    restore_passwords: bool,
    audit: &AuditSink,
    dry_run: bool,
    restart_service: bool,
) -> Result<HostActionResult> {
    if dry_run {
        return Ok(HostActionResult {
            ok: true,
            dry_run: true,
            action: "host_disable_cockpit_cac".to_string(),
            written_paths: vec![cockpit_conf_path.to_string_lossy().to_string()],
            warnings: Vec::new(),
            next_steps: Vec::new(),
            message: format!(
                "dry-run: would strip Sentinel CAC keys from {}",
                cockpit_conf_path.display()
            ),
        });
    }

    ensure_not_symlink(cockpit_conf_path)?;
    let existing_opt = match fs::symlink_metadata(cockpit_conf_path) {
        Ok(m) if m.file_type().is_file() => {
            let b = read_regular_file_fd_bounded(cockpit_conf_path, MAX_HOST_CONFIG_BYTES)?;
            Some(String::from_utf8(b).map_err(|e| {
                SentinelError::InvalidInput(format!("cockpit.conf is not valid UTF-8: {e}"))
            })?)
        }
        Ok(_) => {
            audit.record_outcome_safe(
                "host.cockpit_cac.disable",
                AuditPhase::Denied,
                &cockpit_conf_path.to_string_lossy(),
                "refused non-regular cockpit.conf path",
            );
            return Err(SentinelError::Security(format!(
                "refusing non-regular cockpit.conf path: {}",
                cockpit_conf_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(SentinelError::Io(e)),
    };

    audit.record(
        "host.cockpit_cac.disable",
        AuditPhase::Intent,
        &cockpit_conf_path.to_string_lossy(),
        &format!("restore_passwords={restore_passwords}"),
    )?;

    if let Some(existing) = existing_opt {
        let stripped = strip_cockpit_cac_conf(&existing, restore_passwords);
        if stripped != existing {
            if let Err(err) = write_file_atomic(cockpit_conf_path, stripped.as_bytes(), 0o644) {
                audit.record_outcome_safe(
                    "host.cockpit_cac.disable",
                    AuditPhase::Failed,
                    &cockpit_conf_path.to_string_lossy(),
                    &err.to_string(),
                );
                return Err(err);
            }
        }
    }

    let mut warnings = Vec::new();
    if restart_service {
        reload_cockpit_best_effort(&mut warnings);
    }

    audit.record(
        "host.cockpit_cac.disable",
        AuditPhase::Completed,
        &cockpit_conf_path.to_string_lossy(),
        "disabled Cockpit smart card authentication keys",
    )?;

    Ok(HostActionResult {
        ok: true,
        dry_run: false,
        action: "host_disable_cockpit_cac".to_string(),
        written_paths: vec![cockpit_conf_path.to_string_lossy().to_string()],
        warnings,
        next_steps: Vec::new(),
        message: "disabled Sentinel Cockpit CAC keys".to_string(),
    })
}

fn reload_cockpit_best_effort(warnings: &mut Vec<String>) {
    if !Path::new("/run/systemd/system").is_dir() {
        warnings.push("systemd is not active in this environment; restart cockpit.service manually on a booted host.".to_string());
        return;
    }
    if let Ok(systemctl) = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"]) {
        match sanitized_system_command(&systemctl)
            .args(["try-reload-or-restart", "cockpit.service"])
            .output()
        {
            Ok(out) if out.status.success() => {}
            Ok(out) => warnings.push(format!(
                "systemctl try-reload-or-restart cockpit.service returned {}: {}",
                out.status,
                sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
            )),
            Err(e) => warnings.push(format!("failed to restart cockpit.service: {e}")),
        }
    }
}

/// Render a least-privilege Polkit JavaScript rule for `org.debian.pcsc-lite.access_pcsc`
/// and `org.debian.pcsc-lite.access_card`.
///
/// Security invariant: ALWAYS requires `subject.local && subject.active`. When `allowed_group`
/// is provided, it TIGHTENS local seat access via logical `&& subject.isInGroup("<group>")`
/// (NEVER `||`, which would permit remote SSH or background users to hijack a seated user's CAC).
pub fn render_polkit_pcsc_rules(allowed_group: Option<&str>) -> Result<String> {
    let condition = match allowed_group {
        Some(g) => {
            let clean = validate_posix_group(g)?;
            format!("subject.local && subject.active && subject.isInGroup(\"{clean}\")")
        }
        None => "subject.local && subject.active".to_string(),
    };

    Ok(format!(
        "// Managed by Sentinel (sentinel host polkit-pcsc)\n\
         // Grants PC/SC smart card access strictly to active local seats{group_note}.\n\
         polkit.addRule(function(action, subject) {{\n\
             if (action.id == \"org.debian.pcsc-lite.access_pcsc\" ||\n\
                 action.id == \"org.debian.pcsc-lite.access_card\") {{\n\
                 if ({condition}) {{\n\
                     return polkit.Result.YES;\n\
                 }}\n\
             }}\n\
         }});\n",
        group_note = match allowed_group {
            Some(g) => format!(" restricted to group '{g}'"),
            None => String::new(),
        }
    ))
}

/// Install scoped Polkit PC/SC rules at `/etc/polkit-1/rules.d/90-sentinel-pcsc.rules`.
pub fn configure_polkit_pcsc(
    rules_path: &Path,
    allowed_group: Option<&str>,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<HostActionResult> {
    let content = render_polkit_pcsc_rules(allowed_group)?;
    let mut warnings = Vec::new();
    if let Some(grp) = allowed_group {
        let prefix = format!("{grp}:");
        let exists = fs::read_to_string("/etc/group")
            .map(|t| t.lines().any(|l| l.starts_with(&prefix)))
            .unwrap_or(true);
        if !exists {
            warnings.push(format!(
                "group '{grp}' was not found in /etc/group; create it or local users will not match the Polkit rule"
            ));
        }
    }

    if dry_run {
        return Ok(HostActionResult {
            ok: true,
            dry_run: true,
            action: "host_polkit_pcsc".to_string(),
            written_paths: vec![rules_path.to_string_lossy().to_string()],
            warnings,
            next_steps: vec![
                "Polkitd watches /etc/polkit-1/rules.d/ automatically; verify with 'sentinel doctor'."
                    .to_string(),
            ],
            message: format!(
                "dry-run: would write scoped Polkit PC/SC rule to {}",
                rules_path.display()
            ),
        });
    }

    ensure_not_symlink(rules_path)?;
    if current_euid() == 0 {
        if let Some(parent) = rules_path.parent() {
            if parent.exists() {
                verify_root_owned_dir_and_ancestors(parent, 0o022)?;
            }
        }
    }
    audit.record(
        "host.polkit_pcsc.install",
        AuditPhase::Intent,
        &rules_path.to_string_lossy(),
        &format!(
            "allowed_group={}",
            allowed_group.unwrap_or("local_active_only")
        ),
    )?;

    if let Err(err) = write_file_atomic(rules_path, content.as_bytes(), 0o644) {
        audit.record_outcome_safe(
            "host.polkit_pcsc.install",
            AuditPhase::Failed,
            &rules_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    audit.record(
        "host.polkit_pcsc.install",
        AuditPhase::Completed,
        &rules_path.to_string_lossy(),
        "installed scoped Polkit PC/SC access rule",
    )?;

    Ok(HostActionResult {
        ok: true,
        dry_run: false,
        action: "host_polkit_pcsc".to_string(),
        written_paths: vec![rules_path.to_string_lossy().to_string()],
        warnings,
        next_steps: Vec::new(),
        message: format!(
            "installed scoped Polkit PC/SC rule at {}",
            rules_path.display()
        ),
    })
}

/// Remove Sentinel's scoped Polkit PC/SC rule file safely via pinned `unlinkat`.
pub fn rollback_polkit_pcsc(
    rules_path: &Path,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<HostActionResult> {
    if dry_run {
        return Ok(HostActionResult {
            ok: true,
            dry_run: true,
            action: "host_polkit_pcsc_rollback".to_string(),
            written_paths: vec![rules_path.to_string_lossy().to_string()],
            warnings: Vec::new(),
            next_steps: Vec::new(),
            message: format!("dry-run: would remove {}", rules_path.display()),
        });
    }

    ensure_not_symlink(rules_path)?;
    if current_euid() == 0 {
        if let Some(parent) = rules_path.parent() {
            if parent.exists() {
                verify_root_owned_dir_and_ancestors(parent, 0o022)?;
            }
        }
    }
    audit.record(
        "host.polkit_pcsc.rollback",
        AuditPhase::Intent,
        &rules_path.to_string_lossy(),
        "removing Sentinel Polkit PC/SC rule",
    )?;

    if let Err(err) = remove_file_pinned(rules_path) {
        audit.record_outcome_safe(
            "host.polkit_pcsc.rollback",
            AuditPhase::Failed,
            &rules_path.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    audit.record(
        "host.polkit_pcsc.rollback",
        AuditPhase::Completed,
        &rules_path.to_string_lossy(),
        "removed Sentinel Polkit PC/SC rule",
    )?;

    Ok(HostActionResult {
        ok: true,
        dry_run: false,
        action: "host_polkit_pcsc_rollback".to_string(),
        written_paths: vec![rules_path.to_string_lossy().to_string()],
        warnings: Vec::new(),
        next_steps: Vec::new(),
        message: format!("removed Polkit PC/SC rule at {}", rules_path.display()),
    })
}

fn run_sssctl_config_check(allow_missing: bool, warnings: &mut Vec<String>) -> Result<()> {
    let sssctl = match resolve_system_binary(&["/usr/sbin/sssctl", "/usr/bin/sssctl"]) {
        Ok(b) => b,
        Err(_) if allow_missing => {
            warnings.push(
                "sssctl not installed; SSSD configuration syntax check skipped via --skip-preflight"
                    .to_string(),
            );
            return Ok(());
        }
        Err(e) => {
            return Err(SentinelError::Security(format!(
                "sssctl not installed; cannot validate SSSD configuration before modifying PAM ({e}). Install sssd-tools or pass --skip-preflight."
            )));
        }
    };
    let out = sanitized_system_command(&sssctl)
        .arg("config-check")
        .output()?;
    if !out.status.success() {
        let stderr = sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim());
        let stdout = sanitize_terminal(String::from_utf8_lossy(&out.stdout).trim());
        return Err(SentinelError::Security(format!(
            "sssctl config-check failed: {stdout} {stderr}"
        )));
    }
    Ok(())
}

fn run_p11_child_preflight(
    ca_db: &Path,
    ocsp_policy: OcspPolicy,
    crl_file: &Path,
    p11_uri: Option<&str>,
    expected_edipi: Option<&str>,
) -> Result<()> {
    let p11_child = find_p11_child_binary().map_err(|e| {
        SentinelError::Security(format!(
            "cannot enforce --require-smartcard without SSSD p11_child pre-flight check ({e})"
        ))
    })?;

    let mut cmd = sanitized_system_command(&p11_child);
    cmd.args(["--pre", "--ca_db"]).arg(ca_db);
    if let Some(uri) = p11_uri {
        cmd.arg("--uri").arg(uri);
    }
    match ocsp_policy {
        OcspPolicy::Strict => {
            cmd.arg("--verify=ocsp_dgst=sha256");
        }
        OcspPolicy::SoftOcsp | OcspPolicy::Disabled => {
            cmd.arg("--verify=no_ocsp");
        }
        OcspPolicy::CrlOnly => {
            let verif = format_cert_verification(OcspPolicy::CrlOnly, crl_file)?;
            cmd.arg(format!("--verify={verif}"));
        }
    }
    let out = cmd.output()?;
    if !out.status.success() {
        let stderr = sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim());
        return Err(SentinelError::Security(format!(
            "p11_child --pre smart card verification failed (insert valid CAC or pass --skip-preflight --accept-lockout-risk): {stderr}"
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let _verified_count = verify_p11_child_pre_certs(&stdout, expected_edipi)?;
    Ok(())
}

fn snapshot_authselect_profile() -> Option<Vec<String>> {
    let authselect = resolve_system_binary(&["/usr/bin/authselect"]).ok()?;
    let out = sanitized_system_command(&authselect)
        .args(["current", "--raw"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let toks: Vec<String> = String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if toks.is_empty() { None } else { Some(toks) }
}

fn restore_authselect_profile(tokens: &[String]) -> Result<()> {
    let authselect = resolve_system_binary(&["/usr/bin/authselect"])?;
    let mut cmd = sanitized_system_command(&authselect);
    cmd.arg("select");
    for tok in tokens {
        cmd.arg(tok);
    }
    cmd.arg("--force");
    let out = cmd.output()?;
    if !out.status.success() {
        return Err(SentinelError::Io(std::io::Error::other(format!(
            "authselect restore failed: {}",
            sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
        ))));
    }
    Ok(())
}

fn has_remaining_sssd_config(sssd_root: &Path) -> bool {
    if sssd_root.join("sssd.conf").is_file() {
        return true;
    }
    if let Ok(rd) = fs::read_dir(sssd_root.join("conf.d")) {
        for entry in rd.flatten() {
            if entry.path().extension().and_then(|s| s.to_str()) == Some("conf") {
                return true;
            }
        }
    }
    false
}

fn disable_rhel_pam_smartcard() -> Result<()> {
    let authselect = resolve_system_binary(&["/usr/bin/authselect"])?;
    // If Sentinel recorded a pre-migration authselect profile (e.g., Fedora Workstation `local`),
    // restore it cleanly so rollback does not leave the host stranded on `sssd`.
    let state_path = Path::new(PRIOR_AUTHSELECT_STATE_PATH);
    if let Ok(bytes) = read_regular_file_fd_bounded(state_path, 4096) {
        if let Ok(text) = String::from_utf8(bytes) {
            let tokens: Vec<String> = text.split_whitespace().map(str::to_string).collect();
            if !tokens.is_empty() {
                restore_authselect_profile(&tokens)?;
                let _ = remove_file_pinned(state_path);
                return Ok(());
            }
        }
    }

    let active_profile = snapshot_authselect_profile()
        .and_then(|t| t.into_iter().next())
        .unwrap_or_default();
    let supported = if active_profile.is_empty() {
        Vec::new()
    } else {
        list_authselect_features(&authselect, &active_profile)
    };

    for feat in [
        "with-smartcard-required",
        "with-switchable-auth",
        "with-smartcard",
    ] {
        if !supported.is_empty() && !supported.iter().any(|f| f == feat) {
            continue;
        }
        let out = sanitized_system_command(&authselect)
            .args(["disable-feature", feat])
            .output()?;
        if !out.status.success() {
            let stderr = sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim());
            return Err(SentinelError::Security(format!(
                "authselect disable-feature {feat} failed: {stderr}"
            )));
        }
    }
    Ok(())
}

/// Render Sentinel's `/etc/pam.d/gdm-password-auth-substack` override so GDM's default
/// login/unlock stack probes an inserted smart card first via `pam_sss.so try_cert_auth`
/// and falls back seamlessly to `password-auth` when no card is present.
pub fn render_gdm_password_autodetect_substack() -> String {
    format!(
        "{SENTINEL_GDM_PAM_MARKER}\n\
         # Auto-detect smart card in GDM default login/unlock with seamless password fallback.\n\
         auth     [default=1 ignore=ignore success=ok]                                                 pam_usertype.so isregular\n\
         auth     [success=done authinfo_unavail=ignore user_unknown=ignore ignore=ignore default=die] pam_sss.so try_cert_auth\n\
         auth     include                                                                              password-auth\n\
         auth     required                                                                             pam_deny.so\n\
         \n\
         password include                                                                              password-auth\n\
         password required                                                                             pam_deny.so\n"
    )
}

fn apply_gdm_password_autodetect_at(
    vendor_path: &Path,
    override_path: &Path,
    warnings: &mut Vec<String>,
) -> Result<bool> {
    if !vendor_path.is_file() {
        return Ok(false);
    }
    ensure_not_symlink(override_path)?;
    if current_euid() == 0 {
        if let Some(parent) = override_path.parent() {
            if parent.exists() {
                verify_root_owned_dir_and_ancestors(parent, 0o022)?;
            }
        }
    }
    match fs::symlink_metadata(override_path) {
        Ok(m) if m.file_type().is_file() => {
            let existing = read_regular_file_fd_bounded(override_path, MAX_HOST_CONFIG_BYTES)?;
            let text = String::from_utf8_lossy(&existing);
            if !text.starts_with(SENTINEL_GDM_PAM_MARKER) {
                warnings.push(format!(
                    "Existing custom {} left untouched (not Sentinel-managed); GDM default smart card auto-detection skipped.",
                    override_path.display()
                ));
                return Ok(false);
            }
        }
        Ok(_) => {
            return Err(SentinelError::Security(format!(
                "refusing non-regular PAM file: {}",
                override_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(SentinelError::Io(e)),
    }

    let content = render_gdm_password_autodetect_substack();
    write_file_atomic(override_path, content.as_bytes(), 0o644)?;
    Ok(true)
}

fn remove_gdm_password_autodetect_at(override_path: &Path) -> Result<()> {
    match fs::symlink_metadata(override_path) {
        Ok(m) if m.file_type().is_file() => {
            let existing = read_regular_file_fd_bounded(override_path, MAX_HOST_CONFIG_BYTES)?;
            if String::from_utf8_lossy(&existing).starts_with(SENTINEL_GDM_PAM_MARKER) {
                let _ = remove_file_pinned(override_path)?;
            }
            Ok(())
        }
        Ok(m) if m.file_type().is_symlink() => Err(SentinelError::Security(format!(
            "refusing to traverse symbolic link: {}",
            override_path.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Ok(()),
        Err(e) => Err(SentinelError::Io(e)),
    }
}

/// Build the `authselect select sssd <features...>` feature list when migrating from a
/// non-SSSD profile (such as Fedora Workstation's default `local` profile), preserving every
/// currently enabled feature that `sssd` supports (e.g. `with-fingerprint`, `with-mdns4`,
/// `with-silent-lastlog`) so workstation capabilities are never silently dropped.
pub fn merge_authselect_sssd_features(
    current_tokens: Option<&[String]>,
    supported_sssd_features: &[String],
    enforcement: PamEnforcement,
) -> Vec<String> {
    let mut features = Vec::new();
    if let Some(tokens) = current_tokens {
        for feat in tokens.iter().skip(1) {
            if feat == "with-smartcard" || feat == "with-smartcard-required" {
                continue;
            }
            if (supported_sssd_features.is_empty()
                || supported_sssd_features.iter().any(|s| s == feat))
                && !features.iter().any(|f| f == feat)
            {
                features.push(feat.clone());
            }
        }
    }
    features.push("with-smartcard".to_string());
    if enforcement == PamEnforcement::Required {
        features.push("with-smartcard-required".to_string());
    }
    features
}

fn list_authselect_features(authselect: &Path, profile: &str) -> Vec<String> {
    sanitized_system_command(authselect)
        .args(["list-features", profile])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn apply_pam_smartcard_profile(
    platform: &PlatformInfo,
    mode: HostAuthMode,
    enforcement: PamEnforcement,
) -> Result<()> {
    match platform.family {
        DistroFamily::Rhel => {
            let authselect = resolve_system_binary(&["/usr/bin/authselect"])?;
            let current = snapshot_authselect_profile();
            let supports_smartcard = current
                .as_ref()
                .and_then(|t| t.first())
                .map(|p| {
                    p == "sssd"
                        || list_authselect_features(&authselect, p)
                            .iter()
                            .any(|f| f == "with-smartcard")
                })
                .unwrap_or(false);

            let supported_sssd = list_authselect_features(&authselect, "sssd");
            let want_switchable = matches!(mode, HostAuthMode::Ad | HostAuthMode::Idm)
                && supported_sssd.iter().any(|f| f == "with-switchable-auth");

            if !supports_smartcard {
                // Persist the original non-SSSD profile (e.g. Fedora Workstation `local`) FATALLY
                // BEFORE migrating so `sentinel host rollback` is guaranteed able to restore it (AxL P0 #9).
                if let Some(ref cur_tokens) = current {
                    let state_path = Path::new(PRIOR_AUTHSELECT_STATE_PATH);
                    if !state_path.exists() {
                        if let Some(parent) = state_path.parent() {
                            if !parent.exists() {
                                fs::create_dir_all(parent)?;
                                fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
                            }
                            if current_euid() == 0 {
                                verify_root_owned_dir_and_ancestors(parent, 0o022)?;
                            }
                        }
                        write_file_atomic(
                            state_path,
                            format!("{}\n", cur_tokens.join(" ")).as_bytes(),
                            0o600,
                        )?;
                    }
                }
                let mut merged_features = merge_authselect_sssd_features(
                    current.as_deref(),
                    &supported_sssd,
                    enforcement,
                );
                if want_switchable && !merged_features.iter().any(|f| f == "with-switchable-auth") {
                    merged_features.push("with-switchable-auth".to_string());
                }
                let mut cmd = sanitized_system_command(&authselect);
                cmd.args(["select", "sssd"]);
                for feat in &merged_features {
                    cmd.arg(feat);
                }
                cmd.arg("--force");
                let out = cmd.output()?;
                if !out.status.success() {
                    return Err(SentinelError::Security(format!(
                        "authselect select sssd failed: {}",
                        sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                    )));
                }
            } else {
                let out = sanitized_system_command(&authselect)
                    .args(["enable-feature", "with-smartcard"])
                    .output()?;
                if !out.status.success() {
                    return Err(SentinelError::Security(format!(
                        "authselect enable-feature with-smartcard failed: {}",
                        sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                    )));
                }
                let req_action = if enforcement == PamEnforcement::Required {
                    "enable-feature"
                } else {
                    "disable-feature"
                };
                let out2 = sanitized_system_command(&authselect)
                    .args([req_action, "with-smartcard-required"])
                    .output()?;
                if !out2.status.success() {
                    return Err(SentinelError::Security(format!(
                        "authselect {req_action} with-smartcard-required failed: {}",
                        sanitize_terminal(String::from_utf8_lossy(&out2.stderr).trim())
                    )));
                }
                if want_switchable {
                    let out3 = sanitized_system_command(&authselect)
                        .args(["enable-feature", "with-switchable-auth"])
                        .output()?;
                    if !out3.status.success() {
                        return Err(SentinelError::Security(format!(
                            "authselect enable-feature with-switchable-auth failed: {}",
                            sanitize_terminal(String::from_utf8_lossy(&out3.stderr).trim())
                        )));
                    }
                }
            }
            Ok(())
        }
        DistroFamily::Debian => {
            let pam_update =
                resolve_system_binary(&["/usr/sbin/pam-auth-update", "/usr/bin/pam-auth-update"])?;
            let target_profile = match enforcement {
                PamEnforcement::Optional => "sss-smart-card-optional",
                PamEnforcement::Required => "sss-smart-card-required",
            };
            let profile_file = Path::new("/usr/share/pam-configs").join(target_profile);
            if !profile_file.is_file() {
                return Err(SentinelError::InvalidInput(format!(
                    "Debian/Ubuntu PAM profile {} not found (Ubuntu 22.04 libpam-sss < 2.9 omits sss-smart-card-* profiles); install libpam-sss >= 2.9 (Ubuntu 24.04 / Debian 12) or configure /etc/pam.d/common-auth manually",
                    profile_file.display()
                )));
            }
            let args = match enforcement {
                PamEnforcement::Optional => [
                    "--package",
                    "--disable",
                    "sss-smart-card-required",
                    "--enable",
                    "sss-smart-card-optional",
                ],
                PamEnforcement::Required => [
                    "--package",
                    "--disable",
                    "sss-smart-card-optional",
                    "--enable",
                    "sss-smart-card-required",
                ],
            };
            let out = sanitized_system_command(&pam_update).args(args).output()?;
            if !out.status.success() {
                return Err(SentinelError::Security(format!(
                    "pam-auth-update failed: {}",
                    sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                )));
            }
            // Verify /etc/pam.d/common-auth actually received pam_sss cert_auth wiring.
            let common_auth = fs::read_to_string("/etc/pam.d/common-auth").unwrap_or_default();
            let expected_opt = match enforcement {
                PamEnforcement::Optional => "try_cert_auth",
                PamEnforcement::Required => "require_cert_auth",
            };
            if !common_auth.contains("pam_sss.so") || !common_auth.contains(expected_opt) {
                return Err(SentinelError::Security(format!(
                    "pam-auth-update succeeded but /etc/pam.d/common-auth does not contain pam_sss.so {expected_opt}"
                )));
            }
            Ok(())
        }
        DistroFamily::Other => Err(SentinelError::InvalidInput(
            "automated PAM wiring supports Tier-1 RHEL/Fedora and Ubuntu/Debian hosts".to_string(),
        )),
    }
}

fn disable_debian_pam_smartcard() -> Result<()> {
    let pam_update =
        resolve_system_binary(&["/usr/sbin/pam-auth-update", "/usr/bin/pam-auth-update"])?;
    let out = sanitized_system_command(&pam_update)
        .args([
            "--package",
            "--disable",
            "sss-smart-card-required",
            "--disable",
            "sss-smart-card-optional",
        ])
        .output()?;
    if !out.status.success() {
        return Err(SentinelError::Security(format!(
            "pam-auth-update disable failed: {}",
            sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
        )));
    }
    Ok(())
}

fn restart_and_verify_sssd(
    no_restart: bool,
    enable_unit: bool,
    warnings: &mut Vec<String>,
) -> Result<()> {
    if no_restart {
        warnings.push("skipped SSSD service restart (--no-restart); run 'systemctl enable --now sssd' on target host".to_string());
        return Ok(());
    }
    if !Path::new("/run/systemd/system").is_dir() {
        warnings.push("systemd PID 1 is not active (container/chroot); SSSD config validated on disk without restarting sssd.service".to_string());
        return Ok(());
    }
    let systemctl = resolve_system_binary(&["/usr/bin/systemctl", "/bin/systemctl"])?;
    if enable_unit {
        let _ = sanitized_system_command(&systemctl)
            .args(["enable", "sssd"])
            .output();
    }
    let rest = sanitized_system_command(&systemctl)
        .args(["restart", "sssd"])
        .output()?;
    if !rest.status.success() {
        return Err(SentinelError::Security(format!(
            "systemctl restart sssd failed: {}",
            sanitize_terminal(String::from_utf8_lossy(&rest.stderr).trim())
        )));
    }
    let active = sanitized_system_command(&systemctl)
        .args(["is-active", "--quiet", "sssd"])
        .output()?;
    if !active.status.success() {
        return Err(SentinelError::Security(
            "sssd did not stay active after restart".to_string(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::parse_platform;
    use crate::security::PrivateTempDir;

    fn sample_local_opts() -> HostConfigureOptions {
        HostConfigureOptions {
            mode: HostAuthMode::Local,
            domain: None,
            local_user: Some("jdoe".to_string()),
            edipi: Some("1234567890".to_string()),
            ocsp_policy: OcspPolicy::SoftOcsp,
            crl_file: PathBuf::from("/etc/sssd/pki/sssd_auth_crl.pem"),
            sssd_ca_db: PathBuf::from("/etc/sssd/pki/sssd_auth_ca_db.pem"),
            p11_uri: None,
            enforcement: PamEnforcement::Optional,
            allow_sddm: false,
            p11_timeout_secs: 30,
            skip_preflight: false,
            accept_lockout_risk: false,
            no_restart: true,
            dry_run: false,
        }
    }

    #[test]
    fn renders_shadowutils_and_union_merges_existing_services_and_domains() {
        let opts = sample_local_opts();
        let rhel9 = parse_platform(
            "ID=rocky\nVERSION_ID=\"9.5\"\nPRETTY_NAME=\"Rocky Linux 9.5\"\n",
            false,
        );
        let existing_svcs = vec![
            "nss".to_string(),
            "pam".to_string(),
            "sudo".to_string(),
            "autofs".to_string(),
        ];
        let existing_doms = vec!["corp.example.mil".to_string()];
        let cfg_rhel =
            render_sssd_dropin_merged(&opts, &rhel9, &existing_svcs, &existing_doms).unwrap();
        assert!(cfg_rhel.contains("services = nss, pam, sudo, autofs, ssh, ifp"));
        assert!(cfg_rhel.contains("domains = corp.example.mil, shadowutils"));
        assert!(cfg_rhel.contains("enabled = True"));
        assert!(cfg_rhel.contains("[certmap/shadowutils/jdoe]"));
        assert!(cfg_rhel.contains(
            "matchrule = &&<SUBJECT>^CN=[^,]*\\.1234567890(,|$)<ISSUER>^CN=.*,OU=PKI,OU=DoD,O=U\\.S\\. Government,C=US$<KU>digitalSignature<EKU>clientAuth"
        ));
        assert!(!cfg_rhel.contains("(?:"));
        assert!(!cfg_rhel.contains("\\b"));

        let ubuntu = parse_platform(
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
            false,
        );
        let cfg_ub = render_sssd_dropin(&opts, &ubuntu).unwrap();
        assert!(cfg_ub.contains("enable_files_domain = True"));
        assert!(cfg_ub.contains("[certmap/implicit_files/jdoe]"));
        assert!(cfg_ub.contains("pam_cert_verification = soft_ocsp, ocsp_dgst=sha256"));
    }

    #[test]
    fn p11_child_pre_parser_rejects_zero_cert_exit_zero_and_accepts_verified_tuple() {
        // SSSD p11_child --pre exits 0 with only "0\n" when card has 0 trusted certs -> MUST FAIL!
        assert!(parse_p11_child_pre_stdout("0\n").is_err());
        assert!(parse_p11_child_pre_stdout("1\n").is_err());

        let fake_b64 = "M".repeat(200);
        let valid_out = format!(
            "0\nDOE.JOHN.R.1234567890\n/usr/lib64/opensc-pkcs11.so\n01\nCertificate for PIV Authentication\n0\n{fake_b64}\n"
        );
        assert_eq!(parse_p11_child_pre_stdout(&valid_out).unwrap(), 1);
    }

    #[test]
    fn renders_ad_and_crl_only_sssd_dropin_and_updates_ocsp_policy_cleanly() {
        let mut opts = sample_local_opts();
        opts.mode = HostAuthMode::Ad;
        opts.domain = Some("corp.example.mil".to_string());
        opts.ocsp_policy = OcspPolicy::CrlOnly;
        opts.p11_uri = Some("pkcs11:manufacturer=piv_II".to_string());
        opts.allow_sddm = true;

        let rhel10 = parse_platform(
            "ID=rhel\nVERSION_ID=\"10.0\"\nPRETTY_NAME=\"RHEL 10.0\"\n",
            true,
        );
        let cfg = render_sssd_dropin(&opts, &rhel10).unwrap();
        assert!(cfg.contains("[certmap/corp.example.mil/dod_cac]"));
        assert!(cfg.contains("userPrincipalName={subject_nt_principal}"));
        assert!(cfg.contains(
            "pam_cert_verification = no_ocsp, crl_file=/etc/sssd/pki/sssd_auth_crl.pem, soft_crl"
        ));
        assert!(cfg.contains("p11_uri = pkcs11:manufacturer=piv_II"));
        assert!(cfg.contains("pam_p11_allowed_services = +sddm"));

        let updated = update_sssd_ocsp_policy_text(
            &cfg,
            OcspPolicy::Strict,
            Path::new("/etc/sssd/pki/sssd_auth_crl.pem"),
            Some(45),
        )
        .unwrap();
        assert!(updated.contains("pam_cert_verification = ocsp_dgst=sha256"));
        assert!(updated.contains("p11_child_timeout = 45"));
        assert!(updated.contains("[certmap/corp.example.mil/dod_cac]"));
    }

    #[test]
    fn validates_inputs_against_ini_unicode_and_js_injection() {
        assert!(validate_posix_username("root\n[pam]").is_err());
        assert!(validate_posix_group("wheel\"); return polkit.Result.YES; //").is_err());
        assert!(validate_edipi("123456789").is_err());
        assert!(validate_edipi("1234567890").is_ok());
        assert!(validate_domain_name("bad domain").is_err());
        assert!(validate_p11_uri("pkcs11:token=foo\nbar").is_err());
        assert!(validate_p11_uri("pkcs11:token=foo\u{202E}bar").is_err());
        assert!(validate_p11_uri("http://not-pkcs11").is_err());
    }

    #[test]
    fn cockpit_ini_handles_last_value_wins_and_preserves_admin_hardening() {
        let orig = "[WebService]\nOrigins = https://console.corp.mil\nClientCertAuthentication = no\n\n[Basic]\naction = none\n";
        // Enabling without `--disable-passwords` MUST NOT erase existing `[Basic] action = none`.
        let merged = merge_cockpit_conf(orig, false);
        assert!(merged.contains("Origins = https://console.corp.mil"));
        assert!(merged.contains("ClientCertAuthentication = yes"));
        assert!(!merged.contains("ClientCertAuthentication = no"));
        assert!(merged.contains("action = none"));
        assert!(is_cockpit_cac_enabled_in_text(&merged));

        // Disabling without `restore_passwords` keeps `[Basic] action = none` intact.
        let stripped_keep = strip_cockpit_cac_conf(&merged, false);
        assert!(!is_cockpit_cac_enabled_in_text(&stripped_keep));
        assert!(stripped_keep.contains("action = none"));

        // Disabling with `restore_passwords=true` removes `action = none` and prunes empty `[Basic]`.
        let stripped_all = strip_cockpit_cac_conf(&merged, true);
        assert!(!stripped_all.contains("action = none"));
        assert!(!stripped_all.contains("[Basic]"));
        assert!(stripped_all.contains("Origins = https://console.corp.mil"));

        // Wrong section or overridden key must evaluate false in doctor parser.
        assert!(!is_cockpit_cac_enabled_in_text(
            "[Other]\nClientCertAuthentication = yes\n"
        ));
        assert!(!is_cockpit_cac_enabled_in_text(
            "[WebService]\nClientCertAuthentication = yes\nClientCertAuthentication = no\n"
        ));
    }

    #[test]
    fn polkit_pcsc_rules_tighten_with_and_never_allow_remote_group() {
        let tmp = PrivateTempDir::new("sentinel-polkit-test").unwrap();
        let rules = tmp.path().join("90-sentinel-pcsc.rules");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));

        let res = configure_polkit_pcsc(&rules, Some("wheel"), &audit, false).unwrap();
        assert!(res.ok);
        let text = fs::read_to_string(&rules).unwrap();
        assert!(text.contains("org.debian.pcsc-lite.access_pcsc"));
        assert!(text.contains("subject.local && subject.active && subject.isInGroup(\"wheel\")"));
        assert!(!text.contains("|| subject.isInGroup"));

        let rb = rollback_polkit_pcsc(&rules, &audit, false).unwrap();
        assert!(rb.ok);
        assert!(!rules.exists());
        assert!(audit.verify_chain().unwrap().valid);
    }

    #[test]
    fn host_configure_and_rollback_enforce_0600_and_audit_chain() {
        let tmp = PrivateTempDir::new("sentinel-host-test").unwrap();
        let dropin = tmp.path().join("90-sentinel-cac.conf");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
        let rhel9 = parse_platform(
            "ID=rocky\nVERSION_ID=\"9.5\"\nPRETTY_NAME=\"Rocky Linux 9.5\"\n",
            false,
        );

        let opts = sample_local_opts();
        let res = configure_host_logon(&opts, &rhel9, &dropin, &audit, false).unwrap();
        assert!(res.ok);
        assert_eq!(
            fs::metadata(&dropin).unwrap().permissions().mode() & 0o777,
            0o600
        );

        let ocsp = set_host_ocsp_policy(
            &OcspPolicyOptions {
                policy: OcspPolicy::Strict,
                crl_file: PathBuf::from("/etc/sssd/pki/sssd_auth_crl.pem"),
                timeout_secs: Some(25),
                dry_run: false,
                no_restart: true,
            },
            &dropin,
            &audit,
            false,
        )
        .unwrap();
        assert!(ocsp.ok);
        assert!(
            fs::read_to_string(&dropin)
                .unwrap()
                .contains("ocsp_dgst=sha256")
        );

        let rb = rollback_host_logon(&rhel9, &dropin, &audit, false, true, false).unwrap();
        assert!(rb.ok);
        assert!(!dropin.exists());

        let rep = audit.verify_chain().unwrap();
        assert!(rep.valid, "errors: {:?}", rep.errors);
        assert_eq!(rep.record_count, 6);
    }

    #[test]
    fn authselect_local_to_sssd_migration_preserves_workstation_features() {
        let current = vec![
            "local".to_string(),
            "with-silent-lastlog".to_string(),
            "with-fingerprint".to_string(),
            "with-mdns4".to_string(),
            "with-local-only-hypothetical".to_string(),
        ];
        let supported = vec![
            "with-fingerprint".to_string(),
            "with-mdns4".to_string(),
            "with-silent-lastlog".to_string(),
            "with-smartcard".to_string(),
            "with-smartcard-required".to_string(),
        ];

        let optional =
            merge_authselect_sssd_features(Some(&current), &supported, PamEnforcement::Optional);
        assert_eq!(
            optional,
            vec![
                "with-silent-lastlog",
                "with-fingerprint",
                "with-mdns4",
                "with-smartcard",
            ]
        );

        let required =
            merge_authselect_sssd_features(Some(&current), &supported, PamEnforcement::Required);
        assert_eq!(
            required,
            vec![
                "with-silent-lastlog",
                "with-fingerprint",
                "with-mdns4",
                "with-smartcard",
                "with-smartcard-required",
            ]
        );
    }

    #[test]
    fn gdm_password_autodetect_override_renders_and_rolls_back_cleanly() {
        let fedora = parse_platform(
            "ID=fedora\nVERSION_ID=\"45\"\nPRETTY_NAME=\"Fedora Linux 45\"\n",
            false,
        );
        let mut local_opts = sample_local_opts();
        let cfg_local = render_sssd_dropin(&local_opts, &fedora).unwrap();
        assert!(cfg_local.contains("pam_p11_allowed_services = +gdm-password\n"));
        assert!(!cfg_local.contains("pam_json_services"));

        local_opts.allow_sddm = true;
        let cfg_both = render_sssd_dropin(&local_opts, &fedora).unwrap();
        assert!(cfg_both.contains("pam_p11_allowed_services = +gdm-password, +sddm\n"));

        let mut ad_opts = sample_local_opts();
        ad_opts.mode = HostAuthMode::Ad;
        ad_opts.domain = Some("corp.example.mil".to_string());
        let cfg_ad = render_sssd_dropin(&ad_opts, &fedora).unwrap();
        assert!(cfg_ad.contains("pam_json_services = gdm-switchable-auth\n"));

        let tmp = PrivateTempDir::new("sentinel-gdm-pam-test").unwrap();
        let vendor = tmp.path().join("vendor-gdm-password-auth-substack");
        let over = tmp.path().join("etc-gdm-password-auth-substack");
        fs::write(&vendor, b"auth include password-auth\n").unwrap();

        let mut warns = Vec::new();
        assert!(apply_gdm_password_autodetect_at(&vendor, &over, &mut warns).unwrap());
        assert!(warns.is_empty());
        let body = fs::read_to_string(&over).unwrap();
        assert!(body.starts_with(SENTINEL_GDM_PAM_MARKER));
        assert!(body.contains("pam_sss.so try_cert_auth"));
        assert!(body.contains("include"));
        assert!(body.contains("password-auth"));

        remove_gdm_password_autodetect_at(&over).unwrap();
        assert!(!over.exists());

        // Never overwrite or remove a custom administrator-authored PAM override.
        fs::write(&over, b"# Custom admin PAM\nauth include password-auth\n").unwrap();
        assert!(!apply_gdm_password_autodetect_at(&vendor, &over, &mut warns).unwrap());
        assert_eq!(warns.len(), 1);
        remove_gdm_password_autodetect_at(&over).unwrap();
        assert!(over.exists());
    }

    #[test]
    fn require_smartcard_interlocks_reject_bad_edipi_missing_user_unjoined_domain_no_restart_and_unacked_skip()
     {
        let tmp = PrivateTempDir::new("sentinel-host-interlocks").unwrap();
        let sssd_conf_d = tmp.path().join("sssd/conf.d");
        fs::create_dir_all(&sssd_conf_d).unwrap();
        let dropin = sssd_conf_d.join("90-sentinel-cac.conf");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
        let rhel9 = parse_platform("ID=rocky\nVERSION_ID=\"9.5\"\n", false);

        // 1. Required + --no-restart MUST refuse.
        let mut opts = sample_local_opts();
        opts.enforcement = PamEnforcement::Required;
        opts.no_restart = true;
        let err1 = configure_host_logon(&opts, &rhel9, &dropin, &audit, false).unwrap_err();
        assert!(err1.to_string().contains("--no-restart"));

        // 2. Required + --skip-preflight WITHOUT --accept-lockout-risk MUST refuse.
        opts.no_restart = false;
        opts.skip_preflight = true;
        opts.accept_lockout_risk = false;
        let err2 = configure_host_logon(&opts, &rhel9, &dropin, &audit, false).unwrap_err();
        assert!(err2.to_string().contains("--accept-lockout-risk"));

        // 3. Required + nonexistent local user MUST refuse.
        opts.accept_lockout_risk = true;
        opts.local_user = Some("no_such_sentinel_user_99999".to_string());
        let err3 = configure_host_logon(&opts, &rhel9, &dropin, &audit, false).unwrap_err();
        assert!(err3.to_string().contains("does not exist"));

        // 4. Required + unjoined AD domain MUST refuse.
        // 4. Required + listed-but-unjoined AD domain MUST refuse (missing [domain/X] + keytab, AxL #5).
        fs::write(
            tmp.path().join("sssd/sssd.conf"),
            b"[sssd]\ndomains = unjoined.example.mil\n",
        )
        .unwrap();
        let mut ad_opts = sample_local_opts();
        ad_opts.mode = HostAuthMode::Ad;
        ad_opts.domain = Some("unjoined.example.mil".to_string());
        ad_opts.enforcement = PamEnforcement::Required;
        ad_opts.no_restart = false;
        ad_opts.skip_preflight = true;
        ad_opts.accept_lockout_risk = true;
        let err4 = configure_host_logon(&ad_opts, &rhel9, &dropin, &audit, false).unwrap_err();
        assert!(err4.to_string().contains("lacks an active [domain/"));

        // Even with [domain/X] + id_provider=ad, missing keytab MUST refuse!
        fs::write(
            tmp.path().join("sssd/sssd.conf"),
            b"[sssd]\ndomains = joined.example.mil\n[domain/joined.example.mil]\nid_provider = ad\n",
        )
        .unwrap();
        let missing_kt = tmp.path().join("no.keytab");
        assert!(
            verify_domain_joined_in_sssd(
                &tmp.path().join("sssd"),
                "joined.example.mil",
                &missing_kt
            )
            .is_err()
        );
        let real_kt = tmp.path().join("krb5.keytab");
        fs::write(&real_kt, b"\x05\x02dummy-keytab").unwrap();
        assert!(
            verify_domain_joined_in_sssd(&tmp.path().join("sssd"), "joined.example.mil", &real_kt)
                .is_ok()
        );

        // 5. Cockpit --disable-passwords requires BOTH --accept-lockout-risk AND active SSSD CAC + CA DB!
        let cockpit = tmp.path().join("cockpit.conf");
        let missing_db = tmp.path().join("missing_ca_db.pem");
        assert!(enable_cockpit_cac_checked(&cockpit, true, false, &audit, false, false).is_err());
        assert!(
            enable_cockpit_cac_with_prereqs(
                &cockpit,
                true,
                true,
                Some(&dropin),
                Some(&missing_db),
                &audit,
                false,
                false,
            )
            .is_err()
        );
        assert!(enable_cockpit_cac_checked(&cockpit, true, true, &audit, false, false).is_ok());

        // 6. p11_child --pre cert verification catches typo'd EDIPI and non-DoD issuer!
        if let Ok(openssl) = resolve_system_binary(&["/usr/bin/openssl", "/bin/openssl"]) {
            let ca_key = tmp.path().join("dod_ca.key");
            let ca_crt = tmp.path().join("dod_ca.crt");
            let user_key = tmp.path().join("u.key");
            let user_csr = tmp.path().join("u.csr");
            let user_crt = tmp.path().join("u.crt");
            let user_der = tmp.path().join("u.der");
            assert!(
                sanitized_system_command(&openssl)
                    .args([
                        "req",
                        "-x509",
                        "-newkey",
                        "ec",
                        "-pkeyopt",
                        "ec_paramgen_curve:prime256v1",
                        "-nodes",
                        "-keyout",
                    ])
                    .arg(&ca_key)
                    .arg("-out")
                    .arg(&ca_crt)
                    .args([
                        "-days",
                        "30",
                        "-subj",
                        "/C=US/O=U.S. Government/OU=DoD/OU=PKI/CN=DOD ID CA-70"
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                sanitized_system_command(&openssl)
                    .args([
                        "req",
                        "-new",
                        "-newkey",
                        "ec",
                        "-pkeyopt",
                        "ec_paramgen_curve:prime256v1",
                        "-nodes",
                        "-keyout",
                    ])
                    .arg(&user_key)
                    .arg("-out")
                    .arg(&user_csr)
                    .args([
                        "-subj",
                        "/C=US/O=U.S. Government/OU=DoD/OU=PKI/CN=DOE.JOHN.R.1234567890"
                    ])
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                sanitized_system_command(&openssl)
                    .args(["x509", "-req", "-in"])
                    .arg(&user_csr)
                    .args(["-CA"])
                    .arg(&ca_crt)
                    .args(["-CAkey"])
                    .arg(&ca_key)
                    .args(["-CAcreateserial", "-days", "30", "-out"])
                    .arg(&user_crt)
                    .status()
                    .unwrap()
                    .success()
            );
            assert!(
                sanitized_system_command(&openssl)
                    .args(["x509", "-in"])
                    .arg(&user_crt)
                    .args(["-outform", "DER", "-out"])
                    .arg(&user_der)
                    .status()
                    .unwrap()
                    .success()
            );
            // Encode single-line base64 DER like `p11_child --pre` emits.
            let pem_text = crate::trust::der_to_canonical_pem(&fs::read(&user_der).unwrap());
            let b64_one_line: String = pem_text
                .lines()
                .filter(|l| !l.starts_with("-----"))
                .collect();
            let pre_stdout = format!(
                "0\nDOE.JOHN.R.1234567890\n/usr/lib64/opensc-pkcs11.so\n01\nPIV Auth\n0\n{b64_one_line}\n"
            );
            // Matching EDIPI passes!
            assert_eq!(
                verify_p11_child_pre_certs(&pre_stdout, Some("1234567890")).unwrap(),
                1
            );
            // One typo'd EDIPI digit MUST REFUSE!
            assert!(verify_p11_child_pre_certs(&pre_stdout, Some("1234567899")).is_err());
        }
    }

    #[test]
    fn host_configure_and_rollback_refuse_clobbering_unmanaged_sssd_dropin_and_detect_99_override()
    {
        let tmp = PrivateTempDir::new("sentinel-host-ownership").unwrap();
        let conf_d = tmp.path().join("sssd/conf.d");
        fs::create_dir_all(&conf_d).unwrap();
        let dropin = conf_d.join("90-sentinel-cac.conf");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
        let rhel9 = parse_platform("ID=rocky\nVERSION_ID=\"9.5\"\n", false);

        // Pre-existing admin-authored file without Sentinel marker MUST NOT be overwritten or deleted!
        fs::write(
            &dropin,
            b"# Custom Admin SSSD Policy\n[pam]\npam_cert_auth = False\n",
        )
        .unwrap();
        let opts = sample_local_opts();
        assert!(configure_host_logon(&opts, &rhel9, &dropin, &audit, false).is_err());
        let rb = rollback_host_logon(&rhel9, &dropin, &audit, false, true, false).unwrap();
        assert!(dropin.exists());
        assert!(rb.warnings.iter().any(|w| w.contains("Preserved")));

        // Remove admin file and plant a 99-override.conf drop-in -> detected + warned (refused if Required)!
        fs::remove_file(&dropin).unwrap();
        fs::write(
            conf_d.join("99-override.conf"),
            b"[pam]\npam_cert_auth = False\n",
        )
        .unwrap();
        let res = configure_host_logon(&opts, &rhel9, &dropin, &audit, false).unwrap();
        assert!(res.warnings.iter().any(|w| w.contains("99-override.conf")));
        assert!(res.warnings.iter().any(|w| w.contains("fails OPEN")));
    }
}
