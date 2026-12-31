//! Tier-1 Linux platform detection, FHS path layout, and SSSD capability classification.
//!
//! Reads `/etc/os-release` and `/proc/sys/crypto/fips_enabled` directly without
//! external OS-detection crates. Tier-1 targets are RHEL 9/10 (plus Rocky/Alma/Fedora)
//! and Ubuntu 22.04/24.04 LTS (plus Debian 12+).

use serde::Serialize;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Enterprise support tier for the detected Linux distribution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SupportTier {
    /// Actively tested in CI containers/VMs with native RPM/DEB packaging.
    Tier1,
    /// Not yet CI-verified for automated PAM/SSSD mutations.
    Unsupported,
}

/// Normalized Linux distribution family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DistroFamily {
    Rhel,
    Debian,
    Other,
}

/// SSSD local-user domain backend required by the host's SSSD version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SssdLocalMode {
    /// SSSD 2.10+ (RHEL 9.4+, RHEL 10, Fedora 41+): `[domain/shadowutils]` with `id_provider = proxy`.
    ShadowutilsProxy,
    /// Legacy SSSD (< 2.10, e.g. Ubuntu 22.04/24.04): `enable_files_domain = True` (`implicit_files`).
    ImplicitFiles,
}

/// Detected host operating system and security posture metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PlatformInfo {
    pub id: String,
    pub version_id: String,
    pub pretty_name: String,
    pub family: DistroFamily,
    pub support_tier: SupportTier,
    pub fips_enabled: bool,
    pub sssd_local_mode: SssdLocalMode,
    pub trust_anchor_dir: String,
    pub trust_refresh_cmd: Vec<String>,
    pub package_manager: String,
}

/// Centralized FHS path layout so packaged RPM/DEB installs and development runs
/// never diverge on certificate, drop-in, or audit locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PathLayout {
    pub pki_dir: PathBuf,
    pub policy_file: PathBuf,
    pub audit_log: PathBuf,
    pub sssd_dropin: PathBuf,
    pub sssd_ca_db: PathBuf,
    pub sssd_crl_file: PathBuf,
    pub sshd_dropin: PathBuf,
    pub sudoers_dropin: PathBuf,
    pub polkit_pcsc_rules: PathBuf,
    pub cockpit_conf: PathBuf,
}

impl PathLayout {
    /// Resolve standard FHS paths for the current process privilege level.
    ///
    /// Security invariants:
    /// - When running as `root` (`euid == 0`), never falls back to relative CWD `"pki"`.
    /// - Non-root fallback audit path uses `$XDG_RUNTIME_DIR/sentinel/` or a UID-scoped
    ///   directory rather than a predictable shared `/tmp/sentinel-security-audit.jsonl`.
    /// - OpenSSH `sshd_config.d` uses `05-sentinel-cac.conf` because OpenSSH applies
    ///   first-match-wins semantics across drop-in files (unlike `sudoers.d`, which is
    ///   last-match-wins and uses `90-sentinel-cac`).
    pub fn resolve_default() -> Self {
        let uid = current_euid();
        Self::resolve_for_euid(
            uid,
            std::env::var_os("SENTINEL_PKI_DIR").map(PathBuf::from),
            std::env::var_os("SENTINEL_AUDIT_PATH").map(PathBuf::from),
        )
    }

    /// Resolve paths for an explicit effective UID and optional environment overrides.
    ///
    /// Security invariant (AxL P0 #7): when `uid == 0` (root), `SENTINEL_PKI_DIR` and
    /// `SENTINEL_AUDIT_PATH` are IGNORED unless the target directory (or parent directory for
    /// `audit_log`) AND every ancestor up to `/` are strictly root-owned (`uid == 0`),
    /// non-symlink, and non-group/world-writable (`mode & 0o022 == 0`).
    pub fn resolve_for_euid(
        uid: u32,
        env_pki_dir: Option<PathBuf>,
        env_audit_path: Option<PathBuf>,
    ) -> Self {
        let is_root = uid == 0;

        let pki_dir = env_pki_dir
            .filter(|p| {
                if !is_root {
                    return true;
                }
                let trusted = p.is_absolute()
                    && crate::security::verify_root_owned_dir_and_ancestors(p, 0o022).is_ok();
                if !trusted {
                    eprintln!(
                        "sentinel: WARNING: ignoring untrusted SENTINEL_PKI_DIR '{}' as root; using /usr/share/sentinel/pki",
                        crate::security::sanitize_terminal(&p.to_string_lossy())
                    );
                }
                trusted
            })
            .unwrap_or_else(|| {
                let sys = PathBuf::from("/usr/share/sentinel/pki");
                if is_root || sys.is_dir() {
                    sys
                } else {
                    PathBuf::from("pki")
                }
            });

        let audit_log = env_audit_path
            .filter(|p| {
                if !is_root {
                    return true;
                }
                let trusted = p.is_absolute()
                    && p.parent()
                        .map(|parent| {
                            crate::security::verify_root_owned_dir_and_ancestors(parent, 0o022)
                                .is_ok()
                        })
                        .unwrap_or(false)
                    && crate::security::ensure_not_symlink(p).is_ok();
                if !trusted {
                    eprintln!(
                        "sentinel: WARNING: ignoring untrusted SENTINEL_AUDIT_PATH '{}' as root; using /var/log/sentinel/security_audit.jsonl",
                        crate::security::sanitize_terminal(&p.to_string_lossy())
                    );
                }
                trusted
            })
            .unwrap_or_else(|| {
                if is_root {
                    PathBuf::from("/var/log/sentinel/security_audit.jsonl")
                } else if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
                    PathBuf::from(xdg)
                        .join("sentinel")
                        .join("security_audit.jsonl")
                } else if let Some(home) = std::env::var_os("HOME") {
                    PathBuf::from(home)
                        .join(".local")
                        .join("state")
                        .join("sentinel")
                        .join("security_audit.jsonl")
                } else if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
                    PathBuf::from(runtime)
                        .join("sentinel")
                        .join("security_audit.jsonl")
                } else {
                    std::env::temp_dir()
                        .join(format!("sentinel-{uid}"))
                        .join("security_audit.jsonl")
                }
            });

        Self {
            pki_dir,
            policy_file: PathBuf::from("/etc/sentinel/policy.toml"),
            audit_log,
            sssd_dropin: PathBuf::from("/etc/sssd/conf.d/90-sentinel-cac.conf"),
            sssd_ca_db: PathBuf::from("/etc/sssd/pki/sssd_auth_ca_db.pem"),
            sssd_crl_file: PathBuf::from("/etc/sssd/pki/sssd_auth_crl.pem"),
            sshd_dropin: PathBuf::from("/etc/ssh/sshd_config.d/05-sentinel-cac.conf"),
            sudoers_dropin: PathBuf::from("/etc/sudoers.d/90-sentinel-cac"),
            polkit_pcsc_rules: PathBuf::from("/etc/polkit-1/rules.d/90-sentinel-pcsc.rules"),
            cockpit_conf: PathBuf::from("/etc/cockpit/cockpit.conf"),
        }
    }

    /// Apply explicit CLI `--pki-dir` / `--audit-path` overrides with identical root-owned
    /// ancestor checks when `uid == 0` (AxL residual #4). Refuses untrusted paths fail-closed.
    pub fn apply_cli_overrides_for_euid(
        mut self,
        uid: u32,
        cli_pki_dir: Option<&Path>,
        cli_audit_path: Option<&Path>,
    ) -> crate::error::Result<Self> {
        let is_root = uid == 0;
        if let Some(pki) = cli_pki_dir {
            if is_root
                && (!pki.is_absolute()
                    || crate::security::verify_root_owned_dir_and_ancestors(pki, 0o022).is_err())
            {
                return Err(crate::error::SentinelError::Security(format!(
                    "refusing untrusted --pki-dir '{}' as root (must be absolute with strictly root-owned non-writable ancestors)",
                    crate::security::sanitize_terminal(&pki.to_string_lossy())
                )));
            }
            self.pki_dir = pki.to_path_buf();
        }
        if let Some(audit) = cli_audit_path {
            if is_root {
                let parent_ok = audit.is_absolute()
                    && audit
                        .parent()
                        .map(|p| {
                            crate::security::verify_root_owned_dir_and_ancestors(p, 0o022).is_ok()
                        })
                        .unwrap_or(false)
                    && crate::security::ensure_not_symlink(audit).is_ok();
                if !parent_ok {
                    return Err(crate::error::SentinelError::Security(format!(
                        "refusing untrusted --audit-path '{}' as root (must be absolute non-symlink inside root-owned non-writable ancestors)",
                        crate::security::sanitize_terminal(&audit.to_string_lossy())
                    )));
                }
            }
            self.audit_log = audit.to_path_buf();
        }
        Ok(self)
    }
}

/// Return the effective user ID of the current process.
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` is always safe to call and has no preconditions.
    unsafe { libc::geteuid() }
}

/// Detect whether Linux kernel FIPS 140-3 mode is active, failing closed if the kernel
/// marker exists but cannot be read or contains an unexpected value.
pub fn is_fips_enabled_checked() -> crate::error::Result<bool> {
    is_fips_enabled_from_path_checked(Path::new("/proc/sys/crypto/fips_enabled"))
}

/// Read FIPS status from an explicit path, failing closed on read errors other than `NotFound`
/// or malformed content (testable without touching `/proc`).
pub fn is_fips_enabled_from_path_checked(path: &Path) -> crate::error::Result<bool> {
    match fs::read_to_string(path) {
        Ok(raw) => match raw.trim() {
            "1" => Ok(true),
            "0" => Ok(false),
            other => Err(crate::error::SentinelError::FipsUnavailable(format!(
                "unexpected kernel FIPS marker value in {}: {:?}",
                path.display(),
                other
            ))),
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(crate::error::SentinelError::FipsUnavailable(format!(
            "cannot read kernel FIPS marker {} (failing closed): {e}",
            path.display()
        ))),
    }
}

/// Detect whether Linux kernel FIPS 140-3 mode is active.
pub fn is_fips_enabled() -> bool {
    is_fips_enabled_checked().unwrap_or(true)
}

/// Read FIPS status from an explicit path (testable without touching `/proc`).
pub fn is_fips_enabled_from_path(path: &Path) -> bool {
    is_fips_enabled_from_path_checked(path).unwrap_or(true)
}

/// Detect platform metadata from the live host (`/etc/os-release` and `/proc`).
pub fn detect_platform() -> PlatformInfo {
    let os_release = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let fips = is_fips_enabled();
    parse_platform(&os_release, fips)
}

/// Parse `/etc/os-release` key-value lines into a map (unquoting values).
pub fn parse_os_release(content: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim().to_string();
            let val = v.trim().trim_matches('"').trim_matches('\'').to_string();
            map.insert(key, val);
        }
    }
    map
}

/// Build a [`PlatformInfo`] from `/etc/os-release` content and FIPS state.
pub fn parse_platform(os_release_content: &str, fips_enabled: bool) -> PlatformInfo {
    let fields = parse_os_release(os_release_content);
    let id = fields
        .get("ID")
        .cloned()
        .unwrap_or_else(|| "unknown".to_string())
        .to_ascii_lowercase();
    let id_like = fields
        .get("ID_LIKE")
        .cloned()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let version_id = fields
        .get("VERSION_ID")
        .cloned()
        .unwrap_or_else(|| "unknown".to_string());
    let pretty_name = fields
        .get("PRETTY_NAME")
        .cloned()
        .unwrap_or_else(|| format!("{id} {version_id}"));

    let family = classify_family(&id, &id_like);
    let support_tier = classify_tier(&id, &version_id);
    let sssd_local_mode = classify_sssd_local_mode(&id, &version_id, family);

    let (trust_anchor_dir, trust_refresh_cmd, package_manager) = match family {
        DistroFamily::Rhel => (
            "/etc/pki/ca-trust/source/anchors".to_string(),
            vec!["update-ca-trust".to_string()],
            "dnf".to_string(),
        ),
        DistroFamily::Debian => (
            "/usr/local/share/ca-certificates/sentinel".to_string(),
            vec!["update-ca-certificates".to_string()],
            "apt-get".to_string(),
        ),
        DistroFamily::Other => (
            "/etc/pki/ca-trust/source/anchors".to_string(),
            vec!["update-ca-trust".to_string()],
            "unknown".to_string(),
        ),
    };

    PlatformInfo {
        id,
        version_id,
        pretty_name,
        family,
        support_tier,
        fips_enabled,
        sssd_local_mode,
        trust_anchor_dir,
        trust_refresh_cmd,
        package_manager,
    }
}

fn classify_family(id: &str, id_like: &str) -> DistroFamily {
    match id {
        "rhel" | "rocky" | "almalinux" | "centos" | "fedora" | "ol" => DistroFamily::Rhel,
        "ubuntu" | "debian" => DistroFamily::Debian,
        _ => {
            if id_like
                .split_whitespace()
                .any(|t| matches!(t, "rhel" | "fedora" | "centos"))
            {
                DistroFamily::Rhel
            } else if id_like
                .split_whitespace()
                .any(|t| matches!(t, "debian" | "ubuntu"))
            {
                DistroFamily::Debian
            } else {
                DistroFamily::Other
            }
        }
    }
}

fn parse_major_minor(version_id: &str) -> (u32, u32) {
    let mut parts = version_id.split('.');
    let major = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    let minor = parts
        .next()
        .and_then(|p| p.parse::<u32>().ok())
        .unwrap_or(0);
    (major, minor)
}

fn classify_tier(id: &str, version_id: &str) -> SupportTier {
    let (major, _) = parse_major_minor(version_id);
    match id {
        "rhel" | "rocky" | "almalinux" | "centos" if major >= 9 => SupportTier::Tier1,
        "fedora" if major >= 40 => SupportTier::Tier1,
        "ubuntu" if major >= 22 => SupportTier::Tier1,
        "debian" if major >= 12 => SupportTier::Tier1,
        _ => SupportTier::Unsupported,
    }
}

fn classify_sssd_local_mode(id: &str, version_id: &str, family: DistroFamily) -> SssdLocalMode {
    let (major, minor) = parse_major_minor(version_id);
    match id {
        "fedora" if major >= 41 => SssdLocalMode::ShadowutilsProxy,
        "rhel" | "rocky" | "almalinux" | "centos" if major >= 10 || (major == 9 && minor >= 4) => {
            SssdLocalMode::ShadowutilsProxy
        }
        "ubuntu" if major >= 26 => SssdLocalMode::ShadowutilsProxy,
        "debian" if major >= 13 => SssdLocalMode::ShadowutilsProxy,
        _ if family == DistroFamily::Rhel && major >= 10 => SssdLocalMode::ShadowutilsProxy,
        _ => SssdLocalMode::ImplicitFiles,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_rhel9_tier1_and_shadowutils() {
        let os = "ID=\"rocky\"\nVERSION_ID=\"9.5\"\nPRETTY_NAME=\"Rocky Linux 9.5\"\nID_LIKE=\"rhel centos fedora\"\n";
        let info = parse_platform(os, true);
        assert_eq!(info.family, DistroFamily::Rhel);
        assert_eq!(info.support_tier, SupportTier::Tier1);
        assert_eq!(info.sssd_local_mode, SssdLocalMode::ShadowutilsProxy);
        assert!(info.fips_enabled);
        assert_eq!(info.package_manager, "dnf");
    }

    #[test]
    fn detects_ubuntu2404_tier1_and_implicit_files() {
        let os =
            "ID=ubuntu\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID_LIKE=debian\n";
        let info = parse_platform(os, false);
        assert_eq!(info.family, DistroFamily::Debian);
        assert_eq!(info.support_tier, SupportTier::Tier1);
        assert_eq!(info.sssd_local_mode, SssdLocalMode::ImplicitFiles);
        assert!(!info.fips_enabled);
        assert_eq!(info.package_manager, "apt-get");
    }

    #[test]
    fn detects_fedora_tier1_shadowutils() {
        let os = "ID=fedora\nVERSION_ID=45\nPRETTY_NAME=\"Fedora Linux 45\"\n";
        let info = parse_platform(os, false);
        assert_eq!(info.family, DistroFamily::Rhel);
        assert_eq!(info.support_tier, SupportTier::Tier1);
        assert_eq!(info.sssd_local_mode, SssdLocalMode::ShadowutilsProxy);
    }

    #[test]
    fn marks_arch_as_unsupported_in_phase0() {
        let os = "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n";
        let info = parse_platform(os, false);
        assert_eq!(info.support_tier, SupportTier::Unsupported);
    }

    #[test]
    fn root_layout_ignores_untrusted_env_overrides() {
        let tmp = crate::security::PrivateTempDir::new("sentinel-root-env-test").unwrap();
        let attacker_pki = tmp.path().join("pki");
        let attacker_audit = tmp.path().join("audit.jsonl");
        std::fs::create_dir_all(&attacker_pki).unwrap();

        // As euid=0, user-owned or world-writable temp paths MUST be ignored (AxL P0 #7).
        let root_layout = PathLayout::resolve_for_euid(
            0,
            Some(attacker_pki.clone()),
            Some(attacker_audit.clone()),
        );
        assert_eq!(
            root_layout.pki_dir,
            PathBuf::from("/usr/share/sentinel/pki")
        );
        assert_eq!(
            root_layout.audit_log,
            PathBuf::from("/var/log/sentinel/security_audit.jsonl")
        );

        // Relative paths are also ignored as root.
        let rel_layout = PathLayout::resolve_for_euid(
            0,
            Some(PathBuf::from("./pki")),
            Some(PathBuf::from("./audit.jsonl")),
        );
        assert_eq!(rel_layout.pki_dir, PathBuf::from("/usr/share/sentinel/pki"));

        // Non-root callers retain env override flexibility for isolated tests/dev.
        let user_layout = PathLayout::resolve_for_euid(
            1000,
            Some(attacker_pki.clone()),
            Some(attacker_audit.clone()),
        );
        assert_eq!(user_layout.pki_dir, attacker_pki);
        assert_eq!(user_layout.audit_log, attacker_audit);

        // CLI --pki-dir / --audit-path overrides as euid=0 MUST ALSO be refused (AxL residual #4)!
        assert!(
            PathLayout::resolve_for_euid(0, None, None)
                .apply_cli_overrides_for_euid(0, Some(&attacker_pki), None)
                .is_err()
        );
        assert!(
            PathLayout::resolve_for_euid(0, None, None)
                .apply_cli_overrides_for_euid(0, None, Some(&attacker_audit))
                .is_err()
        );
        assert!(
            PathLayout::resolve_for_euid(0, None, None)
                .apply_cli_overrides_for_euid(0, Some(Path::new("./pki")), None)
                .is_err()
        );
    }
}
