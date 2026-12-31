//! Root-anchored DoD PKI trust lifecycle (`sentinel trust`).
//!
//! Design invariants:
//! - Never hardcodes intermediate CA SHA-256 allowlists in Rust source code.
//! - Anchors trust on root certificates declared in `pki/dod/manifest.json` (or custom
//!   imported profiles), validating `schema_version == 1`, rejecting manifest path
//!   traversal, verifying `BasicConstraints(CA:TRUE)`, UTC validity window, and
//!   FAIL-CLOSED cryptographic signature chains via isolated `/usr/bin/openssl verify
//!   -no-CAfile -no-CApath -no-CAstore -CAfile <roots>`.
//! - Supports cross-signed intermediate graphs (multi-issuer BFS closure).
//! - Survives single-root expiration: when an older root expires (e.g., DoD Root CA 3 in 2029),
//!   valid roots continue installing while expired roots are skipped with explicit warnings.
//! - Handles official `DoD_Root_CA_4.crt` (trailing ASN.1 NULL in `ecdsa-with-SHA256`) cleanly
//!   via `x509-parser`.
//! - Uses owned drop-in paths (`sentinel-dod-roots.pem` on RHEL/Fedora,
//!   `/usr/local/share/ca-certificates/sentinel/*.crt` on Debian/Ubuntu) with full rollback
//!   on partial install failure and zero `$PATH` resolution on privileged tools.

use crate::audit::{AuditPhase, AuditSink, format_unix_rfc3339};
use crate::error::{Result, SentinelError};
use crate::fips::sha256_hex;
use crate::platform::{DistroFamily, PlatformInfo, current_euid};
use crate::security::{
    PrivateTempDir, constant_time_eq, ensure_not_symlink, read_regular_file_fd_bounded,
    resolve_system_binary, sanitize_terminal, sanitized_system_command,
    verify_root_owned_dir_and_ancestors, write_file_atomic,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use x509_parser::pem::Pem;
use x509_parser::prelude::*;
use x509_parser::revocation_list::CertificateRevocationList;

const MAX_CERT_FILE_BYTES: u64 = 5 * 1024 * 1024;
const MAX_CRL_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_AGGREGATE_CRL_BYTES: usize = 128 * 1024 * 1024;
const MAX_CRL_FILES: usize = 128;
const MAX_CRL_BLOCKS: usize = 256;
const MAX_PKCS7_OUTPUT_BYTES: u64 = 10 * 1024 * 1024;
const DEFAULT_WARN_DAYS: i64 = 180;
const SUPPORTED_MANIFEST_SCHEMA: u32 = 1;
const SENTINEL_SSSD_CA_DB_MARKER: &str = "# Managed by Sentinel (sentinel trust install)";
const SENTINEL_TRUST_ANCHOR_MARKER: &str = "# Managed by Sentinel (sentinel trust install)";

/// Compile-time pinned DER SHA-256 digests of the official DISA DoD Root CAs (`pki/dod/manifest.json`).
/// Prevents an attacker from forging a self-consistent root certificate + manifest pair for the `dod`
/// profile (AxL P0 #7). Intermediates continue to chain dynamically from these pinned roots.
pub const PINNED_DOD_ROOT_SHA256: &[(&str, &str)] = &[
    (
        "DoD Root CA 3",
        "b107b33f453e5510f68e513110c6f6944bacc263df0137f821c1b3c2f8f863d2",
    ),
    (
        "DoD Root CA 4",
        "559a5189452b13f8233f0022363c06f26e3c517c1d4b77445035959df3244f74",
    ),
    (
        "DoD Root CA 5",
        "1f4ede9dc2a241f6521bf518424acd49ebe84420e69daf5bac57af1f8ee294a9",
    ),
    (
        "DoD Root CA 6",
        "2a5e41aca93df7cc496d2369b7a0a037045d502f1abaaf76975fc07c6660cf93",
    ),
];

fn is_dod_profile(profile_dir: &Path, manifest: &PkiManifest) -> bool {
    manifest.profile.eq_ignore_ascii_case("dod-nipr")
        || manifest.profile.eq_ignore_ascii_case("dod")
        || profile_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.eq_ignore_ascii_case("dod"))
            .unwrap_or(false)
}

fn is_pinned_dod_root_hash(der_sha256_hex: &str) -> bool {
    let lower = der_sha256_hex.to_ascii_lowercase();
    PINNED_DOD_ROOT_SHA256
        .iter()
        .any(|(_, pinned)| constant_time_eq(lower.as_bytes(), pinned.as_bytes()))
}

/// Filter DoD intermediates for SSSD smart-card logon (`sssd_auth_ca_db.pem`) strictly by
/// parsed X.509 Subject Common Name (NEVER filename!), requiring `DOD ID CA` and rejecting
/// Email, Software, and DERILITY CA families (AxL residual #2).
pub fn is_dod_auth_intermediate(cert: &ValidatedCaCert) -> bool {
    let cn_up = cert.cn.to_ascii_uppercase();
    if cn_up.contains("EMAIL") || cn_up.contains("SW CA") || cn_up.contains("DERILITY") {
        return false;
    }
    cn_up.starts_with("DOD ID CA-") || cn_up.contains("DOD ID CA ")
}

/// Machine-readable metadata for a packaged PKI bundle (`pki/dod/manifest.json`).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PkiManifest {
    pub schema_version: u32,
    pub package: String,
    pub profile: String,
    pub bundle_version: String,
    pub validation_policy: String,
    pub roots: Vec<ManifestRootEntry>,
    pub intermediates_dir: String,
}

/// Pinned root anchor entry in `manifest.json`.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ManifestRootEntry {
    pub file: String,
    pub cn: String,
    pub not_after_utc: String,
    pub der_sha256: String,
}

/// Parsed and validated X.509 CA certificate.
#[derive(Debug, Clone)]
pub struct ValidatedCaCert {
    pub filename: String,
    pub cn: String,
    pub subject: String,
    pub issuer: String,
    pub der_sha256: String,
    pub is_self_signed: bool,
    pub not_before_unix: i64,
    pub not_after_unix: i64,
    pub canonical_pem: String,
}

/// Lifecycle status of a single CA certificate.
#[derive(Debug, Clone, Serialize)]
pub struct CaCertStatus {
    pub filename: String,
    pub cn: String,
    pub is_root: bool,
    pub der_sha256: String,
    pub not_after_utc: String,
    pub status: String,
}

/// Summary report returned by `inspect_pki_bundle()`.
#[derive(Debug, Clone, Serialize)]
pub struct TrustBundleReport {
    pub pki_profile_dir: String,
    pub bundle_version: String,
    pub profile: String,
    pub total_roots: usize,
    pub valid_roots: usize,
    pub total_intermediates: usize,
    pub valid_intermediates: usize,
    pub expiring_soon: Vec<CaCertStatus>,
    pub expired: Vec<CaCertStatus>,
    pub rejected: Vec<String>,
    pub system_trust_installed: bool,
    pub sssd_ca_db_installed: bool,
}

/// Result of `install_system_trust`, `rollback_system_trust`, or `import_pkcs7_bundle`.
#[derive(Debug, Clone, Serialize)]
pub struct TrustActionResult {
    pub ok: bool,
    pub dry_run: bool,
    pub action: String,
    pub roots_processed: usize,
    pub intermediates_processed: usize,
    pub target_paths: Vec<String>,
    pub warnings: Vec<String>,
    pub message: String,
}

fn validate_relative_manifest_subpath(rel: &str, label: &str) -> Result<PathBuf> {
    if rel.is_empty() {
        return Err(SentinelError::Security(format!(
            "PKI manifest {label} is empty"
        )));
    }
    let p = Path::new(rel);
    for comp in p.components() {
        match comp {
            Component::Normal(_) => {}
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) | Component::ParentDir => {
                return Err(SentinelError::Security(format!(
                    "PKI manifest {label} contains forbidden path traversal or absolute path: {}",
                    sanitize_terminal(rel)
                )));
            }
        }
    }
    Ok(p.to_path_buf())
}

/// Load and validate `manifest.json` from `<pki_dir>/<profile>/manifest.json`.
pub fn load_pki_manifest(profile_dir: &Path) -> Result<PkiManifest> {
    ensure_not_symlink(profile_dir)?;
    let manifest_path = profile_dir.join("manifest.json");
    let raw = read_regular_file_fd_bounded(&manifest_path, MAX_CERT_FILE_BYTES)?;
    let manifest: PkiManifest = serde_json::from_slice(&raw).map_err(|e| {
        SentinelError::InvalidInput(format!(
            "failed to parse PKI manifest {}: {e}",
            manifest_path.display()
        ))
    })?;
    if manifest.schema_version != SUPPORTED_MANIFEST_SCHEMA {
        return Err(SentinelError::InvalidInput(format!(
            "unsupported PKI manifest schema_version {} (expected {SUPPORTED_MANIFEST_SCHEMA})",
            manifest.schema_version
        )));
    }
    validate_relative_manifest_subpath(&manifest.intermediates_dir, "intermediates_dir")?;
    for root in &manifest.roots {
        validate_relative_manifest_subpath(&root.file, "root file")?;
    }
    Ok(manifest)
}

/// Extract sanitized Common Name (`CN`) from an `X509Name`, falling back to full DN string.
fn extract_cn(name: &X509Name<'_>) -> String {
    let raw = name
        .iter_common_name()
        .next()
        .and_then(|attr| attr.as_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| name.to_string());
    sanitize_terminal(&raw)
}

/// Encode DER bytes into canonical 64-column PEM with LF line endings.
pub fn der_to_canonical_pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::with_capacity(der.len().div_ceil(3) * 4);
    let mut chunks = der.chunks_exact(3);
    for chunk in chunks.by_ref() {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        b64.push(TABLE[(n & 0x3F) as usize] as char);
    }
    let rem = chunks.remainder();
    if rem.len() == 1 {
        let n = (rem[0] as u32) << 16;
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push('=');
        b64.push('=');
    } else if rem.len() == 2 {
        let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        b64.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        b64.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        b64.push('=');
    }

    let mut out = String::with_capacity(b64.len() + 128);
    out.push_str("-----BEGIN CERTIFICATE-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            out.push_str(line);
            out.push('\n');
        }
    }
    out.push_str("-----END CERTIFICATE-----\n");
    out
}

/// Parse PEM or DER certificate bytes into one or more validated CA records.
pub fn parse_ca_certs_from_bytes(
    filename: &str,
    data: &[u8],
    require_self_signed: bool,
) -> Result<Vec<ValidatedCaCert>> {
    let clean_filename = sanitize_terminal(filename);
    let mut ders: Vec<Vec<u8>> = Vec::new();
    for pem_res in Pem::iter_from_buffer(data) {
        let pem = pem_res.map_err(|e| {
            SentinelError::InvalidInput(format!("malformed PEM in {clean_filename}: {e}"))
        })?;
        if pem.label == "CERTIFICATE" || pem.label == "X509 CERTIFICATE" {
            ders.push(pem.contents);
        }
    }
    if ders.is_empty() && !data.is_empty() && data[0] == 0x30 {
        ders.push(data.to_vec());
    }
    if ders.is_empty() {
        return Err(SentinelError::InvalidInput(format!(
            "no X.509 certificate blocks found in {clean_filename}"
        )));
    }

    let mut out = Vec::with_capacity(ders.len());
    for der in ders {
        let (_, cert) = X509Certificate::from_der(&der).map_err(|e| {
            SentinelError::InvalidInput(format!("invalid X.509 DER in {clean_filename}: {e}"))
        })?;

        let is_ca = cert
            .basic_constraints()
            .ok()
            .flatten()
            .map(|ext| ext.value.ca)
            .unwrap_or(false);
        if !is_ca {
            return Err(SentinelError::Security(format!(
                "certificate in {clean_filename} lacks BasicConstraints(CA:TRUE)"
            )));
        }

        // Fail-closed KeyUsage(keyCertSign) enforcement (RFC 5280 §4.2.1.3, Codex Low #4 + AxL P1):
        // reject malformed/duplicate KeyUsage extensions, absent KeyUsage on CAs, and CAs without keyCertSign.
        match cert.key_usage() {
            Ok(Some(ku)) if ku.value.key_cert_sign() => {}
            Ok(Some(_)) => {
                return Err(SentinelError::Security(format!(
                    "CA certificate in {clean_filename} lacks KeyUsage(keyCertSign)"
                )));
            }
            Ok(None) => {
                return Err(SentinelError::Security(format!(
                    "CA certificate in {clean_filename} is missing required KeyUsage(keyCertSign) extension"
                )));
            }
            Err(e) => {
                return Err(SentinelError::Security(format!(
                    "CA certificate in {clean_filename} has malformed or duplicate KeyUsage extension: {e}"
                )));
            }
        }

        let is_self_signed = cert.subject() == cert.issuer();
        if require_self_signed && !is_self_signed {
            return Err(SentinelError::Security(format!(
                "root certificate in {clean_filename} is not self-signed"
            )));
        }

        let der_sha256 = sha256_hex(&der)?;
        let cn = extract_cn(cert.subject());
        let not_before_unix = cert.validity().not_before.timestamp();
        let not_after_unix = cert.validity().not_after.timestamp();

        out.push(ValidatedCaCert {
            filename: clean_filename.clone(),
            cn,
            subject: sanitize_terminal(&cert.subject().to_string()),
            issuer: sanitize_terminal(&cert.issuer().to_string()),
            der_sha256,
            is_self_signed,
            not_before_unix,
            not_after_unix,
            canonical_pem: der_to_canonical_pem(&der),
        });
    }

    Ok(out)
}

fn now_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn resolve_openssl_bin() -> Result<PathBuf> {
    resolve_system_binary(&["/usr/bin/openssl", "/bin/openssl"])
}

/// Inspect a PKI profile directory (`<pki_dir>/dod`) and verify all roots and intermediates.
pub fn inspect_pki_bundle(
    profile_dir: &Path,
    platform: &PlatformInfo,
    sssd_ca_db_path: &Path,
    warn_days: i64,
) -> Result<(
    TrustBundleReport,
    Vec<ValidatedCaCert>,
    Vec<ValidatedCaCert>,
)> {
    let manifest = load_pki_manifest(profile_dir)?;
    let now = now_unix_secs();
    let warn_horizon = now + warn_days.max(0) * 86_400;

    let mut valid_roots = Vec::new();
    let mut valid_intermediates = Vec::new();
    let mut expiring_soon = Vec::new();
    let mut expired = Vec::new();
    let mut rejected = Vec::new();

    let mut trusted_root_subjects: HashSet<String> = HashSet::new();

    // 1. Validate pinned roots from manifest (survives individual root expiration).
    for root_entry in &manifest.roots {
        let rel_root = match validate_relative_manifest_subpath(&root_entry.file, "root file") {
            Ok(p) => p,
            Err(e) => {
                rejected.push(format!("{}: {e}", sanitize_terminal(&root_entry.file)));
                continue;
            }
        };
        let root_path = profile_dir.join(&rel_root);
        let raw = match read_regular_file_fd_bounded(&root_path, MAX_CERT_FILE_BYTES) {
            Ok(b) => b,
            Err(e) => {
                rejected.push(format!("{}: {e}", sanitize_terminal(&root_entry.file)));
                continue;
            }
        };
        let certs = match parse_ca_certs_from_bytes(&root_entry.file, &raw, true) {
            Ok(c) => c,
            Err(e) => {
                rejected.push(format!("{}: {e}", sanitize_terminal(&root_entry.file)));
                continue;
            }
        };
        if certs.len() != 1 {
            rejected.push(format!(
                "{}: expected single root cert, found {}",
                sanitize_terminal(&root_entry.file),
                certs.len()
            ));
            continue;
        }
        let cert = certs.into_iter().next().unwrap();
        let expected_hex = root_entry.der_sha256.to_ascii_lowercase();
        if !constant_time_eq(cert.der_sha256.as_bytes(), expected_hex.as_bytes()) {
            rejected.push(format!(
                "{}: DER SHA-256 mismatch (expected {}, got {})",
                cert.filename,
                sanitize_terminal(&expected_hex),
                cert.der_sha256
            ));
            continue;
        }
        if is_dod_profile(profile_dir, &manifest) && !is_pinned_dod_root_hash(&cert.der_sha256) {
            rejected.push(format!(
                "{}: root DER SHA-256 {} is NOT in Sentinel's compile-time pinned DoD Root CA set",
                cert.filename, cert.der_sha256
            ));
            continue;
        }

        let na_str = format_unix_rfc3339(cert.not_after_unix.max(0) as u64);
        if cert.not_after_unix <= now {
            expired.push(CaCertStatus {
                filename: cert.filename,
                cn: cert.cn,
                is_root: true,
                der_sha256: cert.der_sha256,
                not_after_utc: na_str,
                status: "expired".to_string(),
            });
            continue;
        }
        if cert.not_before_unix > now {
            rejected.push(format!("{}: root not yet valid", cert.filename));
            continue;
        }
        if cert.not_after_unix <= warn_horizon {
            expiring_soon.push(CaCertStatus {
                filename: cert.filename.clone(),
                cn: cert.cn.clone(),
                is_root: true,
                der_sha256: cert.der_sha256.clone(),
                not_after_utc: na_str,
                status: "expiring_soon".to_string(),
            });
        }
        trusted_root_subjects.insert(cert.subject.clone());
        valid_roots.push(cert);
    }

    // 2. Dynamically validate intermediates (no hardcoded intermediate allowlist).
    let inter_rel =
        validate_relative_manifest_subpath(&manifest.intermediates_dir, "intermediates_dir")?;
    let inter_dir = profile_dir.join(&inter_rel);
    let mut total_intermediates = 0usize;
    let mut candidate_intermediates = Vec::new();
    if let Ok(meta) = fs::symlink_metadata(&inter_dir) {
        if meta.file_type().is_symlink() {
            return Err(SentinelError::Security(format!(
                "refusing symlinked intermediates directory: {}",
                inter_dir.display()
            )));
        }
        if meta.file_type().is_dir() {
            let mut entries: Vec<PathBuf> = fs::read_dir(&inter_dir)?
                .filter_map(|e| e.ok().map(|de| de.path()))
                .filter(|p| {
                    p.extension()
                        .and_then(|e| e.to_str())
                        .map(|ext| matches!(ext, "crt" | "pem"))
                        .unwrap_or(false)
                })
                .collect();
            entries.sort();

            for path in entries {
                let fname = sanitize_terminal(
                    path.file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("unknown"),
                );
                let raw = match read_regular_file_fd_bounded(&path, MAX_CERT_FILE_BYTES) {
                    Ok(b) => b,
                    Err(e) => {
                        total_intermediates += 1;
                        rejected.push(format!("{fname}: {e}"));
                        continue;
                    }
                };
                let certs = match parse_ca_certs_from_bytes(&fname, &raw, false) {
                    Ok(c) => c,
                    Err(e) => {
                        total_intermediates += 1;
                        rejected.push(format!("{fname}: {e}"));
                        continue;
                    }
                };
                for cert in certs {
                    total_intermediates += 1;
                    let na_str = format_unix_rfc3339(cert.not_after_unix.max(0) as u64);
                    if cert.not_after_unix <= now {
                        expired.push(CaCertStatus {
                            filename: cert.filename,
                            cn: cert.cn,
                            is_root: false,
                            der_sha256: cert.der_sha256,
                            not_after_utc: na_str,
                            status: "expired".to_string(),
                        });
                        continue;
                    }
                    if cert.not_before_unix > now {
                        rejected.push(format!("{fname}: intermediate not yet valid"));
                        continue;
                    }
                    if cert.not_after_unix <= warn_horizon {
                        expiring_soon.push(CaCertStatus {
                            filename: cert.filename.clone(),
                            cn: cert.cn.clone(),
                            is_root: false,
                            der_sha256: cert.der_sha256.clone(),
                            not_after_utc: na_str,
                            status: "expiring_soon".to_string(),
                        });
                    }
                    candidate_intermediates.push(cert);
                }
            }
        }
    }

    // 3. Fail-closed cryptographic verification of intermediates strictly against pinned roots.
    let verified_inters = filter_intermediates_anchored_on_roots(
        &valid_roots,
        &trusted_root_subjects,
        candidate_intermediates,
        &mut rejected,
    )?;
    valid_intermediates.extend(verified_inters);

    let system_trust_installed = is_sentinel_system_trust_present(platform);
    let sssd_ca_db_installed = fs::symlink_metadata(sssd_ca_db_path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false);

    let report = TrustBundleReport {
        pki_profile_dir: sanitize_terminal(&profile_dir.to_string_lossy()),
        bundle_version: sanitize_terminal(&manifest.bundle_version),
        profile: sanitize_terminal(&manifest.profile),
        total_roots: manifest.roots.len(),
        valid_roots: valid_roots.len(),
        total_intermediates,
        valid_intermediates: valid_intermediates.len(),
        expiring_soon,
        expired,
        rejected,
        system_trust_installed,
        sssd_ca_db_installed,
    };

    Ok((report, valid_roots, valid_intermediates))
}

/// Cryptographically verify every candidate intermediate strictly against `roots` using
/// isolated `/usr/bin/openssl verify -no-CAfile -no-CApath -no-CAstore -CAfile <roots>`.
/// Fails CLOSED (returns `Err`) if OpenSSL or private staging is unavailable.
fn filter_intermediates_anchored_on_roots(
    roots: &[ValidatedCaCert],
    trusted_root_subjects: &HashSet<String>,
    candidates: Vec<ValidatedCaCert>,
    rejected: &mut Vec<String>,
) -> Result<Vec<ValidatedCaCert>> {
    if roots.is_empty() || candidates.is_empty() {
        return Ok(Vec::new());
    }

    // Build subject -> Vec<issuer> map so cross-signed CAs with multiple issuers work cleanly.
    let mut inter_subjects: HashMap<String, Vec<String>> = HashMap::new();
    for c in &candidates {
        inter_subjects
            .entry(c.subject.clone())
            .or_default()
            .push(c.issuer.clone());
    }

    let mut structurally_anchored = Vec::new();
    for c in candidates {
        if chains_to_trusted_root(&c.issuer, trusted_root_subjects, &inter_subjects) {
            structurally_anchored.push(c);
        } else {
            rejected.push(format!(
                "{}: issuer '{}' does not chain to any trusted root anchor",
                c.filename, c.issuer
            ));
        }
    }

    if structurally_anchored.is_empty() {
        return Ok(Vec::new());
    }

    let openssl_bin = resolve_openssl_bin().map_err(|e| {
        SentinelError::Security(format!(
            "cannot cryptographically verify DoD intermediate CA chains (/usr/bin/openssl unavailable): {e}"
        ))
    })?;

    let tmp_guard = PrivateTempDir::new("sentinel-trust-verify").map_err(|e| {
        SentinelError::Security(format!(
            "failed to create private staging directory for OpenSSL chain verification: {e}"
        ))
    })?;
    let tmp_dir = tmp_guard.path();
    let roots_pem_path = tmp_dir.join("roots.pem");
    let roots_bundle: String = roots.iter().map(|r| r.canonical_pem.as_str()).collect();
    write_file_atomic(&roots_pem_path, roots_bundle.as_bytes(), 0o600)?;

    let untrusted_bundle: String = structurally_anchored
        .iter()
        .map(|c| c.canonical_pem.as_str())
        .collect();
    let untrusted_path = tmp_dir.join("intermediates.pem");
    write_file_atomic(&untrusted_path, untrusted_bundle.as_bytes(), 0o600)?;

    let mut verified = Vec::with_capacity(structurally_anchored.len());
    for cert in structurally_anchored {
        let cert_path = tmp_dir.join("candidate.pem");
        write_file_atomic(&cert_path, cert.canonical_pem.as_bytes(), 0o600)?;

        let out = sanitized_system_command(&openssl_bin)
            .args([
                "verify",
                "-no-CAfile",
                "-no-CApath",
                "-no-CAstore",
                "-CAfile",
            ])
            .arg(&roots_pem_path)
            .arg("-untrusted")
            .arg(&untrusted_path)
            .arg(&cert_path)
            .output()
            .map_err(|e| {
                SentinelError::Security(format!(
                    "failed to execute isolated openssl verify for {}: {e}",
                    cert.filename
                ))
            })?;

        if out.status.success() {
            verified.push(cert);
        } else {
            let err_txt = sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim());
            rejected.push(format!(
                "{}: cryptographic chain verification failed ({})",
                cert.filename, err_txt
            ));
        }
    }

    drop(tmp_guard);
    Ok(verified)
}

fn verify_self_signed_root_signature(root: &ValidatedCaCert) -> Result<bool> {
    let openssl_bin = resolve_openssl_bin().map_err(|e| {
        SentinelError::Security(format!(
            "cannot verify root self-signature (/usr/bin/openssl unavailable): {e}"
        ))
    })?;
    let tmp = PrivateTempDir::new("sentinel-root-verify")?;
    let path = tmp.path().join("root.pem");
    write_file_atomic(&path, root.canonical_pem.as_bytes(), 0o600)?;
    let out = sanitized_system_command(&openssl_bin)
        .args([
            "verify",
            "-no-CAfile",
            "-no-CApath",
            "-no-CAstore",
            "-CAfile",
        ])
        .arg(&path)
        .arg(&path)
        .output()?;
    Ok(out.status.success())
}

fn chains_to_trusted_root(
    start_issuer: &str,
    trusted_roots: &HashSet<String>,
    inter_map: &HashMap<String, Vec<String>>,
) -> bool {
    let mut visited: HashSet<&str> = HashSet::new();
    let mut queue: VecDeque<(&str, usize)> = VecDeque::new();
    queue.push_back((start_issuer, 0));

    while let Some((current, depth)) = queue.pop_front() {
        if trusted_roots.contains(current) {
            return true;
        }
        if depth >= 8 || !visited.insert(current) {
            continue;
        }
        if let Some(issuers) = inter_map.get(current) {
            for next in issuers {
                if next != current && !visited.contains(next.as_str()) {
                    queue.push_back((next.as_str(), depth + 1));
                }
            }
        }
    }
    false
}

fn debian_crt_filename(root_filename: &str) -> Result<String> {
    let base = Path::new(root_filename)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| SentinelError::InvalidInput("invalid root filename".into()))?;
    let stem = base
        .strip_suffix(".crt")
        .or_else(|| base.strip_suffix(".pem"))
        .unwrap_or(base);
    let safe = sanitize_cert_filename(stem);
    Ok(format!("{safe}.crt"))
}

/// Check if Sentinel's owned system trust anchor drop-in is installed on the host.
pub fn is_sentinel_system_trust_present(platform: &PlatformInfo) -> bool {
    match platform.family {
        DistroFamily::Rhel | DistroFamily::Other => fs::symlink_metadata(
            Path::new(&platform.trust_anchor_dir).join("sentinel-dod-roots.pem"),
        )
        .map(|m| m.file_type().is_file())
        .unwrap_or(false),
        DistroFamily::Debian => {
            let dir = Path::new(&platform.trust_anchor_dir);
            let Ok(meta) = fs::symlink_metadata(dir) else {
                return false;
            };
            if !meta.file_type().is_dir() {
                return false;
            }
            fs::read_dir(dir)
                .map(|rd| {
                    rd.filter_map(|e| e.ok()).any(|de| {
                        let p = de.path();
                        p.extension().and_then(|s| s.to_str()) == Some("crt")
                            && fs::symlink_metadata(&p)
                                .map(|m| m.file_type().is_file())
                                .unwrap_or(false)
                    })
                })
                .unwrap_or(false)
        }
    }
}

/// Install validated DoD Root CAs into the OS trust store (and optionally full chain to SSSD CA DB),
/// with automatic rollback of anchor files if SSSD write or trust-store refresh fails.
pub fn install_system_trust(
    profile_dir: &Path,
    platform: &PlatformInfo,
    sssd_ca_db_path: Option<&Path>,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<TrustActionResult> {
    let (report, roots, intermediates) = inspect_pki_bundle(
        profile_dir,
        platform,
        sssd_ca_db_path.unwrap_or_else(|| Path::new("/etc/sssd/pki/sssd_auth_ca_db.pem")),
        DEFAULT_WARN_DAYS,
    )?;

    if !report.rejected.is_empty() {
        let msg = format!(
            "refusing system trust install: {} certificate(s) failed validation",
            report.rejected.len()
        );
        let _ = audit.record(
            "trust.install",
            AuditPhase::Denied,
            &platform.trust_anchor_dir,
            &msg,
        );
        return Err(SentinelError::Security(msg));
    }

    if roots.is_empty() {
        let msg = "refusing system trust install: zero valid unexpired DoD root CAs available";
        let _ = audit.record(
            "trust.install",
            AuditPhase::Denied,
            &platform.trust_anchor_dir,
            msg,
        );
        return Err(SentinelError::Security(msg.to_string()));
    }

    let mut warnings = Vec::new();
    let is_custom_profile = !report.profile.eq_ignore_ascii_case("dod-nipr")
        && !report.profile.eq_ignore_ascii_case("dod");
    if is_custom_profile {
        let anchor_summary: Vec<String> = roots
            .iter()
            .map(|r| format!("{} (SHA256:{})", r.cn, r.der_sha256))
            .collect();
        warnings.push(format!(
            "Installing CUSTOM (non-DoD) trust anchors from profile '{}': {}",
            report.profile,
            anchor_summary.join(", ")
        ));
    }
    if !report.expired.is_empty() {
        warnings.push(format!(
            "skipped {} expired CA certificate(s)",
            report.expired.len()
        ));
    }
    if !report.expiring_soon.is_empty() {
        warnings.push(format!(
            "{} CA certificate(s) expiring within {DEFAULT_WARN_DAYS} days",
            report.expiring_soon.len()
        ));
    }

    // Scope SSSD CA DB strictly to DoD ID authentication intermediates for the DoD profile
    // (excludes DOD EMAIL CA, DOD SW CA, and DOD DERILITY CA). Fail CLOSED if zero ID
    // intermediates match when deploying `--sssd-ca-db` (never fall back to all intermediates, AxL #2).
    let sssd_intermediates: Vec<&ValidatedCaCert> = if !is_custom_profile {
        let filtered: Vec<&ValidatedCaCert> = intermediates
            .iter()
            .filter(|i| is_dod_auth_intermediate(i))
            .collect();
        if sssd_ca_db_path.is_some() && filtered.is_empty() {
            let msg = "refusing SSSD CA DB install: zero DoD ID authentication intermediates (DOD ID CA-*) found in bundle";
            audit.record_outcome_safe(
                "trust.install",
                AuditPhase::Denied,
                &platform.trust_anchor_dir,
                msg,
            );
            return Err(SentinelError::Security(msg.to_string()));
        }
        filtered
    } else {
        intermediates.iter().collect()
    };

    let mut targets = Vec::new();
    match platform.family {
        DistroFamily::Rhel | DistroFamily::Other => {
            targets.push(
                Path::new(&platform.trust_anchor_dir)
                    .join("sentinel-dod-roots.pem")
                    .to_string_lossy()
                    .to_string(),
            );
        }
        DistroFamily::Debian => {
            for r in &roots {
                let crt_name = debian_crt_filename(&r.filename)?;
                targets.push(
                    Path::new(&platform.trust_anchor_dir)
                        .join(crt_name)
                        .to_string_lossy()
                        .to_string(),
                );
            }
        }
    }
    if let Some(sssd_db) = sssd_ca_db_path {
        targets.push(sssd_db.to_string_lossy().to_string());
    }

    if dry_run {
        return Ok(TrustActionResult {
            ok: true,
            dry_run: true,
            action: "install".to_string(),
            roots_processed: roots.len(),
            intermediates_processed: if sssd_ca_db_path.is_some() {
                sssd_intermediates.len()
            } else {
                0
            },
            target_paths: targets,
            warnings,
            message: format!(
                "dry-run: would install {} valid root CA(s) into {}",
                roots.len(),
                platform.trust_anchor_dir
            ),
        });
    }

    // Snapshot prior Sentinel-owned files for automatic rollback on partial failure.
    let mut prior_files: Vec<(PathBuf, Option<Vec<u8>>)> = Vec::new();
    let dst_dir = Path::new(&platform.trust_anchor_dir);
    ensure_not_symlink(dst_dir)?;
    if current_euid() == 0 {
        if dst_dir.exists() {
            verify_root_owned_dir_and_ancestors(dst_dir, 0o022)?;
        } else if let Some(parent) = dst_dir.parent() {
            if parent.exists() {
                verify_root_owned_dir_and_ancestors(parent, 0o022)?;
            }
        }
        if let Some(sssd_db) = sssd_ca_db_path {
            if let Some(parent) = sssd_db.parent() {
                if parent.exists() {
                    verify_root_owned_dir_and_ancestors(parent, 0o022)?;
                }
            }
        }
    }

    match platform.family {
        DistroFamily::Rhel | DistroFamily::Other => {
            let dst = dst_dir.join("sentinel-dod-roots.pem");
            ensure_not_symlink(&dst)?;
            let prev = if dst.is_file() {
                Some(read_regular_file_fd_bounded(&dst, MAX_CERT_FILE_BYTES)?)
            } else {
                None
            };
            prior_files.push((dst, prev));
        }
        DistroFamily::Debian => {
            let mut desired_names: HashSet<String> = HashSet::new();
            for r in &roots {
                let crt_name = debian_crt_filename(&r.filename)?;
                let dst = dst_dir.join(&crt_name);
                ensure_not_symlink(&dst)?;
                let prev = if dst.is_file() {
                    Some(read_regular_file_fd_bounded(&dst, MAX_CERT_FILE_BYTES)?)
                } else {
                    None
                };
                prior_files.push((dst, prev));
                desired_names.insert(crt_name);
            }
            if let Ok(meta) = fs::symlink_metadata(dst_dir) {
                if meta.file_type().is_dir() {
                    for entry in fs::read_dir(dst_dir)?.flatten() {
                        let p = entry.path();
                        if let Ok(em) = fs::symlink_metadata(&p) {
                            if em.file_type().is_file()
                                && p.extension().and_then(|s| s.to_str()) == Some("crt")
                            {
                                let name = p
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or_default()
                                    .to_string();
                                if !desired_names.contains(&name) {
                                    let prev =
                                        read_regular_file_fd_bounded(&p, MAX_CERT_FILE_BYTES)?;
                                    prior_files.push((p, Some(prev)));
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(sssd_db) = sssd_ca_db_path {
        ensure_not_symlink(sssd_db)?;
        let prev = if sssd_db.is_file() {
            Some(read_regular_file_fd_bounded(sssd_db, MAX_CERT_FILE_BYTES)?)
        } else {
            None
        };
        prior_files.push((sssd_db.to_path_buf(), prev));
    }

    audit.record(
        "trust.install",
        AuditPhase::Intent,
        &platform.trust_anchor_dir,
        &format!(
            "installing {} valid DoD root(s) (sssd_ca_db={})",
            roots.len(),
            sssd_ca_db_path.is_some()
        ),
    )?;

    let install_res: Result<()> = (|| {
        match platform.family {
            DistroFamily::Rhel | DistroFamily::Other => {
                let mut combined = String::new();
                combined.push_str(SENTINEL_TRUST_ANCHOR_MARKER);
                combined.push('\n');
                for r in &roots {
                    combined.push_str(&format!("# {}\n", r.cn));
                    combined.push_str(&r.canonical_pem);
                }
                let dst = dst_dir.join("sentinel-dod-roots.pem");
                write_file_atomic(&dst, combined.as_bytes(), 0o644)?;
            }
            DistroFamily::Debian => {
                let mut written_names = HashSet::new();
                for r in &roots {
                    let crt_name = debian_crt_filename(&r.filename)?;
                    let dst = dst_dir.join(&crt_name);
                    write_file_atomic(&dst, r.canonical_pem.as_bytes(), 0o644)?;
                    written_names.insert(crt_name);
                }
                // Prune any stale expired `.crt` files left in Sentinel's Debian subdirectory.
                if let Ok(rd) = fs::read_dir(dst_dir) {
                    for entry in rd.flatten() {
                        let p = entry.path();
                        if let Ok(em) = fs::symlink_metadata(&p) {
                            if em.file_type().is_file()
                                && p.extension().and_then(|s| s.to_str()) == Some("crt")
                            {
                                let name =
                                    p.file_name().and_then(|n| n.to_str()).unwrap_or_default();
                                if !written_names.contains(name) {
                                    fs::remove_file(&p)?;
                                }
                            }
                        }
                    }
                }
            }
        }

        if let Some(sssd_db) = sssd_ca_db_path {
            let mut full_chain = String::new();
            full_chain.push_str(SENTINEL_SSSD_CA_DB_MARKER);
            full_chain.push('\n');
            for r in &roots {
                full_chain.push_str(&format!("# {}\n", r.cn));
                full_chain.push_str(&r.canonical_pem);
            }
            for i in &sssd_intermediates {
                full_chain.push_str(&format!("# {}\n", i.cn));
                full_chain.push_str(&i.canonical_pem);
            }
            write_file_atomic(sssd_db, full_chain.as_bytes(), 0o644)?;
        }

        run_trust_refresh(platform)?;
        Ok(())
    })();

    match install_res {
        Ok(()) => {
            audit.record(
                "trust.install",
                AuditPhase::Completed,
                &platform.trust_anchor_dir,
                &format!("installed {} valid root CA(s)", roots.len()),
            )?;
            Ok(TrustActionResult {
                ok: true,
                dry_run: false,
                action: "install".to_string(),
                roots_processed: roots.len(),
                intermediates_processed: if sssd_ca_db_path.is_some() {
                    sssd_intermediates.len()
                } else {
                    0
                },
                target_paths: targets,
                warnings,
                message: format!(
                    "installed {} valid root CA(s) and refreshed system trust store",
                    roots.len()
                ),
            })
        }
        Err(err) => {
            // Roll back any modified anchor/SSSD files to pre-install state.
            for (path, prev) in prior_files {
                match prev {
                    Some(bytes) => {
                        let _ = write_file_atomic(&path, &bytes, 0o644);
                    }
                    None => {
                        let _ = fs::remove_file(&path);
                    }
                }
            }
            let _ = run_trust_refresh(platform);
            let _ = audit.record(
                "trust.install",
                AuditPhase::Failed,
                &platform.trust_anchor_dir,
                &format!("install failed and rolled back: {err}"),
            );
            Err(err)
        }
    }
}

/// Remove Sentinel's owned system trust anchor files cleanly (without touching SSSD CA DB).
pub fn rollback_system_trust(
    platform: &PlatformInfo,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<TrustActionResult> {
    rollback_system_trust_with_sssd(platform, None, audit, dry_run)
}

/// Remove Sentinel's owned system trust anchor files AND Sentinel-managed `sssd_auth_ca_db.pem`
/// (only removes SSSD CA DB if it carries Sentinel's `# Managed by Sentinel` marker).
pub fn rollback_system_trust_with_sssd(
    platform: &PlatformInfo,
    sssd_ca_db_path: Option<&Path>,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<TrustActionResult> {
    let mut to_remove: Vec<PathBuf> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let anchor_dir = Path::new(&platform.trust_anchor_dir);
    ensure_not_symlink(anchor_dir)?;

    match platform.family {
        DistroFamily::Rhel | DistroFamily::Other => {
            let p = anchor_dir.join("sentinel-dod-roots.pem");
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_symlink() {
                    return Err(SentinelError::Security(format!(
                        "refusing rollback on symlinked trust anchor: {}",
                        p.display()
                    )));
                }
                if meta.file_type().is_file() {
                    let bytes = read_regular_file_fd_bounded(&p, MAX_CERT_FILE_BYTES)?;
                    let is_managed = bytes
                        .windows(SENTINEL_TRUST_ANCHOR_MARKER.len())
                        .any(|w| w == SENTINEL_TRUST_ANCHOR_MARKER.as_bytes())
                        || bytes
                            .windows(b"# DoD Root CA".len())
                            .any(|w| w == b"# DoD Root CA");
                    if is_managed {
                        to_remove.push(p);
                    } else {
                        warnings.push(format!(
                            "Preserved {} because it does not carry Sentinel's management header",
                            p.display()
                        ));
                    }
                }
            }
        }
        DistroFamily::Debian => {
            if let Ok(meta) = fs::symlink_metadata(anchor_dir) {
                if meta.file_type().is_dir() {
                    for entry in fs::read_dir(anchor_dir)?.flatten() {
                        let p = entry.path();
                        if let Ok(em) = fs::symlink_metadata(&p) {
                            if em.file_type().is_file()
                                && p.extension().and_then(|s| s.to_str()) == Some("crt")
                            {
                                to_remove.push(p);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(sssd_db) = sssd_ca_db_path {
        if let Ok(meta) = fs::symlink_metadata(sssd_db) {
            if meta.file_type().is_symlink() {
                return Err(SentinelError::Security(format!(
                    "refusing rollback on symlinked SSSD CA DB: {}",
                    sssd_db.display()
                )));
            }
            if meta.file_type().is_file() {
                let bytes = read_regular_file_fd_bounded(sssd_db, MAX_CERT_FILE_BYTES)?;
                if bytes
                    .windows(SENTINEL_SSSD_CA_DB_MARKER.len())
                    .any(|w| w == SENTINEL_SSSD_CA_DB_MARKER.as_bytes())
                {
                    to_remove.push(sssd_db.to_path_buf());
                } else {
                    warnings.push(format!(
                        "Preserved {} because it does not carry Sentinel's management header",
                        sssd_db.display()
                    ));
                }
            }
        }
    }

    let target_paths: Vec<String> = to_remove
        .iter()
        .map(|p| p.to_string_lossy().to_string())
        .collect();

    if dry_run {
        return Ok(TrustActionResult {
            ok: true,
            dry_run: true,
            action: "rollback".to_string(),
            roots_processed: to_remove.len(),
            intermediates_processed: 0,
            target_paths,
            warnings,
            message: format!(
                "dry-run: would remove {} Sentinel-owned trust file(s)",
                to_remove.len()
            ),
        });
    }

    audit.record(
        "trust.rollback",
        AuditPhase::Intent,
        &platform.trust_anchor_dir,
        &format!("removing {} Sentinel-owned trust file(s)", to_remove.len()),
    )?;

    let mut removed_any = false;
    let rollback_res: Result<()> = (|| {
        for p in &to_remove {
            fs::remove_file(p)?;
            removed_any = true;
        }
        if platform.family == DistroFamily::Debian {
            if let Ok(meta) = fs::symlink_metadata(anchor_dir) {
                if meta.file_type().is_dir() {
                    let _ = fs::remove_dir(anchor_dir); // Only succeeds if empty.
                }
            }
        }
        run_trust_refresh(platform)?;
        Ok(())
    })();

    if let Err(err) = rollback_res {
        if removed_any {
            let _ = run_trust_refresh(platform);
        }
        let _ = audit.record(
            "trust.rollback",
            AuditPhase::Failed,
            &platform.trust_anchor_dir,
            &err.to_string(),
        );
        return Err(err);
    }

    audit.record(
        "trust.rollback",
        AuditPhase::Completed,
        &platform.trust_anchor_dir,
        &format!("removed {} Sentinel-owned trust file(s)", to_remove.len()),
    )?;

    Ok(TrustActionResult {
        ok: true,
        dry_run: false,
        action: "rollback".to_string(),
        roots_processed: to_remove.len(),
        intermediates_processed: 0,
        target_paths,
        warnings,
        message: format!(
            "removed {} Sentinel-owned trust file(s) and refreshed system trust store",
            to_remove.len()
        ),
    })
}

/// Import a DISA PKCS#7 (`.p7b`) or PEM bundle into a custom Sentinel PKI profile directory.
/// Refuses overwriting the packaged `dod` / `dod-nipr` profile or package-owned `/usr/share/sentinel/pki/dod`
/// and stages the entire profile directory atomically before swapping it into place.
pub fn import_pkcs7_bundle(
    bundle_path: &Path,
    dest_profile_dir: &Path,
    profile_name: &str,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<TrustActionResult> {
    if profile_name.is_empty()
        || !profile_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(SentinelError::InvalidInput(format!(
            "invalid PKI profile name: {}",
            sanitize_terminal(profile_name)
        )));
    }
    if profile_name.eq_ignore_ascii_case("dod")
        || profile_name.eq_ignore_ascii_case("dod-nipr")
        || dest_profile_dir.starts_with(Path::new("/usr/share/sentinel/pki/dod"))
        || dest_profile_dir
            .file_name()
            .and_then(|s| s.to_str())
            .map(|n| n.eq_ignore_ascii_case("dod"))
            .unwrap_or(false)
    {
        let msg = "refusing to overwrite the packaged 'dod' PKI profile; choose a custom --profile <name> (e.g., --profile lab-pki or --profile sipr)";
        audit.record_outcome_safe(
            "trust.import",
            AuditPhase::Denied,
            &dest_profile_dir.to_string_lossy(),
            msg,
        );
        return Err(SentinelError::Security(msg.to_string()));
    }

    // Read bundle bytes ONCE via O_NOFOLLOW fd (no TOCTOU or flag injection to openssl).
    let raw = read_regular_file_fd_bounded(bundle_path, MAX_CERT_FILE_BYTES)?;

    let has_pem_cert = raw
        .windows(b"-----BEGIN CERTIFICATE-----".len())
        .any(|w| w == b"-----BEGIN CERTIFICATE-----")
        || raw
            .windows(b"-----BEGIN X509 CERTIFICATE-----".len())
            .any(|w| w == b"-----BEGIN X509 CERTIFICATE-----");

    let pem_bytes = if has_pem_cert {
        raw
    } else {
        extract_certs_from_pkcs7_bytes(&raw)?
    };

    let certs = parse_ca_certs_from_bytes(
        bundle_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bundle.p7b"),
        &pem_bytes,
        false,
    )?;

    let now = now_unix_secs();
    let mut roots = Vec::new();
    let mut candidate_inters = Vec::new();
    let mut warnings = Vec::new();
    let mut root_subjects = HashSet::new();

    for c in certs {
        if c.not_after_unix <= now {
            warnings.push(format!("skipped expired CA '{}' during import", c.cn));
            continue;
        }
        if c.not_before_unix > now {
            warnings.push(format!("skipped not-yet-valid CA '{}' during import", c.cn));
            continue;
        }
        if c.is_self_signed {
            if verify_self_signed_root_signature(&c)? {
                root_subjects.insert(c.subject.clone());
                roots.push(c);
            } else {
                warnings.push(format!(
                    "rejected self-signed CA '{}' with invalid cryptographic signature",
                    c.cn
                ));
            }
        } else {
            candidate_inters.push(c);
        }
    }

    if roots.is_empty() {
        let msg = "bundle contains zero cryptographically valid unexpired self-signed root CAs";
        let _ = audit.record(
            "trust.import",
            AuditPhase::Denied,
            &dest_profile_dir.to_string_lossy(),
            msg,
        );
        return Err(SentinelError::Security(msg.to_string()));
    }

    let mut rejected_inters = Vec::new();
    let inters = filter_intermediates_anchored_on_roots(
        &roots,
        &root_subjects,
        candidate_inters,
        &mut rejected_inters,
    )?;
    for rej in rejected_inters {
        warnings.push(format!("skipped unanchored intermediate: {rej}"));
    }

    if dry_run {
        return Ok(TrustActionResult {
            ok: true,
            dry_run: true,
            action: "import".to_string(),
            roots_processed: roots.len(),
            intermediates_processed: inters.len(),
            target_paths: vec![dest_profile_dir.to_string_lossy().to_string()],
            warnings,
            message: format!(
                "dry-run: would import {} root(s) and {} intermediate(s) into {}",
                roots.len(),
                inters.len(),
                dest_profile_dir.display()
            ),
        });
    }

    ensure_not_symlink(dest_profile_dir)?;
    let parent_dir = dest_profile_dir.parent().ok_or_else(|| {
        SentinelError::InvalidInput("dest_profile_dir must have a parent directory".into())
    })?;
    if !parent_dir.exists() {
        fs::create_dir_all(parent_dir)?;
    }
    ensure_not_symlink(parent_dir)?;

    audit.record(
        "trust.import",
        AuditPhase::Intent,
        &dest_profile_dir.to_string_lossy(),
        &format!(
            "importing profile '{}' from {} ({} root(s))",
            sanitize_terminal(profile_name),
            sanitize_terminal(&bundle_path.to_string_lossy()),
            roots.len()
        ),
    )?;

    // Atomic stage-and-swap into a sibling staging directory so partial writes never leave
    // a torn profile directory behind (AxL P0 #9).
    let stage_dir = parent_dir.join(format!(".{profile_name}.staging.{}", std::process::id()));
    let backup_dir = parent_dir.join(format!(".{profile_name}.backup.{}", std::process::id()));
    let _ = fs::remove_dir_all(&stage_dir);
    let _ = fs::remove_dir_all(&backup_dir);

    let write_res: Result<Vec<String>> = (|| {
        fs::create_dir_all(stage_dir.join("roots"))?;
        fs::create_dir_all(stage_dir.join("intermediates"))?;

        let mut manifest_roots = Vec::with_capacity(roots.len());
        let mut written_paths = Vec::new();
        let mut used_root_names: HashSet<String> = HashSet::new();
        let mut used_inter_names: HashSet<String> = HashSet::new();

        for r in &roots {
            let safe_name = unique_cert_filename(&r.cn, &r.der_sha256, &mut used_root_names);
            let rel = format!("roots/{safe_name}.crt");
            write_file_atomic(&stage_dir.join(&rel), r.canonical_pem.as_bytes(), 0o644)?;
            written_paths.push(dest_profile_dir.join(&rel).to_string_lossy().to_string());
            manifest_roots.push(ManifestRootEntry {
                file: rel,
                cn: r.cn.clone(),
                not_after_utc: format_unix_rfc3339(r.not_after_unix.max(0) as u64),
                der_sha256: r.der_sha256.clone(),
            });
        }

        for i in &inters {
            let safe_name = unique_cert_filename(&i.cn, &i.der_sha256, &mut used_inter_names);
            let rel = format!("intermediates/{safe_name}.crt");
            write_file_atomic(&stage_dir.join(&rel), i.canonical_pem.as_bytes(), 0o644)?;
            written_paths.push(dest_profile_dir.join(&rel).to_string_lossy().to_string());
        }

        let manifest = PkiManifest {
            schema_version: SUPPORTED_MANIFEST_SCHEMA,
            package: format!("sentinel-pki-{profile_name}"),
            profile: profile_name.to_string(),
            bundle_version: format_unix_rfc3339(now.max(0) as u64),
            validation_policy: "root_anchored_dynamic".to_string(),
            roots: manifest_roots,
            intermediates_dir: "intermediates".to_string(),
        };
        let manifest_json = serde_json::to_string_pretty(&manifest).map_err(|e| {
            SentinelError::InvalidInput(format!("manifest serialization failed: {e}"))
        })?;
        write_file_atomic(
            &stage_dir.join("manifest.json"),
            manifest_json.as_bytes(),
            0o644,
        )?;
        written_paths.push(
            dest_profile_dir
                .join("manifest.json")
                .to_string_lossy()
                .to_string(),
        );

        let had_existing = fs::symlink_metadata(dest_profile_dir).is_ok();
        if had_existing {
            fs::rename(dest_profile_dir, &backup_dir)?;
        }
        if let Err(swap_err) = fs::rename(&stage_dir, dest_profile_dir) {
            if had_existing {
                let _ = fs::rename(&backup_dir, dest_profile_dir);
            }
            return Err(SentinelError::Io(swap_err));
        }
        if had_existing {
            let _ = fs::remove_dir_all(&backup_dir);
        }

        Ok(written_paths)
    })();

    if write_res.is_err() {
        let _ = fs::remove_dir_all(&stage_dir);
    }

    let written_paths = match write_res {
        Ok(paths) => paths,
        Err(err) => {
            let _ = audit.record(
                "trust.import",
                AuditPhase::Failed,
                &dest_profile_dir.to_string_lossy(),
                &err.to_string(),
            );
            return Err(err);
        }
    };

    let anchor_list: Vec<String> = roots
        .iter()
        .map(|r| format!("{} (SHA256:{})", r.cn, r.der_sha256))
        .collect();
    warnings.push(format!(
        "Imported custom root anchor(s): {}",
        anchor_list.join(", ")
    ));

    audit.record(
        "trust.import",
        AuditPhase::Completed,
        &dest_profile_dir.to_string_lossy(),
        &format!(
            "imported {} root(s) and {} intermediate(s)",
            roots.len(),
            inters.len()
        ),
    )?;

    Ok(TrustActionResult {
        ok: true,
        dry_run: false,
        action: "import".to_string(),
        roots_processed: roots.len(),
        intermediates_processed: inters.len(),
        target_paths: written_paths,
        warnings,
        message: format!(
            "imported {} root(s) and {} intermediate(s) into {}",
            roots.len(),
            inters.len(),
            dest_profile_dir.display()
        ),
    })
}

/// Stage bounded in-memory PKCS#7 bytes into a private `0600` temp file and extract
/// PEM certificates via `/usr/bin/openssl pkcs7 -in <staged>` (zero TOCTOU, zero `-`
/// flag injection, and zero 64 KiB OS pipe deadlock on large bundles).
fn extract_certs_from_pkcs7_bytes(raw: &[u8]) -> Result<Vec<u8>> {
    let openssl_bin = resolve_openssl_bin()?;
    let tmp = PrivateTempDir::new("sentinel-pkcs7-extract")?;
    let staged_in = tmp.path().join("bundle.p7b");
    write_file_atomic(&staged_in, raw, 0o600)?;

    for inform in ["DER", "PEM"] {
        let out = sanitized_system_command(&openssl_bin)
            .args(["pkcs7", "-inform", inform, "-print_certs", "-in"])
            .arg(&staged_in)
            .output()
            .map_err(|e| {
                SentinelError::InvalidInput(format!("failed to invoke openssl pkcs7: {e}"))
            })?;

        if out.stdout.len() as u64 > MAX_PKCS7_OUTPUT_BYTES {
            return Err(SentinelError::Security(format!(
                "PKCS#7 extracted PEM output exceeded {MAX_PKCS7_OUTPUT_BYTES} byte cap"
            )));
        }
        if out.status.success()
            && (out
                .stdout
                .windows(b"-----BEGIN CERTIFICATE-----".len())
                .any(|w| w == b"-----BEGIN CERTIFICATE-----")
                || out
                    .stdout
                    .windows(b"-----BEGIN X509 CERTIFICATE-----".len())
                    .any(|w| w == b"-----BEGIN X509 CERTIFICATE-----"))
        {
            return Ok(out.stdout);
        }
    }
    Err(SentinelError::InvalidInput(
        "could not extract certificates from PKCS#7 bundle".to_string(),
    ))
}

fn sanitize_cert_filename(cn: &str) -> String {
    let cleaned: String = cn
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "ca_cert".to_string()
    } else if trimmed.len() > 80 {
        trimmed[..80].trim_end_matches('_').to_string()
    } else {
        trimmed.to_string()
    }
}

fn unique_cert_filename(cn: &str, der_sha256: &str, used: &mut HashSet<String>) -> String {
    let base = sanitize_cert_filename(cn);
    if used.insert(base.clone()) {
        return base;
    }
    let short_hash = &der_sha256[..der_sha256.len().min(8)];
    let candidate = format!("{base}_{short_hash}");
    if used.insert(candidate.clone()) {
        return candidate;
    }
    for n in 2..1000u32 {
        let alt = format!("{base}_{short_hash}_{n}");
        if used.insert(alt.clone()) {
            return alt;
        }
    }
    candidate
}

/// Result of offline/air-gapped CRL bundle validation and installation (`sentinel trust crl-install`).
#[derive(Debug, Clone, Serialize)]
pub struct CrlInstallResult {
    pub ok: bool,
    pub dry_run: bool,
    pub crls_validated: usize,
    pub signature_verified: bool,
    pub output_path: String,
    pub warnings: Vec<String>,
    pub message: String,
}

/// Parsed metadata for a single validated X.509 CRL object.
#[derive(Debug, Clone, Serialize)]
pub struct CrlEntrySummary {
    pub issuer: String,
    pub this_update_unix: i64,
    pub next_update_unix: i64,
    pub crl_number: Option<String>,
}

/// Summary returned by `validate_crl_pem_file()` for `host` and `doctor` checks.
#[derive(Debug, Clone, Serialize)]
pub struct CrlValidationSummary {
    pub crls_validated: usize,
    pub earliest_next_update_unix: Option<i64>,
    pub entries: Vec<CrlEntrySummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CrlHighWaterEntry {
    last_this_update_unix: i64,
    last_crl_number: Option<String>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct CrlHighWaterState {
    issuers: HashMap<String, CrlHighWaterEntry>,
}

fn crl_high_water_path(dest_crl_pem: &Path) -> PathBuf {
    let mut os = dest_crl_pem.as_os_str().to_os_string();
    os.push(".state.json");
    PathBuf::from(os)
}

/// Compare two canonical lowercase big-endian unsigned hex integers (no leading zeros except `"0"`)
/// without truncating RFC 5280 CRL numbers > u64::MAX (Codex Low #3).
fn compare_crl_number_hex(a: &str, b: &str) -> std::cmp::Ordering {
    let a_trim = a.trim_start_matches('0');
    let b_trim = b.trim_start_matches('0');
    a_trim
        .len()
        .cmp(&b_trim.len())
        .then_with(|| a_trim.cmp(b_trim))
}

fn parse_der_unsigned_integer_hex(der_int: &[u8]) -> Option<String> {
    if der_int.len() < 3 || der_int[0] != 0x02 {
        return None;
    }
    let len = der_int[1] as usize;
    // RFC 5280 §5.2.3 bounds CRLNumber to 20 octets (+1 possible 0x00 sign pad).
    if len == 0 || len > 21 || der_int.len() < 2 + len {
        return None;
    }
    let bytes = &der_int[2..2 + len];
    if (bytes[0] & 0x80) != 0 {
        return None;
    }
    let stripped = bytes
        .iter()
        .position(|&b| b != 0)
        .map(|i| &bytes[i..])
        .unwrap_or(&[0u8]);
    let mut hex = String::with_capacity(stripped.len() * 2);
    for &b in stripped {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    let trimmed = hex.trim_start_matches('0');
    Some(if trimmed.is_empty() {
        "0".to_string()
    } else {
        trimmed.to_string()
    })
}

fn extract_crl_number_from_crl(crl: &CertificateRevocationList<'_>) -> Option<String> {
    // RFC 5280 §5.2.3 cRLNumber OID = 2.5.29.20, value is DER-encoded ASN.1 INTEGER.
    for ext in crl.extensions() {
        if ext.oid.to_id_string() == "2.5.29.20" {
            return parse_der_unsigned_integer_hex(ext.value);
        }
    }
    None
}

/// Parse, expiry-check, and optionally cryptographically verify an installed PEM/DER CRL bundle
/// (used by `sentinel host configure --ocsp-policy crl-only` and `sentinel doctor`).
pub fn validate_crl_pem_file(
    crl_path: &Path,
    verify_ca_bundle: Option<&Path>,
) -> Result<CrlValidationSummary> {
    ensure_not_symlink(crl_path)?;
    let raw = read_regular_file_fd_bounded(crl_path, MAX_CRL_FILE_BYTES)?;
    let der_blocks = extract_all_crl_der_blocks(&raw, crl_path)?;
    let now = now_unix_secs();

    let tmp_stage = if verify_ca_bundle.is_some() {
        Some(PrivateTempDir::new("sentinel-crl-check")?)
    } else {
        None
    };
    let openssl_bin = if verify_ca_bundle.is_some() {
        Some(resolve_openssl_bin()?)
    } else {
        None
    };
    let staged_ca = if let (Some(ca), Some(tmp)) = (verify_ca_bundle, &tmp_stage) {
        let ca_bytes = read_regular_file_fd_bounded(ca, MAX_CERT_FILE_BYTES)?;
        let p = tmp.path().join("ca_bundle.pem");
        write_file_atomic(&p, &ca_bytes, 0o600)?;
        Some(p)
    } else {
        None
    };

    let mut entries = Vec::with_capacity(der_blocks.len());
    let mut earliest_nu: Option<i64> = None;

    for (idx, der) in der_blocks.into_iter().enumerate() {
        let (_, crl) = CertificateRevocationList::from_der(&der).map_err(|e| {
            SentinelError::InvalidInput(format!(
                "malformed X.509 CRL block #{} in {}: {e}",
                idx + 1,
                sanitize_terminal(&crl_path.to_string_lossy())
            ))
        })?;
        let this_upd = crl.last_update().timestamp();
        if this_upd > now + 300 {
            return Err(SentinelError::Security(format!(
                "CRL block #{} in {} is not yet valid (thisUpdate in future)",
                idx + 1,
                sanitize_terminal(&crl_path.to_string_lossy())
            )));
        }
        let nu_ts = crl
            .next_update()
            .ok_or_else(|| {
                SentinelError::Security(format!(
                    "CRL block #{} in {} missing nextUpdate",
                    idx + 1,
                    sanitize_terminal(&crl_path.to_string_lossy())
                ))
            })?
            .timestamp();
        if nu_ts <= now {
            return Err(SentinelError::Security(format!(
                "CRL block #{} in {} is EXPIRED (nextUpdate={})",
                idx + 1,
                sanitize_terminal(&crl_path.to_string_lossy()),
                format_unix_rfc3339(nu_ts.max(0) as u64)
            )));
        }
        if let (Some(ca_p), Some(ossl), Some(tmp)) = (&staged_ca, &openssl_bin, &tmp_stage) {
            let pem = der_to_canonical_crl_pem(&der);
            let staged_crl = tmp.path().join("check.crl.pem");
            write_file_atomic(&staged_crl, pem.as_bytes(), 0o600)?;
            let out = sanitized_system_command(ossl)
                .args([
                    "crl",
                    "-inform",
                    "PEM",
                    "-noout",
                    "-verify",
                    "-no-CAfile",
                    "-no-CApath",
                    "-no-CAstore",
                    "-CAfile",
                ])
                .arg(ca_p)
                .arg("-in")
                .arg(&staged_crl)
                .output()?;
            if !out.status.success() {
                return Err(SentinelError::Security(format!(
                    "CRL block #{} in {} failed cryptographic signature verification against CA DB: {}",
                    idx + 1,
                    sanitize_terminal(&crl_path.to_string_lossy()),
                    sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim())
                )));
            }
        }
        earliest_nu = Some(match earliest_nu {
            Some(prev) => prev.min(nu_ts),
            None => nu_ts,
        });
        entries.push(CrlEntrySummary {
            issuer: sanitize_terminal(&crl.issuer().to_string()),
            this_update_unix: this_upd,
            next_update_unix: nu_ts,
            crl_number: extract_crl_number_from_crl(&crl),
        });
    }

    Ok(CrlValidationSummary {
        crls_validated: entries.len(),
        earliest_next_update_unix: earliest_nu,
        entries,
    })
}

/// Convert, parse, expiry-check, anti-replay-check, and optionally cryptographically verify one or
/// more DER or multi-block PEM X.509 CRL files (e.g., DISA `CRLAutoCache` output) into a canonical
/// PEM CRL bundle (`/etc/sssd/pki/sssd_auth_crl.pem`).
pub fn install_crl_bundle(
    source_path: &Path,
    dest_crl_pem: &Path,
    verify_ca_bundle: Option<&Path>,
    audit: &AuditSink,
    dry_run: bool,
) -> Result<CrlInstallResult> {
    let openssl_bin = resolve_openssl_bin().map_err(|e| {
        SentinelError::Security(format!(
            "cannot validate CRL files (/usr/bin/openssl unavailable): {e}"
        ))
    })?;

    ensure_not_symlink(source_path)?;
    ensure_not_symlink(dest_crl_pem)?;

    let src_meta = fs::symlink_metadata(source_path)?;
    let mut input_files: Vec<PathBuf> = Vec::new();
    if src_meta.file_type().is_file() {
        input_files.push(source_path.to_path_buf());
    } else if src_meta.file_type().is_dir() {
        for entry in fs::read_dir(source_path)?.flatten() {
            let p = entry.path();
            if let Ok(m) = fs::symlink_metadata(&p) {
                if m.file_type().is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .map(|ext| {
                            matches!(ext.to_ascii_lowercase().as_str(), "crl" | "pem" | "der")
                        })
                        .unwrap_or(false)
                {
                    input_files.push(p);
                }
            }
        }
        input_files.sort();
    } else {
        audit.record_outcome_safe(
            "trust.crl_install",
            AuditPhase::Denied,
            &source_path.to_string_lossy(),
            "refused non-regular CRL source path",
        );
        return Err(SentinelError::Security(format!(
            "refusing non-regular CRL source path: {}",
            source_path.display()
        )));
    }

    if input_files.is_empty() {
        return Err(SentinelError::InvalidInput(format!(
            "no CRL files (.crl, .pem, .der) found at {}",
            source_path.display()
        )));
    }
    if input_files.len() > MAX_CRL_FILES {
        return Err(SentinelError::Security(format!(
            "CRL input directory exceeds maximum file limit ({} > {MAX_CRL_FILES})",
            input_files.len()
        )));
    }

    let tmp_stage = PrivateTempDir::new("sentinel-crl-verify")?;
    let mut expected_ca_subjects: Vec<String> = Vec::new();
    let staged_ca: Option<PathBuf> = if let Some(ca_bundle) = verify_ca_bundle {
        let ca_bytes = read_regular_file_fd_bounded(ca_bundle, MAX_CERT_FILE_BYTES)?;
        if let Ok(ca_certs) = parse_ca_certs_from_bytes("ca_bundle.pem", &ca_bytes, false) {
            for c in ca_certs {
                if !c.is_self_signed && !expected_ca_subjects.contains(&c.subject) {
                    expected_ca_subjects.push(c.subject);
                }
            }
        }
        let staged = tmp_stage.path().join("ca_bundle.pem");
        write_file_atomic(&staged, &ca_bytes, 0o600)?;
        Some(staged)
    } else {
        None
    };

    let now = now_unix_secs();
    let mut combined_pem = String::new();
    let mut warnings = Vec::new();
    let mut validated_count = 0usize;

    // Load persisted per-issuer CRL high-water mark to block CRL replay / downgrade attacks (AxL P0 #8).
    let state_path = crl_high_water_path(dest_crl_pem);
    let mut hw_state: CrlHighWaterState = match fs::symlink_metadata(&state_path) {
        Ok(m) if m.file_type().is_file() => {
            let bytes = read_regular_file_fd_bounded(&state_path, 1024 * 1024)?;
            serde_json::from_slice(&bytes).map_err(|e| {
                SentinelError::Security(format!(
                    "corrupt CRL anti-replay state file {}: {e}",
                    state_path.display()
                ))
            })?
        }
        Ok(_) => {
            return Err(SentinelError::Security(format!(
                "refusing non-regular CRL anti-replay state file: {}",
                state_path.display()
            )));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => CrlHighWaterState::default(),
        Err(e) => return Err(SentinelError::Io(e)),
    };
    let mut pending_hw: HashMap<String, CrlHighWaterEntry> = HashMap::new();

    if staged_ca.is_none() {
        warnings.push(
            "CRL signature verification was NOT performed (no --verify-ca bundle supplied)."
                .to_string(),
        );
    }

    for file_path in &input_files {
        let raw = read_regular_file_fd_bounded(file_path, MAX_CRL_FILE_BYTES)?;
        let der_blocks = extract_all_crl_der_blocks(&raw, file_path)?;

        for (block_idx, der) in der_blocks.into_iter().enumerate() {
            if validated_count >= MAX_CRL_BLOCKS {
                let msg = format!(
                    "CRL bundle exceeds maximum CRL block limit ({MAX_CRL_BLOCKS}) to prevent excessive verification spawns"
                );
                audit.record_outcome_safe(
                    "trust.crl_install",
                    AuditPhase::Denied,
                    &dest_crl_pem.to_string_lossy(),
                    &msg,
                );
                return Err(SentinelError::Security(msg));
            }
            let (_, crl) = CertificateRevocationList::from_der(&der).map_err(|e| {
                SentinelError::InvalidInput(format!(
                    "malformed X.509 CRL block #{} in {}: {e}",
                    block_idx + 1,
                    sanitize_terminal(&file_path.to_string_lossy())
                ))
            })?;

            let last_upd = crl.last_update().timestamp();
            if last_upd > now + 300 {
                let msg = format!(
                    "CRL block #{} in {} is not yet valid (thisUpdate in future)",
                    block_idx + 1,
                    sanitize_terminal(&file_path.to_string_lossy())
                );
                audit.record_outcome_safe(
                    "trust.crl_install",
                    AuditPhase::Denied,
                    &dest_crl_pem.to_string_lossy(),
                    &msg,
                );
                return Err(SentinelError::Security(msg));
            }

            match crl.next_update() {
                Some(nu) => {
                    let nu_ts = nu.timestamp();
                    if nu_ts <= now {
                        let msg = format!(
                            "refusing expired CRL block #{} in {} (nextUpdate={} <= now)",
                            block_idx + 1,
                            sanitize_terminal(&file_path.to_string_lossy()),
                            format_unix_rfc3339(nu_ts.max(0) as u64)
                        );
                        audit.record_outcome_safe(
                            "trust.crl_install",
                            AuditPhase::Denied,
                            &dest_crl_pem.to_string_lossy(),
                            &msg,
                        );
                        return Err(SentinelError::Security(msg));
                    }
                    if nu_ts <= now + 86_400 {
                        warnings.push(format!(
                            "{} block #{} expires within 24h ({})",
                            sanitize_terminal(
                                file_path
                                    .file_name()
                                    .and_then(|n| n.to_str())
                                    .unwrap_or("crl")
                            ),
                            block_idx + 1,
                            format_unix_rfc3339(nu_ts as u64)
                        ));
                    }
                }
                None => {
                    let msg = format!(
                        "CRL block #{} in {} missing required nextUpdate field",
                        block_idx + 1,
                        sanitize_terminal(&file_path.to_string_lossy())
                    );
                    audit.record_outcome_safe(
                        "trust.crl_install",
                        AuditPhase::Denied,
                        &dest_crl_pem.to_string_lossy(),
                        &msg,
                    );
                    return Err(SentinelError::Security(msg));
                }
            }

            let pem_crl = der_to_canonical_crl_pem(&der);
            if let Some(ca_path) = &staged_ca {
                let staged_crl = tmp_stage.path().join("candidate.crl.pem");
                write_file_atomic(&staged_crl, pem_crl.as_bytes(), 0o600)?;
                let verify_out = sanitized_system_command(&openssl_bin)
                    .args([
                        "crl",
                        "-inform",
                        "PEM",
                        "-noout",
                        "-verify",
                        "-no-CAfile",
                        "-no-CApath",
                        "-no-CAstore",
                        "-CAfile",
                    ])
                    .arg(ca_path)
                    .arg("-in")
                    .arg(&staged_crl)
                    .output()?;
                if !verify_out.status.success() {
                    let stderr =
                        sanitize_terminal(String::from_utf8_lossy(&verify_out.stderr).trim());
                    let msg = format!(
                        "CRL cryptographic signature verification failed for {} block #{}: {stderr}",
                        sanitize_terminal(&file_path.to_string_lossy()),
                        block_idx + 1
                    );
                    audit.record_outcome_safe(
                        "trust.crl_install",
                        AuditPhase::Denied,
                        &dest_crl_pem.to_string_lossy(),
                        &msg,
                    );
                    return Err(SentinelError::Security(msg));
                }
            }

            let issuer_key = sanitize_terminal(&crl.issuer().to_string());
            let crl_num = extract_crl_number_from_crl(&crl);
            if let Some(prev) = hw_state.issuers.get(&issuer_key) {
                if last_upd < prev.last_this_update_unix {
                    let msg = format!(
                        "CRL replay/downgrade detected for issuer '{issuer_key}': thisUpdate {} < previously installed {}",
                        format_unix_rfc3339(last_upd.max(0) as u64),
                        format_unix_rfc3339(prev.last_this_update_unix.max(0) as u64)
                    );
                    audit.record_outcome_safe(
                        "trust.crl_install",
                        AuditPhase::Denied,
                        &dest_crl_pem.to_string_lossy(),
                        &msg,
                    );
                    return Err(SentinelError::Security(msg));
                }
                if let (Some(prev_n), Some(cur_n)) = (&prev.last_crl_number, &crl_num) {
                    if compare_crl_number_hex(cur_n, prev_n) == std::cmp::Ordering::Less {
                        let msg = format!(
                            "CRL replay/downgrade detected for issuer '{issuer_key}': cRLNumber 0x{cur_n} < previously installed 0x{prev_n}"
                        );
                        audit.record_outcome_safe(
                            "trust.crl_install",
                            AuditPhase::Denied,
                            &dest_crl_pem.to_string_lossy(),
                            &msg,
                        );
                        return Err(SentinelError::Security(msg));
                    }
                }
                // Equal thisUpdate MUST carry a strictly newer cRLNumber (reject absent or lower/equal replay, AxL #6).
                if last_upd == prev.last_this_update_unix {
                    let strictly_newer = match (&prev.last_crl_number, &crl_num) {
                        (Some(prev_n), Some(cur_n)) => {
                            compare_crl_number_hex(cur_n, prev_n) == std::cmp::Ordering::Greater
                        }
                        _ => false,
                    };
                    if !strictly_newer {
                        let msg = format!(
                            "CRL replay detected for issuer '{issuer_key}': equal thisUpdate {} without strictly newer cRLNumber",
                            format_unix_rfc3339(last_upd.max(0) as u64)
                        );
                        audit.record_outcome_safe(
                            "trust.crl_install",
                            AuditPhase::Denied,
                            &dest_crl_pem.to_string_lossy(),
                            &msg,
                        );
                        return Err(SentinelError::Security(msg));
                    }
                }
            }
            pending_hw
                .entry(issuer_key)
                .and_modify(|e| {
                    if last_upd > e.last_this_update_unix {
                        e.last_this_update_unix = last_upd;
                    }
                    if let Some(ref n) = crl_num {
                        let replace = e
                            .last_crl_number
                            .as_deref()
                            .map(|p| compare_crl_number_hex(n, p) == std::cmp::Ordering::Greater)
                            .unwrap_or(true);
                        if replace {
                            e.last_crl_number = Some(n.clone());
                        }
                    }
                })
                .or_insert(CrlHighWaterEntry {
                    last_this_update_unix: last_upd,
                    last_crl_number: crl_num,
                });

            if combined_pem.len().saturating_add(pem_crl.len()) > MAX_AGGREGATE_CRL_BYTES {
                return Err(SentinelError::Security(format!(
                    "aggregate CRL bundle exceeds {} byte safety cap",
                    MAX_AGGREGATE_CRL_BYTES
                )));
            }
            combined_pem.push_str(&pem_crl);
            validated_count += 1;
        }
    }
    drop(tmp_stage);

    // Emit loud fail-open warnings for any intermediate issuer in verify_ca_bundle missing a CRL (AxL #6).
    for expected_issuer in &expected_ca_subjects {
        if !pending_hw.contains_key(expected_issuer) {
            warnings.push(format!(
                "FAIL-OPEN WARNING: CA issuer '{expected_issuer}' in verify-ca bundle has NO CRL in this bundle; SSSD soft_crl will accept certificates from this issuer without revocation coverage."
            ));
        }
    }

    let signature_verified = verify_ca_bundle.is_some();

    if dry_run {
        return Ok(CrlInstallResult {
            ok: true,
            dry_run: true,
            crls_validated: validated_count,
            signature_verified,
            output_path: dest_crl_pem.to_string_lossy().to_string(),
            warnings,
            message: format!(
                "dry-run: validated {validated_count} CRL object(s) (signature_verified={signature_verified}) for {}",
                dest_crl_pem.display()
            ),
        });
    }

    audit.record(
        "trust.crl_install",
        AuditPhase::Intent,
        &dest_crl_pem.to_string_lossy(),
        &format!(
            "installing {validated_count} validated CRL(s) (signature_verified={signature_verified})"
        ),
    )?;

    let prior_crl = if dest_crl_pem.is_file() {
        read_regular_file_fd_bounded(dest_crl_pem, MAX_CRL_FILE_BYTES).ok()
    } else {
        None
    };

    if let Err(err) = write_file_atomic(dest_crl_pem, combined_pem.as_bytes(), 0o644) {
        audit.record_outcome_safe(
            "trust.crl_install",
            AuditPhase::Failed,
            &dest_crl_pem.to_string_lossy(),
            &err.to_string(),
        );
        return Err(err);
    }

    for (issuer, entry) in pending_hw {
        hw_state.issuers.insert(issuer, entry);
    }
    let state_json = serde_json::to_vec_pretty(&hw_state).map_err(|e| {
        SentinelError::Security(format!("failed to serialize CRL anti-replay state: {e}"))
    })?;
    // High-water state write failure is FATAL and rolls back the installed CRL (AxL #6).
    if let Err(err) = write_file_atomic(&state_path, &state_json, 0o600) {
        match prior_crl {
            Some(prev) => {
                let _ = write_file_atomic(dest_crl_pem, &prev, 0o644);
            }
            None => {
                let _ = fs::remove_file(dest_crl_pem);
            }
        }
        audit.record_outcome_safe(
            "trust.crl_install",
            AuditPhase::Failed,
            &state_path.to_string_lossy(),
            &format!("failed to persist CRL anti-replay state (rolled back CRL): {err}"),
        );
        return Err(SentinelError::Security(format!(
            "failed to persist CRL anti-replay state at {}: {err}",
            state_path.display()
        )));
    }

    audit.record(
        "trust.crl_install",
        AuditPhase::Completed,
        &dest_crl_pem.to_string_lossy(),
        &format!(
            "installed {validated_count} validated CRL(s) (signature_verified={signature_verified})"
        ),
    )?;

    Ok(CrlInstallResult {
        ok: true,
        dry_run: false,
        crls_validated: validated_count,
        signature_verified,
        output_path: dest_crl_pem.to_string_lossy().to_string(),
        warnings,
        message: format!(
            "installed {validated_count} validated CRL object(s) (signature_verified={signature_verified}) to {}",
            dest_crl_pem.display()
        ),
    })
}

fn extract_all_crl_der_blocks(raw: &[u8], file_path: &Path) -> Result<Vec<Vec<u8>>> {
    let fname = sanitize_terminal(&file_path.to_string_lossy());
    let looks_pem = raw
        .windows(b"-----BEGIN ".len())
        .any(|w| w == b"-----BEGIN ");
    if looks_pem {
        let mut ders = Vec::new();
        for pem_res in Pem::iter_from_buffer(raw) {
            let pem = pem_res.map_err(|e| {
                SentinelError::InvalidInput(format!("malformed PEM CRL block in {fname}: {e}"))
            })?;
            if pem.label == "X509 CRL" || pem.label == "CRL" {
                ders.push(pem.contents);
            } else {
                return Err(SentinelError::InvalidInput(format!(
                    "unexpected PEM block '{}' in CRL file {fname}",
                    sanitize_terminal(&pem.label)
                )));
            }
        }
        if ders.is_empty() {
            return Err(SentinelError::InvalidInput(format!(
                "no X509 CRL blocks found in PEM file {fname}"
            )));
        }
        return Ok(ders);
    }

    if raw.first() == Some(&0x30) {
        Ok(vec![raw.to_vec()])
    } else {
        Err(SentinelError::InvalidInput(format!(
            "file {fname} is not a valid DER or PEM X.509 CRL"
        )))
    }
}

fn der_to_canonical_crl_pem(der: &[u8]) -> String {
    let cert_pem = der_to_canonical_pem(der);
    cert_pem
        .replacen("-----BEGIN CERTIFICATE-----", "-----BEGIN X509 CRL-----", 1)
        .replacen("-----END CERTIFICATE-----", "-----END X509 CRL-----", 1)
}

fn run_trust_refresh(platform: &PlatformInfo) -> Result<()> {
    let Some((cmd, args)) = platform.trust_refresh_cmd.split_first() else {
        return Ok(());
    };
    let resolved = match cmd.as_str() {
        "update-ca-trust" => {
            resolve_system_binary(&["/usr/bin/update-ca-trust", "/usr/sbin/update-ca-trust"])?
        }
        "update-ca-certificates" => resolve_system_binary(&[
            "/usr/sbin/update-ca-certificates",
            "/usr/bin/update-ca-certificates",
        ])?,
        "true" => resolve_system_binary(&["/usr/bin/true", "/bin/true"])?,
        abs if abs.starts_with('/') => resolve_system_binary(&[abs])?,
        other => {
            return Err(SentinelError::Security(format!(
                "refusing untrusted trust-refresh command '{}'",
                sanitize_terminal(other)
            )));
        }
    };
    let out = sanitized_system_command(&resolved).args(args).output()?;
    if !out.status.success() {
        let stderr = sanitize_terminal(String::from_utf8_lossy(&out.stderr).trim());
        return Err(SentinelError::Io(std::io::Error::other(format!(
            "trust refresh '{}' exited with {}: {stderr}",
            resolved.display(),
            out.status
        ))));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::parse_platform;

    fn repo_dod_pki_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("pki")
            .join("dod")
    }

    #[test]
    fn parses_dod_root_ca_4_without_strict_asn1_failure() {
        let root4_path = repo_dod_pki_dir().join("roots").join("DoD_Root_CA_4.crt");
        let raw = fs::read(&root4_path).unwrap();
        let certs = parse_ca_certs_from_bytes("DoD_Root_CA_4.crt", &raw, true).unwrap();
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].cn, "DoD Root CA 4");
        assert_eq!(
            certs[0].der_sha256,
            "559a5189452b13f8233f0022363c06f26e3c517c1d4b77445035959df3244f74"
        );
    }

    #[test]
    fn rejects_manifest_path_traversal_entries() {
        assert!(validate_relative_manifest_subpath("/etc/passwd", "root").is_err());
        assert!(validate_relative_manifest_subpath("../outside.crt", "root").is_err());
        assert!(validate_relative_manifest_subpath("roots/DoD_Root_CA_6.crt", "root").is_ok());
    }

    #[test]
    fn inspects_full_bundled_dod_pki_with_root_anchored_validation() {
        let pki_dir = repo_dod_pki_dir();
        let plat = parse_platform(
            "ID=rocky\nVERSION_ID=\"9.5\"\nPRETTY_NAME=\"Rocky Linux 9.5\"\n",
            false,
        );
        let (report, roots, inters) = inspect_pki_bundle(
            &pki_dir,
            &plat,
            Path::new("/nonexistent/sssd_auth_ca_db.pem"),
            180,
        )
        .unwrap();

        assert_eq!(report.total_roots, 4);
        assert_eq!(report.valid_roots, 4, "rejected: {:?}", report.rejected);
        assert_eq!(report.total_intermediates, 41);
        assert_eq!(
            report.valid_intermediates, 41,
            "rejected: {:?}",
            report.rejected
        );
        assert!(
            report.rejected.is_empty(),
            "rejected: {:?}",
            report.rejected
        );
        assert_eq!(roots.len(), 4);
        assert_eq!(inters.len(), 41);
    }

    #[test]
    fn install_and_rollback_dry_run_and_isolated_dir_work_cleanly() {
        let tmp = PrivateTempDir::new("sentinel-trust-test").unwrap();
        let anchor_dir = tmp.path().join("anchors");
        let sssd_db = tmp.path().join("sssd_auth_ca_db.pem");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));

        let mut plat = parse_platform(
            "ID=rocky\nVERSION_ID=\"9.5\"\nPRETTY_NAME=\"Rocky Linux 9.5\"\n",
            false,
        );
        plat.trust_anchor_dir = anchor_dir.to_string_lossy().to_string();
        plat.trust_refresh_cmd = vec!["true".to_string()];

        let dry =
            install_system_trust(&repo_dod_pki_dir(), &plat, Some(&sssd_db), &audit, true).unwrap();
        assert!(dry.ok && dry.dry_run);
        assert_eq!(dry.roots_processed, 4);
        assert_eq!(dry.intermediates_processed, 12);
        assert!(!anchor_dir.exists());

        let inst = install_system_trust(&repo_dod_pki_dir(), &plat, Some(&sssd_db), &audit, false)
            .unwrap();
        assert!(inst.ok && !inst.dry_run);
        assert!(anchor_dir.join("sentinel-dod-roots.pem").is_file());
        assert!(sssd_db.is_file());
        assert!(is_sentinel_system_trust_present(&plat));

        // Rollback removes Sentinel's drop-in cleanly (no v2 hash-mismatch failure).
        let rb = rollback_system_trust(&plat, &audit, false).unwrap();
        assert!(rb.ok);
        assert_eq!(rb.roots_processed, 1);
        assert!(!anchor_dir.join("sentinel-dod-roots.pem").exists());

        let verify = audit.verify_chain().unwrap();
        assert!(verify.valid, "audit errors: {:?}", verify.errors);
        assert_eq!(verify.record_count, 4);
    }

    #[test]
    fn imports_pem_bundle_with_crypto_verification_and_collision_dedup() {
        let tmp = PrivateTempDir::new("sentinel-import-test").unwrap();
        let bundle = tmp.path().join("test_bundle.pem");
        let root3 = fs::read_to_string(repo_dod_pki_dir().join("roots/DoD_Root_CA_3.crt")).unwrap();
        let root6 = fs::read_to_string(repo_dod_pki_dir().join("roots/DoD_Root_CA_6.crt")).unwrap();
        let inter =
            fs::read_to_string(repo_dod_pki_dir().join("intermediates/DOD_ID_CA-70.crt")).unwrap();
        fs::write(&bundle, format!("{root3}\n{root6}\n{inter}")).unwrap();

        let dest = tmp.path().join("imported_profile");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));

        let res = import_pkcs7_bundle(&bundle, &dest, "custom_test", &audit, false).unwrap();
        assert!(res.ok);
        assert_eq!(res.roots_processed, 2);
        assert_eq!(res.intermediates_processed, 1);
        assert!(dest.join("manifest.json").is_file());
        assert!(audit.verify_chain().unwrap().valid);

        let mut used = HashSet::new();
        let f1 = unique_cert_filename("DOD ID CA-70", "aabbccdd11223344", &mut used);
        let f2 = unique_cert_filename("DOD ID CA-70", "9988776655443322", &mut used);
        assert_ne!(f1, f2);
        assert!(f2.ends_with("_99887766"));
    }

    #[test]
    fn validates_and_installs_der_and_pem_crl_bundle_with_signature_verification() {
        let tmp = PrivateTempDir::new("sentinel-crl-test").unwrap();
        let openssl = resolve_openssl_bin().unwrap();

        let ca_key = tmp.path().join("ca.key");
        let ca_crt = tmp.path().join("ca.crt");
        let idx = tmp.path().join("index.txt");
        let crl_num = tmp.path().join("crlnumber");
        let ca_cnf = tmp.path().join("ca.cnf");
        let crl_pem = tmp.path().join("test.pem");
        let crl_der = tmp.path().join("test.crl");

        fs::write(&idx, "").unwrap();
        fs::write(&crl_num, "01\n").unwrap();
        let cnf_text = format!(
            "[ca]\ndefault_ca = CA_default\n[CA_default]\ndatabase = {}\ncrlnumber = {}\ndefault_md = sha256\ndefault_crl_days = 7\n",
            idx.display(),
            crl_num.display()
        );
        fs::write(&ca_cnf, cnf_text).unwrap();

        let mk_ca = sanitized_system_command(&openssl)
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
            .args(["-days", "30", "-subj", "/CN=Sentinel Test CRL CA"])
            .output()
            .unwrap();
        assert!(mk_ca.status.success());

        let mk_crl = sanitized_system_command(&openssl)
            .args(["ca", "-config"])
            .arg(&ca_cnf)
            .arg("-gencrl")
            .arg("-keyfile")
            .arg(&ca_key)
            .arg("-cert")
            .arg(&ca_crt)
            .arg("-out")
            .arg(&crl_pem)
            .output()
            .unwrap();
        assert!(mk_crl.status.success());

        let to_der = sanitized_system_command(&openssl)
            .args(["crl", "-inform", "PEM", "-outform", "DER", "-in"])
            .arg(&crl_pem)
            .arg("-out")
            .arg(&crl_der)
            .output()
            .unwrap();
        assert!(to_der.status.success());

        let out_crl = tmp.path().join("sssd_auth_crl.pem");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
        let res = install_crl_bundle(&crl_der, &out_crl, Some(&ca_crt), &audit, false).unwrap();
        assert!(res.ok);
        assert_eq!(res.crls_validated, 1);
        assert!(res.signature_verified);
        assert!(
            fs::read_to_string(&out_crl)
                .unwrap()
                .contains("-----BEGIN X509 CRL-----")
        );

        // Multi-CRL PEM bundle must validate and emit ALL CRL blocks (no silent truncation).
        let single_pem = fs::read_to_string(&crl_pem).unwrap();
        let multi_pem_path = tmp.path().join("multi.pem");
        fs::write(&multi_pem_path, format!("{single_pem}\n{single_pem}")).unwrap();
        let multi_out = tmp.path().join("sssd_multi_crl.pem");
        let multi_res =
            install_crl_bundle(&multi_pem_path, &multi_out, Some(&ca_crt), &audit, false).unwrap();
        assert!(multi_res.ok);
        assert_eq!(multi_res.crls_validated, 2);
        assert!(multi_res.signature_verified);
        assert_eq!(
            fs::read_to_string(&multi_out)
                .unwrap()
                .matches("-----BEGIN X509 CRL-----")
                .count(),
            2
        );

        // Wrong signing CA must fail cryptographic verification and record Denied.
        let other_key = tmp.path().join("other.key");
        let other_crt = tmp.path().join("other.crt");
        let mk_other = sanitized_system_command(&openssl)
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
            .arg(&other_key)
            .arg("-out")
            .arg(&other_crt)
            .args(["-days", "30", "-subj", "/CN=Sentinel Unrelated CA"])
            .output()
            .unwrap();
        assert!(mk_other.status.success());
        assert!(install_crl_bundle(&crl_der, &out_crl, Some(&other_crt), &audit, true).is_err());

        // Corrupt CRL file must be rejected.
        let bad_crl = tmp.path().join("corrupt.crl");
        fs::write(&bad_crl, b"not a valid crl").unwrap();
        assert!(install_crl_bundle(&bad_crl, &out_crl, None, &audit, true).is_err());

        // CRL anti-replay (AxL P0 #8): older thisUpdate or lower cRLNumber MUST be rejected!
        let state_path = crl_high_water_path(&out_crl);
        let mut st: CrlHighWaterState =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        for entry in st.issuers.values_mut() {
            entry.last_this_update_unix += 3600;
        }
        fs::write(&state_path, serde_json::to_vec_pretty(&st).unwrap()).unwrap();
        let replay_err = install_crl_bundle(&crl_der, &out_crl, Some(&ca_crt), &audit, false)
            .expect_err("replayed CRL with older thisUpdate must fail");
        assert!(replay_err.to_string().contains("replay/downgrade"));

        // validate_crl_pem_file parses & verifies signature cleanly.
        let summary = validate_crl_pem_file(&out_crl, Some(&ca_crt)).unwrap();
        assert_eq!(summary.crls_validated, 1);
        assert!(summary.earliest_next_update_unix.is_some());
        assert!(validate_crl_pem_file(&out_crl, Some(&other_crt)).is_err());

        assert!(audit.verify_chain().unwrap().valid);
    }

    #[test]
    fn dod_profile_rejects_self_consistent_attacker_manifest_via_pinned_roots() {
        let Ok(openssl) = resolve_openssl_bin() else {
            return;
        };
        let tmp = PrivateTempDir::new("sentinel-dod-pin-test").unwrap();
        let fake_dod = tmp.path().join("dod");
        fs::create_dir_all(fake_dod.join("roots")).unwrap();
        fs::create_dir_all(fake_dod.join("intermediates")).unwrap();

        let key_p = tmp.path().join("attacker.key");
        let crt_p = fake_dod.join("roots/Attacker_Root.crt");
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
                .arg(&key_p)
                .arg("-out")
                .arg(&crt_p)
                .args([
                    "-days",
                    "365",
                    "-subj",
                    "/CN=Attacker Root CA",
                    "-addext",
                    "basicConstraints=critical,CA:TRUE",
                    "-addext",
                    "keyUsage=critical,keyCertSign,cRLSign",
                ])
                .output()
                .unwrap()
                .status
                .success()
        );
        let parsed =
            parse_ca_certs_from_bytes("Attacker_Root.crt", &fs::read(&crt_p).unwrap(), true)
                .unwrap();
        let manifest = PkiManifest {
            schema_version: 1,
            package: "sentinel-dod-pki".to_string(),
            profile: "dod-nipr".to_string(),
            bundle_version: "2026.12.31".to_string(),
            validation_policy: "root_anchored_dynamic".to_string(),
            roots: vec![ManifestRootEntry {
                file: "roots/Attacker_Root.crt".to_string(),
                cn: parsed[0].cn.clone(),
                not_after_utc: "2027-12-31T00:00:00Z".to_string(),
                der_sha256: parsed[0].der_sha256.clone(),
            }],
            intermediates_dir: "intermediates".to_string(),
        };
        fs::write(
            fake_dod.join("manifest.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();

        let mut plat = crate::platform::parse_platform("ID=rocky\nVERSION_ID=\"9.5\"\n", false);
        plat.trust_anchor_dir = tmp.path().join("anchors").to_string_lossy().to_string();
        plat.trust_refresh_cmd.clear();

        let (rep, valid_roots, _) =
            inspect_pki_bundle(&fake_dod, &plat, &tmp.path().join("ca.pem"), 180).unwrap();
        assert_eq!(valid_roots.len(), 0);
        assert!(
            rep.rejected
                .iter()
                .any(|r| r.contains("compile-time pinned DoD Root CA")),
            "expected pinned root rejection, got {:?}",
            rep.rejected
        );

        // trust import MUST refuse overwriting `dod` profile!
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
        assert!(import_pkcs7_bundle(&crt_p, &fake_dod, "dod", &audit, false).is_err());
        assert!(
            import_pkcs7_bundle(&crt_p, &tmp.path().join("other"), "dod-nipr", &audit, false)
                .is_err()
        );
    }

    #[test]
    fn sssd_ca_db_filters_to_dod_id_intermediates_and_rollback_removes_managed_db() {
        let pki_dod = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("pki")
            .join("dod");
        if !pki_dod.is_dir() {
            return;
        }
        let tmp = PrivateTempDir::new("sentinel-sssd-scope-test").unwrap();
        let mut plat = crate::platform::parse_platform("ID=rocky\nVERSION_ID=\"9.5\"\n", false);
        plat.trust_anchor_dir = tmp.path().join("anchors").to_string_lossy().to_string();
        plat.trust_refresh_cmd.clear();
        fs::create_dir_all(&plat.trust_anchor_dir).unwrap();
        let sssd_db = tmp.path().join("sssd_auth_ca_db.pem");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));

        let res = install_system_trust(&pki_dod, &plat, Some(&sssd_db), &audit, false).unwrap();
        assert!(res.ok);
        let db_text = fs::read_to_string(&sssd_db).unwrap();
        assert!(db_text.starts_with(SENTINEL_SSSD_CA_DB_MARKER));
        assert!(db_text.contains("DOD ID CA"));
        assert!(!db_text.contains("DOD EMAIL CA"));
        assert!(!db_text.contains("DOD SW CA"));
        assert!(!db_text.contains("DOD DERILITY CA"));

        // Rollback removes BOTH system anchor AND Sentinel-managed SSSD CA DB!
        let rb = rollback_system_trust_with_sssd(&plat, Some(&sssd_db), &audit, false).unwrap();
        assert!(rb.ok);
        assert!(!sssd_db.exists());

        // Rollback preserves an admin-authored SSSD CA DB lacking Sentinel's marker!
        fs::write(&sssd_db, b"# Admin CA DB\n").unwrap();
        let rb2 = rollback_system_trust_with_sssd(&plat, Some(&sssd_db), &audit, false).unwrap();
        assert!(rb2.ok);
        assert!(sssd_db.exists());
        assert!(rb2.warnings.iter().any(|w| w.contains("Preserved")));
    }

    #[test]
    fn renamed_email_ca_empty_filter_bundle_and_crl_edge_cases_fail_closed() {
        // 1. Renamed EMAIL CA file pretending to be DOD_ID_CA MUST be rejected by CN filter!
        let email_renamed = ValidatedCaCert {
            filename: "DOD_ID_CA-99.crt".to_string(),
            cn: "DOD EMAIL CA-70".to_string(),
            subject: "CN=DOD EMAIL CA-70, OU=PKI, OU=DoD".to_string(),
            issuer: "CN=DoD Root CA 6".to_string(),
            der_sha256: "00".repeat(32),
            is_self_signed: false,
            not_before_unix: 0,
            not_after_unix: i64::MAX,
            canonical_pem: String::new(),
        };
        assert!(!is_dod_auth_intermediate(&email_renamed));
        let real_id = ValidatedCaCert {
            filename: "arbitrary.crt".to_string(),
            cn: "DOD ID CA-70".to_string(),
            ..email_renamed.clone()
        };
        assert!(is_dod_auth_intermediate(&real_id));

        // 2. Empty-filter DoD bundle (roots only, zero DOD ID CA intermediates) MUST REFUSE --sssd-ca-db!
        let pki_dod = repo_dod_pki_dir();
        if pki_dod.is_dir() {
            let tmp = PrivateTempDir::new("sentinel-empty-id-filter").unwrap();
            let fake_dod = tmp.path().join("dod");
            fs::create_dir_all(fake_dod.join("roots")).unwrap();
            fs::create_dir_all(fake_dod.join("intermediates")).unwrap();
            fs::copy(
                pki_dod.join("manifest.json"),
                fake_dod.join("manifest.json"),
            )
            .unwrap();
            for entry in fs::read_dir(pki_dod.join("roots")).unwrap().flatten() {
                fs::copy(entry.path(), fake_dod.join("roots").join(entry.file_name())).unwrap();
            }
            // Copy ONLY an EMAIL intermediate renamed to DOD_ID_CA-99.crt!
            let email_src = pki_dod.join("intermediates/DOD_EMAIL_CA-70.crt");
            if email_src.is_file() {
                fs::copy(&email_src, fake_dod.join("intermediates/DOD_ID_CA-99.crt")).unwrap();
            }
            let mut plat = parse_platform("ID=rocky\nVERSION_ID=\"9.5\"\n", false);
            plat.trust_anchor_dir = tmp.path().join("anchors").to_string_lossy().to_string();
            plat.trust_refresh_cmd.clear();
            let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
            let err = install_system_trust(
                &fake_dod,
                &plat,
                Some(&tmp.path().join("sssd_auth_ca_db.pem")),
                &audit,
                false,
            )
            .expect_err("zero DOD ID intermediates must fail closed, never fall back to EMAIL CAs");
            assert!(
                err.to_string()
                    .contains("zero DoD ID authentication intermediates")
            );
        }

        // 3. Oversized > u64::MAX RFC 5280 CRL numbers compare accurately without truncation (Codex Low #3).
        let big_lo = [
            0x02, 0x09, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
        ];
        let big_hi = [
            0x02, 0x09, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
        ];
        let small = [0x02, 0x01, 0x06];
        let h_lo = parse_der_unsigned_integer_hex(&big_lo).unwrap();
        let h_hi = parse_der_unsigned_integer_hex(&big_hi).unwrap();
        let h_sm = parse_der_unsigned_integer_hex(&small).unwrap();
        assert_eq!(
            compare_crl_number_hex(&h_lo, &h_sm),
            std::cmp::Ordering::Greater
        );
        assert_eq!(
            compare_crl_number_hex(&h_hi, &h_lo),
            std::cmp::Ordering::Greater
        );
    }
}
