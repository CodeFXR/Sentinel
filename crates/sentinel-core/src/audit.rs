//! Dread Ledger Wave 0 Security Audit Foundation.
//!
//! Provides a hash-chained, append-only JSONL security audit log with:
//! - Strict `0600` file permissions and `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` open flags
//! - Regular-file (`S_ISREG`) enforcement rejecting symlinks, FIFOs, and device nodes
//! - Advisory `flock(LOCK_EX)` serialization across concurrent processes
//! - 1 MiB rotation to `<path>.1` with an explicit `audit.rotated` tombstone preserving chain continuity
//! - Intent-first and completion/denial/failure event phasing
//! - Strict field bounding, control-character sanitization, and secret-value refusal

use crate::error::{Result, SentinelError};
use crate::fips::sha256_hex;
use crate::platform::current_euid;
use crate::security::{constant_time_eq, sanitize_terminal};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Current audit schema version.
pub const AUDIT_SCHEMA_VERSION: u32 = 1;

/// Genesis `prev_hash` for the first record in a fresh audit log.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Default rotation ceiling (1 MiB).
pub const DEFAULT_MAX_LOG_BYTES: u64 = 1024 * 1024;

const MAX_TARGET_BYTES: usize = 256;
const MAX_DETAIL_BYTES: usize = 512;

/// Lifecycle phase of a security-relevant operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPhase {
    /// Emitted strictly BEFORE a security-sensitive mutation occurs.
    Intent,
    /// Emitted after the mutation committed successfully.
    Completed,
    /// Emitted when an operation was refused by policy or safety guard.
    Denied,
    /// Emitted when an attempted operation failed or rolled back.
    Failed,
    /// Informational audit lifecycle event (e.g., rotation or verification).
    Info,
}

/// Canonical payload hashed into `event_hash` (fixed field order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct AuditRecordPayload {
    schema_version: u32,
    seq: u64,
    timestamp_utc: String,
    event_type: String,
    phase: AuditPhase,
    actor_uid: u32,
    pid: u32,
    target: String,
    detail: String,
    prev_hash: String,
}

/// Persisted JSONL audit event record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    pub schema_version: u32,
    pub seq: u64,
    pub timestamp_utc: String,
    pub event_type: String,
    pub phase: AuditPhase,
    pub actor_uid: u32,
    pub pid: u32,
    pub target: String,
    pub detail: String,
    pub prev_hash: String,
    pub event_hash: String,
}

/// Summary of `AuditSink::verify_chain()`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AuditVerifyReport {
    pub path: String,
    pub exists: bool,
    pub valid: bool,
    pub record_count: u64,
    pub last_seq: u64,
    pub head_hash: String,
    pub rotated_backup_present: bool,
    pub rotated_backup_records: u64,
    pub errors: Vec<String>,
}

/// Durable local hash-chained security audit sink.
#[derive(Debug, Clone)]
pub struct AuditSink {
    path: PathBuf,
    max_bytes: u64,
}

impl AuditSink {
    /// Create a sink targeting `path` with the default 1 MiB rotation ceiling.
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_bytes: DEFAULT_MAX_LOG_BYTES,
        }
    }

    /// Create a sink with a custom rotation threshold (used in rotation tests).
    pub fn with_max_bytes(path: PathBuf, max_bytes: u64) -> Self {
        Self {
            path,
            max_bytes: max_bytes.max(512),
        }
    }

    /// Return the underlying audit file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append a new hash-chained event record, rotating safely if `max_bytes` is reached.
    pub fn record(
        &self,
        event_type: &str,
        phase: AuditPhase,
        target: &str,
        detail: &str,
    ) -> Result<AuditRecord> {
        validate_event_type(event_type)?;
        let clean_target = sanitize_and_bound("target", target, MAX_TARGET_BYTES)?;
        let clean_detail = sanitize_and_bound("detail", detail, MAX_DETAIL_BYTES)?;

        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }

        let mut locked = open_audit_file_locked(&self.path)?;

        // Inspect existing chain state from the locked file.
        let (mut last_seq, mut prev_hash, file_len) = read_tail_state(&self.path)?;

        // Rotate if the active file reached or exceeded `max_bytes`.
        if file_len >= self.max_bytes && last_seq > 0 {
            let rotated = self.rotated_path();
            ensure_safe_rotation_target(&rotated)?;
            drop(locked);
            fs::rename(&self.path, &rotated)?;

            locked = open_audit_file_locked(&self.path)?;
            let tombstone = build_signed_record(
                last_seq + 1,
                "audit.rotated",
                AuditPhase::Info,
                &self.path.to_string_lossy(),
                &format!("rotated previous segment to {}", rotated.display()),
                &prev_hash,
            )?;
            write_record_line(locked.file_mut(), &tombstone)?;
            last_seq = tombstone.seq;
            prev_hash = tombstone.event_hash;
        }

        let record = build_signed_record(
            last_seq + 1,
            event_type,
            phase,
            &clean_target,
            &clean_detail,
            &prev_hash,
        )?;
        write_record_line(locked.file_mut(), &record)?;
        Ok(record)
    }

    /// Verify full hash-chain integrity across the active log and optional `.1` rotated segment.
    pub fn verify_chain(&self) -> Result<AuditVerifyReport> {
        let path_str = self.path.to_string_lossy().to_string();
        let rotated_path = self.rotated_path();
        let mut errors = Vec::new();
        let mut rotated_backup_present = false;
        let mut rotated_backup_records = 0u64;
        let mut expected_prev_hash = GENESIS_HASH.to_string();
        let mut expected_seq = 1u64;

        if let Ok(meta) = fs::symlink_metadata(&rotated_path) {
            rotated_backup_present = true;
            if !meta.file_type().is_file() {
                errors.push(format!(
                    "rotated audit segment is not a regular file: {}",
                    rotated_path.display()
                ));
            } else {
                let (cnt, next_seq, tail_hash) = verify_single_file(
                    &rotated_path,
                    &mut expected_seq,
                    &mut expected_prev_hash,
                    true,
                    &mut errors,
                )?;
                rotated_backup_records = cnt;
                expected_seq = next_seq;
                expected_prev_hash = tail_hash;
            }
        }

        if fs::symlink_metadata(&self.path).is_err() {
            return Ok(AuditVerifyReport {
                path: path_str,
                exists: false,
                valid: errors.is_empty(),
                record_count: 0,
                last_seq: expected_seq.saturating_sub(1),
                head_hash: expected_prev_hash,
                rotated_backup_present,
                rotated_backup_records,
                errors,
            });
        }

        let meta = fs::symlink_metadata(&self.path)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            errors.push("active audit log is not a regular file".to_string());
        } else if (meta.mode() & 0o077) != 0 {
            errors.push(format!(
                "active audit log has unsafe permissions (mode={:o}, expected 0600)",
                meta.mode() & 0o777
            ));
        }

        let (active_count, next_seq, tail_hash) = if errors.is_empty() {
            verify_single_file(
                &self.path,
                &mut expected_seq,
                &mut expected_prev_hash,
                false,
                &mut errors,
            )?
        } else {
            (0, expected_seq, expected_prev_hash)
        };

        Ok(AuditVerifyReport {
            path: path_str,
            exists: true,
            valid: errors.is_empty(),
            record_count: active_count,
            last_seq: next_seq.saturating_sub(1),
            head_hash: tail_hash,
            rotated_backup_present,
            rotated_backup_records,
            errors,
        })
    }

    fn rotated_path(&self) -> PathBuf {
        let mut s = self.path.as_os_str().to_os_string();
        s.push(".1");
        PathBuf::from(s)
    }
}

struct LockedAuditFile(File);

impl LockedAuditFile {
    fn file_mut(&mut self) -> &mut File {
        &mut self.0
    }
}

impl Drop for LockedAuditFile {
    fn drop(&mut self) {
        // SAFETY: `self.0` is still open while `Drop::drop` runs, so unlocking its fd is valid.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn open_audit_file_locked(path: &Path) -> Result<LockedAuditFile> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        let ft = meta.file_type();
        if ft.is_symlink() || ft.is_fifo() || !ft.is_file() {
            return Err(SentinelError::Security(format!(
                "refusing non-regular audit log path: {}",
                path.display()
            )));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(SentinelError::Security(format!(
                "refusing audit log with unsafe mode {:o} (must be 0600): {}",
                meta.mode() & 0o777,
                path.display()
            )));
        }
    }

    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(SentinelError::Security(format!(
            "opened audit descriptor is not a regular file: {}",
            path.display()
        )));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;

    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(SentinelError::Audit(format!(
            "failed to acquire exclusive lock on audit log: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(LockedAuditFile(file))
}

fn ensure_safe_rotation_target(rotated: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(rotated) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SentinelError::Security(format!(
                "refusing rotation onto non-regular backup path: {}",
                rotated.display()
            )));
        }
    }
    Ok(())
}

fn read_tail_state(path: &Path) -> Result<(u64, String, u64)> {
    let meta = fs::metadata(path)?;
    let len = meta.len();
    if len == 0 {
        return Ok((0, GENESIS_HASH.to_string(), 0));
    }

    let reader = BufReader::new(File::open(path)?);
    let mut last_seq = 0u64;
    let mut last_hash = GENESIS_HASH.to_string();
    for (idx, line_res) in reader.lines().enumerate() {
        let line = line_res?;
        if line.trim().is_empty() {
            return Err(SentinelError::Audit(format!(
                "audit log contains blank line at line {}",
                idx + 1
            )));
        }
        let rec: AuditRecord = serde_json::from_str(&line).map_err(|e| {
            SentinelError::Audit(format!(
                "corrupt or torn audit record at line {}: {e}",
                idx + 1
            ))
        })?;
        last_seq = rec.seq;
        last_hash = rec.event_hash;
    }

    Ok((last_seq, last_hash, len))
}

fn is_valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn verify_single_file(
    path: &Path,
    expected_seq: &mut u64,
    expected_prev_hash: &mut String,
    allow_rotated_tombstone_anchor: bool,
    errors: &mut Vec<String>,
) -> Result<(u64, u64, String)> {
    let reader = BufReader::new(File::open(path)?);
    let mut count = 0u64;

    for (idx, line_res) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = match line_res {
            Ok(l) => l,
            Err(e) => {
                errors.push(format!(
                    "{}:{}: I/O read error: {e}",
                    path.display(),
                    line_no
                ));
                break;
            }
        };
        if line.trim().is_empty() {
            errors.push(format!(
                "{}:{}: unexpected empty/whitespace line",
                path.display(),
                line_no
            ));
            continue;
        }
        let rec: AuditRecord = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!(
                    "{}:{}: invalid JSON record: {e}",
                    path.display(),
                    line_no
                ));
                continue;
            }
        };

        // When `.1` has rotated more than once, its first line is a valid `audit.rotated`
        // tombstone linking to the previously archived segment. Anchor verification there.
        if allow_rotated_tombstone_anchor
            && count == 0
            && rec.event_type == "audit.rotated"
            && rec.phase == AuditPhase::Info
            && rec.seq > 1
            && is_valid_sha256_hex(&rec.prev_hash)
        {
            *expected_seq = rec.seq;
            *expected_prev_hash = rec.prev_hash.clone();
        }

        if rec.schema_version != AUDIT_SCHEMA_VERSION {
            errors.push(format!(
                "{}:{}: unsupported schema_version {}",
                path.display(),
                line_no,
                rec.schema_version
            ));
        }
        if rec.seq != *expected_seq {
            errors.push(format!(
                "{}:{}: sequence mismatch (expected {}, got {})",
                path.display(),
                line_no,
                *expected_seq,
                rec.seq
            ));
        }
        if !constant_time_eq(rec.prev_hash.as_bytes(), expected_prev_hash.as_bytes()) {
            errors.push(format!(
                "{}:{}: hash chain break (prev_hash mismatch)",
                path.display(),
                line_no
            ));
        }

        let payload = AuditRecordPayload {
            schema_version: rec.schema_version,
            seq: rec.seq,
            timestamp_utc: rec.timestamp_utc.clone(),
            event_type: rec.event_type.clone(),
            phase: rec.phase,
            actor_uid: rec.actor_uid,
            pid: rec.pid,
            target: rec.target.clone(),
            detail: rec.detail.clone(),
            prev_hash: rec.prev_hash.clone(),
        };
        let canonical = serde_json::to_string(&payload)
            .map_err(|e| SentinelError::Audit(format!("canonicalization error: {e}")))?;
        let computed = sha256_hex(canonical.as_bytes())?;
        if !constant_time_eq(rec.event_hash.as_bytes(), computed.as_bytes()) {
            errors.push(format!(
                "{}:{}: tampered event_hash (computed {computed}, stored {})",
                path.display(),
                line_no,
                rec.event_hash
            ));
        }

        *expected_seq = rec.seq + 1;
        *expected_prev_hash = rec.event_hash;
        count += 1;
    }

    Ok((count, *expected_seq, expected_prev_hash.clone()))
}

fn build_signed_record(
    seq: u64,
    event_type: &str,
    phase: AuditPhase,
    target: &str,
    detail: &str,
    prev_hash: &str,
) -> Result<AuditRecord> {
    let payload = AuditRecordPayload {
        schema_version: AUDIT_SCHEMA_VERSION,
        seq,
        timestamp_utc: format_utc_now_rfc3339(),
        event_type: event_type.to_string(),
        phase,
        actor_uid: current_euid(),
        pid: std::process::id(),
        target: target.to_string(),
        detail: detail.to_string(),
        prev_hash: prev_hash.to_string(),
    };
    let canonical = serde_json::to_string(&payload)
        .map_err(|e| SentinelError::Audit(format!("failed to serialize audit payload: {e}")))?;
    let event_hash = sha256_hex(canonical.as_bytes())?;

    Ok(AuditRecord {
        schema_version: payload.schema_version,
        seq: payload.seq,
        timestamp_utc: payload.timestamp_utc,
        event_type: payload.event_type,
        phase: payload.phase,
        actor_uid: payload.actor_uid,
        pid: payload.pid,
        target: payload.target,
        detail: payload.detail,
        prev_hash: payload.prev_hash,
        event_hash,
    })
}

fn write_record_line(file: &mut File, record: &AuditRecord) -> Result<()> {
    let line = serde_json::to_string(record)
        .map_err(|e| SentinelError::Audit(format!("failed to serialize audit record: {e}")))?;
    writeln!(file, "{line}")?;
    file.sync_all()?;
    Ok(())
}

fn validate_event_type(event_type: &str) -> Result<()> {
    let valid = !event_type.is_empty()
        && event_type.len() <= 64
        && event_type
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_'));
    if !valid {
        return Err(SentinelError::InvalidInput(format!(
            "invalid audit event_type: {event_type}"
        )));
    }
    Ok(())
}

fn sanitize_and_bound(field_name: &str, raw: &str, max_bytes: usize) -> Result<String> {
    if looks_like_secret(raw) {
        return Err(SentinelError::Security(format!(
            "refusing to write suspected secret material into audit field '{field_name}'"
        )));
    }
    let clean = sanitize_terminal(raw);
    if clean.len() <= max_bytes {
        return Ok(clean);
    }
    let mut end = max_bytes;
    while end > 0 && !clean.is_char_boundary(end) {
        end -= 1;
    }
    Ok(clean[..end].to_string())
}

/// Detect obvious credential or private-key material before it can reach an audit sink.
pub fn looks_like_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const FORBIDDEN_MARKERS: &[&str] = &[
        "-----begin private key-----",
        "-----begin rsa private key-----",
        "-----begin ec private key-----",
        "-----begin openssh private key-----",
        "pin=",
        "puk=",
        "password=",
        "passwd=",
        "authorization: bearer",
        "ghp_",
        "github_pat_",
    ];
    FORBIDDEN_MARKERS.iter().any(|m| lower.contains(m))
}

/// Format current UTC wall-clock time as RFC 3339 (`YYYY-MM-DDTHH:MM:SSZ`) using stdlib only.
pub fn format_utc_now_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format_unix_rfc3339(secs)
}

/// Convert Unix epoch seconds to RFC 3339 UTC string using Howard Hinnant's civil-from-days algorithm.
pub fn format_unix_rfc3339(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3_600;
    let min = (rem % 3_600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };

    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn temp_audit_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "sentinel-audit-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn records_and_verifies_hash_chain() {
        let dir = temp_audit_dir("chain");
        let path = dir.join("security_audit.jsonl");
        let sink = AuditSink::new(path.clone());

        let r1 = sink
            .record("trust.install", AuditPhase::Intent, "/etc/pki", "starting")
            .unwrap();
        let r2 = sink
            .record("trust.install", AuditPhase::Completed, "/etc/pki", "done")
            .unwrap();

        assert_eq!(r1.seq, 1);
        assert_eq!(r1.prev_hash, GENESIS_HASH);
        assert_eq!(r2.seq, 2);
        assert_eq!(r2.prev_hash, r1.event_hash);

        let report = sink.verify_chain().unwrap();
        assert!(report.valid, "errors: {:?}", report.errors);
        assert_eq!(report.record_count, 2);
        assert_eq!(report.last_seq, 2);
        assert_eq!(report.head_hash, r2.event_hash);

        let meta = fs::metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_tampering_in_chain() {
        let dir = temp_audit_dir("tamper");
        let path = dir.join("security_audit.jsonl");
        let sink = AuditSink::new(path.clone());

        sink.record("pin.change", AuditPhase::Intent, "reader0", "precheck ok")
            .unwrap();
        sink.record("pin.change", AuditPhase::Completed, "reader0", "updated")
            .unwrap();

        let original = fs::read_to_string(&path).unwrap();
        let tampered = original.replace("precheck ok", "precheck tampered");
        fs::write(&path, tampered).unwrap();

        let report = sink.verify_chain().unwrap();
        assert!(!report.valid);
        assert!(!report.errors.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_secret_material_and_symlinks() {
        let dir = temp_audit_dir("secrets");
        let path = dir.join("security_audit.jsonl");
        let sink = AuditSink::new(path.clone());

        let err = sink
            .record("pin.change", AuditPhase::Intent, "reader0", "pin=123456")
            .unwrap_err();
        assert!(matches!(err, SentinelError::Security(_)));

        let link_path = dir.join("evil.jsonl");
        let real_target = dir.join("target.jsonl");
        fs::write(&real_target, b"").unwrap();
        symlink(&real_target, &link_path).unwrap();

        let link_sink = AuditSink::new(link_path);
        let link_err = link_sink
            .record("audit.test", AuditPhase::Info, "test", "msg")
            .unwrap_err();
        assert!(matches!(link_err, SentinelError::Security(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotates_with_tombstone_preserving_chain_continuity() {
        let dir = temp_audit_dir("rotate");
        let path = dir.join("security_audit.jsonl");
        let sink = AuditSink::with_max_bytes(path.clone(), 512);

        for i in 0..5 {
            sink.record(
                "host.check",
                AuditPhase::Info,
                "/etc/sssd/conf.d/90-sentinel-cac.conf",
                &format!("audit iteration {i} padding to force rotation cleanly"),
            )
            .unwrap();
        }

        let report = sink.verify_chain().unwrap();
        assert!(report.valid, "errors: {:?}", report.errors);
        assert!(report.rotated_backup_present);
        assert!(report.rotated_backup_records >= 1);
        assert!(report.record_count >= 2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn formats_known_unix_timestamps() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_735_689_600), "2025-01-01T00:00:00Z");
    }
}
