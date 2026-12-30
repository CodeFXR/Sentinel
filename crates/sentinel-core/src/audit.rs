//! Dread Ledger Wave 0 Security Audit Foundation.
//!
//! Provides a hash-chained, append-only JSONL security audit log with:
//! - Strict `0600` file permissions, owner UID verification (`meta.uid() == current_euid()`),
//!   and `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC` open flags on active, rotated (`.1`), and lock files
//! - Regular-file (`S_ISREG`) enforcement rejecting symlinks, FIFOs, and device nodes
//! - Dedicated sibling lockfile (`<path>.lock`) holding `flock(LOCK_EX)` continuously across
//!   tail-read, rotation `rename`, tombstone creation, and record append
//! - Bounded line and file reads during verification (preventing OOM DoS)
//! - Active-log deletion detection when `.1` exists
//! - Intent-first and completion/denial/failure event phasing with secret-value refusal

use crate::error::{Result, SentinelError};
use crate::fips::sha256_hex;
use crate::platform::current_euid;
use crate::security::{constant_time_eq, ensure_not_symlink, sanitize_terminal};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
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
const MAX_AUDIT_LINE_BYTES: usize = 64 * 1024;
const MAX_AUDIT_FILE_BYTES: u64 = 16 * 1024 * 1024;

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

    /// Append a new hash-chained event record, rotating safely while holding the sibling lockfile.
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
            ensure_not_symlink(parent)?;
            fs::create_dir_all(parent)?;
            #[cfg(unix)]
            if parent.to_string_lossy().contains("sentinel-") {
                let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
            }
        }

        // Hold exclusive flock on `<path>.lock` continuously across tail-read, rotation,
        // tombstone creation, and record append so concurrent writers can never fork the chain.
        let _lock = acquire_audit_lock(&self.lock_path())?;

        // Open/validate active audit file (creating it if absent) and inspect tail state.
        let mut active_file = open_audit_file_append(&self.path)?;
        let (mut last_seq, mut prev_hash, file_len) = read_tail_state(&self.path)?;

        // Rotate if the active file reached or exceeded `max_bytes`.
        if file_len >= self.max_bytes && last_seq > 0 {
            let rotated = self.rotated_path();
            ensure_safe_rotation_target(&rotated)?;
            drop(active_file);
            fs::rename(&self.path, &rotated)?;

            active_file = open_audit_file_append(&self.path)?;
            let rot_target =
                sanitize_and_bound("target", &self.path.to_string_lossy(), MAX_TARGET_BYTES)?;
            let rot_detail = sanitize_and_bound(
                "detail",
                &format!("rotated previous segment to {}", rotated.display()),
                MAX_DETAIL_BYTES,
            )?;
            let tombstone = build_signed_record(
                last_seq + 1,
                "audit.rotated",
                AuditPhase::Info,
                &rot_target,
                &rot_detail,
                &prev_hash,
            )?;
            write_record_line(&mut active_file, &tombstone)?;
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
        write_record_line(&mut active_file, &record)?;
        Ok(record)
    }

    /// Record a `Failed` or `Denied` outcome reliably: if `detail` contains a pattern rejected
    /// by `looks_like_secret` (e.g., an external tool's stderr mentioning `token=` or `PIN:`),
    /// fall back to recording a static redacted detail so the failure is never silently dropped.
    pub fn record_outcome_safe(
        &self,
        event_type: &str,
        phase: AuditPhase,
        target: &str,
        detail: &str,
    ) {
        if self.record(event_type, phase, target, detail).is_err() {
            let _ = self.record(
                event_type,
                phase,
                target,
                "operation rejected or failed (diagnostic detail redacted by secret filter)",
            );
        }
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
        let expected_uid = current_euid();

        if let Ok(meta) = fs::symlink_metadata(&rotated_path) {
            rotated_backup_present = true;
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                errors.push(format!(
                    "rotated audit segment is not a regular file: {}",
                    rotated_path.display()
                ));
            } else if meta.uid() != expected_uid {
                errors.push(format!(
                    "rotated audit segment owner uid={} does not match current euid={}",
                    meta.uid(),
                    expected_uid
                ));
            } else if (meta.mode() & 0o077) != 0 {
                errors.push(format!(
                    "rotated audit segment has unsafe permissions (mode={:o}, expected 0600)",
                    meta.mode() & 0o777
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
            if rotated_backup_present {
                errors.push(
                    "active audit log is missing while rotated backup segment (.1) exists"
                        .to_string(),
                );
            }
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
        } else if meta.uid() != expected_uid {
            errors.push(format!(
                "active audit log owner uid={} does not match current euid={}",
                meta.uid(),
                expected_uid
            ));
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

    fn lock_path(&self) -> PathBuf {
        let mut s = self.path.as_os_str().to_os_string();
        s.push(".lock");
        PathBuf::from(s)
    }
}

struct AuditLockGuard(File);

impl Drop for AuditLockGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is still open while `Drop::drop` runs, so unlocking its fd is valid.
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn acquire_audit_lock(lock_path: &Path) -> Result<AuditLockGuard> {
    let expected_uid = current_euid();
    if let Ok(meta) = fs::symlink_metadata(lock_path) {
        let ft = meta.file_type();
        if ft.is_symlink() || ft.is_fifo() || !ft.is_file() {
            return Err(SentinelError::Security(format!(
                "refusing non-regular audit lockfile: {}",
                lock_path.display()
            )));
        }
        if meta.uid() != expected_uid {
            return Err(SentinelError::Security(format!(
                "audit lockfile owner uid={} does not match current euid={}",
                meta.uid(),
                expected_uid
            )));
        }
        if (meta.mode() & 0o077) != 0 {
            return Err(SentinelError::Security(format!(
                "audit lockfile has unsafe mode {:o} (must be 0600)",
                meta.mode() & 0o777
            )));
        }
    }

    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(lock_path)?;

    let meta = file.metadata()?;
    if !meta.file_type().is_file() || meta.uid() != expected_uid {
        return Err(SentinelError::Security(format!(
            "invalid audit lockfile descriptor: {}",
            lock_path.display()
        )));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;

    // SAFETY: `file.as_raw_fd()` is a valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(SentinelError::Audit(format!(
            "failed to acquire exclusive lock on audit lockfile: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(AuditLockGuard(file))
}

fn open_audit_file_append(path: &Path) -> Result<File> {
    let expected_uid = current_euid();
    if let Ok(meta) = fs::symlink_metadata(path) {
        let ft = meta.file_type();
        if ft.is_symlink() || ft.is_fifo() || !ft.is_file() {
            return Err(SentinelError::Security(format!(
                "refusing non-regular audit log path: {}",
                path.display()
            )));
        }
        if meta.uid() != expected_uid {
            return Err(SentinelError::Security(format!(
                "refusing audit log owned by uid={} (expected euid={}): {}",
                meta.uid(),
                expected_uid,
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
    if meta.uid() != expected_uid {
        return Err(SentinelError::Security(format!(
            "opened audit descriptor owned by uid={} (expected euid={}): {}",
            meta.uid(),
            expected_uid,
            path.display()
        )));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(file)
}

fn open_audit_file_readonly(path: &Path) -> Result<(File, u64)> {
    let expected_uid = current_euid();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    let ft = meta.file_type();
    if ft.is_symlink() || ft.is_fifo() || !ft.is_file() {
        return Err(SentinelError::Security(format!(
            "audit file is not regular: {}",
            path.display()
        )));
    }
    if meta.uid() != expected_uid {
        return Err(SentinelError::Security(format!(
            "audit file owner uid={} does not match current euid={}",
            meta.uid(),
            expected_uid
        )));
    }
    if (meta.mode() & 0o077) != 0 {
        return Err(SentinelError::Security(format!(
            "audit file has unsafe mode {:o}",
            meta.mode() & 0o777
        )));
    }
    if meta.len() > MAX_AUDIT_FILE_BYTES {
        return Err(SentinelError::Audit(format!(
            "audit file {} exceeds maximum verifiable size ({} bytes)",
            path.display(),
            MAX_AUDIT_FILE_BYTES
        )));
    }
    Ok((file, meta.len()))
}

fn ensure_safe_rotation_target(rotated: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(rotated) {
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            return Err(SentinelError::Security(format!(
                "refusing rotation onto non-regular backup path: {}",
                rotated.display()
            )));
        }
        if meta.uid() != current_euid() {
            return Err(SentinelError::Security(format!(
                "refusing rotation onto backup owned by uid={}: {}",
                meta.uid(),
                rotated.display()
            )));
        }
    }
    Ok(())
}

fn read_bounded_line<R: BufRead>(reader: &mut R, buf: &mut Vec<u8>) -> Result<Option<String>> {
    buf.clear();
    let n = reader
        .take((MAX_AUDIT_LINE_BYTES + 1) as u64)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > MAX_AUDIT_LINE_BYTES {
        return Err(SentinelError::Audit(format!(
            "audit record line exceeds maximum length ({MAX_AUDIT_LINE_BYTES} bytes)"
        )));
    }
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    let line = String::from_utf8(buf.clone())
        .map_err(|e| SentinelError::Audit(format!("non-UTF-8 audit record: {e}")))?;
    Ok(Some(line))
}

fn read_tail_state(path: &Path) -> Result<(u64, String, u64)> {
    let (file, len) = open_audit_file_readonly(path)?;
    if len == 0 {
        return Ok((0, GENESIS_HASH.to_string(), 0));
    }

    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let mut last_seq = 0u64;
    let mut last_hash = GENESIS_HASH.to_string();
    let mut line_no = 0usize;

    while let Some(line) = read_bounded_line(&mut reader, &mut line_buf)? {
        line_no += 1;
        if line.trim().is_empty() {
            return Err(SentinelError::Audit(format!(
                "audit log contains blank line at line {line_no}"
            )));
        }
        let rec: AuditRecord = serde_json::from_str(&line).map_err(|e| {
            SentinelError::Audit(format!(
                "corrupt or torn audit record at line {line_no}: {e}"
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
    let (file, _) = match open_audit_file_readonly(path) {
        Ok(v) => v,
        Err(e) => {
            errors.push(format!("{}: {e}", path.display()));
            return Ok((0, *expected_seq, expected_prev_hash.clone()));
        }
    };
    let mut reader = BufReader::new(file);
    let mut line_buf = Vec::new();
    let mut count = 0u64;
    let mut line_no = 0usize;

    loop {
        line_no += 1;
        let line = match read_bounded_line(&mut reader, &mut line_buf) {
            Ok(Some(l)) => l,
            Ok(None) => break,
            Err(e) => {
                errors.push(format!("{}:{}: {e}", path.display(), line_no));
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

fn has_bounded_key_marker(lower: &str, marker: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut search_start = 0;
    while let Some(pos) = lower[search_start..].find(marker) {
        let abs = search_start + pos;
        let boundary_ok =
            abs == 0 || !bytes[abs - 1].is_ascii_alphanumeric() && bytes[abs - 1] != b'_';
        if boundary_ok {
            return true;
        }
        search_start = abs + 1;
    }
    false
}

/// Detect obvious credential or private-key material before it can reach an audit sink.
pub fn looks_like_secret(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    const UNCONDITIONAL_MARKERS: &[&str] = &[
        "-----begin private key-----",
        "-----begin encrypted private key-----",
        "-----begin rsa private key-----",
        "-----begin ec private key-----",
        "-----begin dsa private key-----",
        "-----begin openssh private key-----",
        "-----begin pgp private key block-----",
        "authorization: bearer",
        "ghp_",
        "github_pat_",
    ];
    if UNCONDITIONAL_MARKERS.iter().any(|m| lower.contains(m)) {
        return true;
    }
    const BOUNDED_KEY_MARKERS: &[&str] = &[
        "pin=",
        "pin:",
        "puk=",
        "puk:",
        "password=",
        "password:",
        "passwd=",
        "secret=",
        "token=",
        "bearer ",
    ];
    BOUNDED_KEY_MARKERS
        .iter()
        .any(|m| has_bounded_key_marker(&lower, m))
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
    use crate::security::PrivateTempDir;
    use std::os::unix::fs::symlink;

    #[test]
    fn records_and_verifies_hash_chain() {
        let dir = PrivateTempDir::new("sentinel-audit-chain").unwrap();
        let path = dir.path().join("security_audit.jsonl");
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
        assert!(report.valid);
        assert_eq!(report.record_count, 2);
        assert_eq!(report.last_seq, 2);
        assert_eq!(report.head_hash, r2.event_hash);
    }

    #[test]
    fn detects_tampering_in_chain() {
        let dir = PrivateTempDir::new("sentinel-audit-tamper").unwrap();
        let path = dir.path().join("security_audit.jsonl");
        let sink = AuditSink::new(path.clone());

        sink.record("ssh.init_server", AuditPhase::Intent, "/etc/ssh", "step 1")
            .unwrap();
        sink.record(
            "ssh.init_server",
            AuditPhase::Completed,
            "/etc/ssh",
            "step 2",
        )
        .unwrap();

        let original = fs::read_to_string(&path).unwrap();
        let tampered = original.replace("step 1", "step X");
        fs::write(&path, tampered).unwrap();

        let report = sink.verify_chain().unwrap();
        assert!(!report.valid);
        assert!(!report.errors.is_empty());
    }

    #[test]
    fn rejects_secret_material_and_symlinks_without_false_positives() {
        let dir = PrivateTempDir::new("sentinel-audit-sec").unwrap();
        let path = dir.path().join("security_audit.jsonl");
        let sink = AuditSink::new(path.clone());

        assert!(
            sink.record("card.pin_change", AuditPhase::Intent, "cac", "pin=123456")
                .is_err()
        );
        assert!(
            sink.record(
                "card.pin_change",
                AuditPhase::Intent,
                "cac",
                "-----BEGIN ENCRYPTED PRIVATE KEY-----"
            )
            .is_err()
        );
        // Benign substring containing `pin=` inside another word must NOT false-positive.
        assert!(
            sink.record("doctor.check", AuditPhase::Info, "host", "spin=ok")
                .is_ok()
        );

        let target = dir.path().join("real.txt");
        fs::write(&target, b"real").unwrap();
        let sym = dir.path().join("sym_audit.jsonl");
        symlink(&target, &sym).unwrap();
        let sym_sink = AuditSink::new(sym);
        assert!(matches!(
            sym_sink.record("test.evt", AuditPhase::Info, "t", "d"),
            Err(SentinelError::Security(_))
        ));
    }

    #[test]
    fn rotates_with_tombstone_and_detects_missing_active_log() {
        let dir = PrivateTempDir::new("sentinel-audit-rotate").unwrap();
        let path = dir.path().join("security_audit.jsonl");
        let sink = AuditSink::with_max_bytes(path.clone(), 512);

        for i in 0..8 {
            sink.record(
                "trust.verify",
                AuditPhase::Info,
                "/usr/share/sentinel/pki/dod",
                &format!("validation pass number {i} with padding payload"),
            )
            .unwrap();
        }

        let report = sink.verify_chain().unwrap();
        assert!(report.valid, "errors: {:?}", report.errors);
        assert!(report.rotated_backup_present);
        assert!(report.rotated_backup_records > 0);
        assert!(report.record_count > 0);

        // Deleting active log while .1 exists must FAIL verification.
        fs::remove_file(&path).unwrap();
        let missing_rep = sink.verify_chain().unwrap();
        assert!(!missing_rep.valid);
        assert!(
            missing_rep
                .errors
                .iter()
                .any(|e| e.contains("active audit log is missing"))
        );
    }

    #[test]
    fn formats_known_unix_timestamps() {
        assert_eq!(format_unix_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_unix_rfc3339(1_735_689_600), "2025-01-01T00:00:00Z");
    }
}
