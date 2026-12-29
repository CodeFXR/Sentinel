//! Memory-hardened credential buffers, constant-time comparisons, terminal sanitization,
//! and symlink-refusing atomic file I/O primitives.

use crate::error::{Result, SentinelError};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroize;

/// Memory-hardened smart card PIN buffer.
///
/// Guarantees:
/// - Attempts `libc::mlock` on construction and records whether locking succeeded
///   (never silently assumes `mlock` worked).
/// - Always runs `zeroize()` strictly BEFORE `libc::munlock()` in both `scrub()`
///   and `Drop`, preventing plaintext PIN bytes from swapping to disk before wipe.
/// - Redacts contents in both `Debug` and `Display`.
pub struct PinBuffer {
    bytes: Vec<u8>,
    mlock_active: bool,
}

impl PinBuffer {
    /// Construct a `PinBuffer` from owned bytes and attempt to lock its backing pages in RAM.
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        let mut mlock_active = false;
        if bytes.capacity() > 0 {
            // SAFETY: `bytes.as_ptr()` is valid for `bytes.capacity()` bytes while `bytes` is live
            // and is unlocked only after zeroization in `scrub()` / `Drop` before deallocation.
            let rc =
                unsafe { libc::mlock(bytes.as_ptr().cast::<libc::c_void>(), bytes.capacity()) };
            mlock_active = rc == 0;
        }
        Self {
            bytes,
            mlock_active,
        }
    }

    /// Return true if `mlock` succeeded in pinning this buffer's memory pages.
    pub fn is_mlocked(&self) -> bool {
        self.mlock_active
    }

    /// Return the PIN length in bytes.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Return true if the buffer is empty or has been scrubbed.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Validate NIST SP 800-73-4 PIV Application PIN rules (6 to 8 ASCII digits).
    pub fn is_valid_piv_pin(&self) -> bool {
        (6..=8).contains(&self.bytes.len()) && self.bytes.iter().all(|b| b.is_ascii_digit())
    }

    /// Validate legacy DoD CAC-II PIN rules (4 to 8 ASCII digits).
    pub fn is_valid_legacy_cac_pin(&self) -> bool {
        (4..=8).contains(&self.bytes.len()) && self.bytes.iter().all(|b| b.is_ascii_digit())
    }

    /// Expose raw bytes strictly for immediate in-process APDU/PKCS#11 transmission.
    pub fn expose_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Deterministically overwrite all PIN bytes before unlocking physical memory pages.
    pub fn scrub(&mut self) {
        let ptr = self.bytes.as_ptr();
        let cap = self.bytes.capacity();

        // Wipe plaintext bytes strictly BEFORE calling `munlock`.
        self.bytes.zeroize();

        if self.mlock_active && cap > 0 {
            // SAFETY: `ptr` and `cap` match the allocation locked in `from_bytes` and
            // `zeroize()` on `Vec<u8>` preserves allocation capacity without reallocating.
            unsafe {
                libc::munlock(ptr.cast::<libc::c_void>(), cap);
            }
            self.mlock_active = false;
        }
    }
}

impl Drop for PinBuffer {
    fn drop(&mut self) {
        self.scrub();
    }
}

impl fmt::Debug for PinBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<PinBuffer [REDACTED]>")
    }
}

impl fmt::Display for PinBuffer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<PinBuffer [REDACTED]>")
    }
}

/// Constant-time byte slice equality check.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Strip ASCII and C1 control characters from untrusted strings before terminal or log output.
pub fn sanitize_terminal(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            let cp = c as u32;
            if cp < 0x20 || (0x7F..=0x9F).contains(&cp) {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Atomically write `content` to `target_path` with explicit Unix `mode`, refusing symlinks.
///
/// Creates an exclusive temporary file (`O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC`) in
/// the target directory, writes and fsyncs all bytes, sets exact permissions, and swaps it
/// into place with `rename`. Rejects if `target_path` is already a symlink.
pub fn write_file_atomic(target_path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let parent = target_path.parent().ok_or_else(|| {
        SentinelError::InvalidInput(format!(
            "target path has no parent directory: {}",
            target_path.display()
        ))
    })?;

    if let Ok(meta) = fs::symlink_metadata(target_path) {
        if meta.file_type().is_symlink() {
            return Err(SentinelError::Security(format!(
                "refusing to overwrite symlink target: {}",
                target_path.display()
            )));
        }
    }

    fs::create_dir_all(parent)?;

    let pid = std::process::id();
    let base_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SentinelError::InvalidInput("invalid target filename".to_string()))?;

    let mut temp_path = None;
    let mut file: Option<File> = None;
    for attempt in 0..32u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate = parent.join(format!(".{base_name}.sentinel-{pid}-{nanos}-{attempt}.tmp"));
        let res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&candidate);
        match res {
            Ok(f) => {
                temp_path = Some(candidate);
                file = Some(f);
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(SentinelError::Io(e)),
        }
    }

    let (tmp, mut f) = match (temp_path, file) {
        (Some(p), Some(f)) => (p, f),
        _ => {
            return Err(SentinelError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                "failed to allocate unique temporary file",
            )));
        }
    };

    let write_res = (|| -> Result<()> {
        f.write_all(content)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    drop(f);

    if let Err(err) = fs::rename(&tmp, target_path) {
        let _ = fs::remove_file(&tmp);
        return Err(SentinelError::Io(err));
    }

    Ok(())
}

/// Verify that a privileged shared library path is canonical, regular, root-owned,
/// non-group/world-writable, and inside trusted system library directories.
pub fn validate_trusted_system_library(raw_path: &str) -> Result<String> {
    if raw_path.is_empty()
        || raw_path
            .bytes()
            .any(|b| b < 0x20 || b == 0x7F || matches!(b, b';' | b'`' | b'$' | b'"' | b'\''))
    {
        return Err(SentinelError::Security(
            "library path contains forbidden control or shell characters".to_string(),
        ));
    }
    if !raw_path.starts_with('/') || raw_path.split('/').any(|seg| seg == "..") {
        return Err(SentinelError::Security(
            "library path must be absolute without '..' traversal".to_string(),
        ));
    }

    let canonical = fs::canonicalize(raw_path).map_err(|e| {
        SentinelError::Security(format!(
            "cannot canonicalize library path '{raw_path}': {e}"
        ))
    })?;
    let canon_str = canonical.to_string_lossy().to_string();

    const ALLOWED_PREFIXES: &[&str] = &[
        "/usr/lib/",
        "/usr/lib64/",
        "/lib/",
        "/lib64/",
        "/usr/local/lib/",
        "/usr/local/lib64/",
    ];
    if !ALLOWED_PREFIXES.iter().any(|p| canon_str.starts_with(p)) {
        return Err(SentinelError::Security(format!(
            "library path outside trusted system directories: {canon_str}"
        )));
    }

    let meta = fs::metadata(&canonical)?;
    if !meta.is_file() {
        return Err(SentinelError::Security(format!(
            "library path is not a regular file: {canon_str}"
        )));
    }
    if meta.uid() != 0 {
        return Err(SentinelError::Security(format!(
            "library path is not root-owned (uid={}): {canon_str}",
            meta.uid()
        )));
    }
    if (meta.mode() & 0o022) != 0 {
        return Err(SentinelError::Security(format!(
            "library path is group- or world-writable (mode={:o}): {canon_str}",
            meta.mode() & 0o777
        )));
    }

    Ok(canon_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn pin_buffer_redacts_and_scrubs_cleanly() {
        let mut pin = PinBuffer::from_bytes(b"123456".to_vec());
        assert_eq!(pin.len(), 6);
        assert!(pin.is_valid_piv_pin());
        assert!(pin.is_valid_legacy_cac_pin());
        assert_eq!(format!("{pin:?}"), "<PinBuffer [REDACTED]>");
        assert_eq!(format!("{pin}"), "<PinBuffer [REDACTED]>");
        assert_eq!(pin.expose_bytes(), b"123456");

        pin.scrub();
        assert!(pin.is_empty());
        assert!(!pin.is_mlocked());
        assert!(!pin.is_valid_piv_pin());
    }

    #[test]
    fn pin_validation_distinguishes_piv_and_legacy_cac() {
        let short_cac = PinBuffer::from_bytes(b"1234".to_vec());
        assert!(!short_cac.is_valid_piv_pin());
        assert!(short_cac.is_valid_legacy_cac_pin());

        let alpha = PinBuffer::from_bytes(b"1234ab".to_vec());
        assert!(!alpha.is_valid_piv_pin());
        assert!(!alpha.is_valid_legacy_cac_pin());
    }

    #[test]
    fn sanitize_terminal_strips_escape_and_control_bytes() {
        let dirty = "\x1b[31mEvil\x07\nLine\u{9b}";
        let clean = sanitize_terminal(dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\u{9b}'));
    }

    #[test]
    fn write_file_atomic_refuses_symlinks_and_sets_mode() {
        let dir = std::env::temp_dir().join(format!("sentinel-sec-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let target = dir.join("secret.conf");
        write_file_atomic(&target, b"hello", 0o600).unwrap();
        let meta = fs::metadata(&target).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(fs::read(&target).unwrap(), b"hello");

        let link = dir.join("link.conf");
        symlink(&target, &link).unwrap();
        let err = write_file_atomic(&link, b"overwrite", 0o600).unwrap_err();
        assert!(matches!(err, SentinelError::Security(_)));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn trusted_library_validator_rejects_bad_prefixes() {
        assert!(validate_trusted_system_library("/usr/libevil/foo.so").is_err());
        assert!(validate_trusted_system_library("relative/foo.so").is_err());
        assert!(validate_trusted_system_library("/usr/lib64/../tmp/foo.so").is_err());
    }
}
