//! Memory-hardened credential buffers, constant-time comparisons, terminal sanitization,
//! trusted binary/library validation, and `openat`/`renameat` symlink-refusing atomic I/O.

use crate::error::{Result, SentinelError};
use std::ffi::CString;
use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering, compiler_fence};
use zeroize::Zeroize;

static TEMP_DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

/// RAII private `0700` temporary directory created atomically with `mkdir` (never
/// reuses an existing directory or follows a pre-created symlink in `/tmp`).
pub struct PrivateTempDir {
    path: PathBuf,
}

impl PrivateTempDir {
    /// Create a new private `0700` directory under `std::env::temp_dir()`.
    pub fn new(prefix: &str) -> Result<Self> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for attempt in 0..64u32 {
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let seq = TEMP_DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{pid}-{nanos}-{seq}-{attempt}"));
            match DirBuilder::new().mode(0o700).create(&candidate) {
                Ok(()) => return Ok(Self { path: candidate }),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(SentinelError::Io(e)),
            }
        }
        Err(SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::AlreadyExists,
            "failed to allocate unique private temporary directory",
        )))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for PrivateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Reject if `path` exists and is a symbolic link.
pub fn ensure_not_symlink(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(SentinelError::Security(format!(
                "refusing to traverse or overwrite symbolic link: {}",
                path.display()
            )));
        }
    }
    Ok(())
}

/// Maximum accepted PIN/passphrase length in bytes (prevents silent truncation).
pub const MAX_PIN_BYTES: usize = 128;

/// Page-isolated, memory-hardened smart card PIN buffer.
///
/// Guarantees:
/// - Backed by a dedicated anonymous `mmap` page (never shares a 4 KiB page with
///   other `PinBuffer` instances, so dropping one PIN buffer can never `munlock`
///   another live PIN buffer).
/// - Attempts `libc::mlock` and Linux `MADV_DONTDUMP` immediately on allocation
///   and records accurately whether `mlock` succeeded.
/// - Supports incremental byte-by-byte writes directly into locked memory without
///   reallocation.
/// - Always runs volatile `zeroize()` over the entire mapped page strictly BEFORE
///   `libc::munlock()` and `libc::munmap()` in both `scrub()` and `Drop`.
/// - Redacts contents in both `Debug` and `Display`.
pub struct PinBuffer {
    ptr: *mut u8,
    map_len: usize,
    len: usize,
    max_len: usize,
    mlock_active: bool,
    dontdump_active: bool,
}

// SAFETY: `PinBuffer` uniquely owns its anonymous `mmap` region with no aliasing.
unsafe impl Send for PinBuffer {}

fn os_page_size() -> usize {
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
    let ps = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if ps > 0 { ps as usize } else { 4096 }
}

impl PinBuffer {
    /// Allocate an empty, page-isolated, pre-`mlock`'d `PinBuffer` holding up to `max_len` bytes.
    pub fn new_locked_capacity(max_len: usize) -> Result<Self> {
        let page_size = os_page_size().max(4096);
        let capped_max = max_len.clamp(1, page_size);

        // SAFETY: Anonymous private mapping with valid non-zero page size.
        let raw_ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw_ptr == libc::MAP_FAILED || raw_ptr.is_null() {
            return Err(SentinelError::Io(std::io::Error::last_os_error()));
        }

        // SAFETY: `raw_ptr` is a freshly mapped writable page of `page_size` bytes.
        let mlock_active = unsafe { libc::mlock(raw_ptr, page_size) == 0 };

        #[cfg(target_os = "linux")]
        let dontdump_active =
            unsafe { libc::madvise(raw_ptr, page_size, libc::MADV_DONTDUMP) == 0 };
        #[cfg(not(target_os = "linux"))]
        let dontdump_active = false;

        Ok(Self {
            ptr: raw_ptr.cast::<u8>(),
            map_len: page_size,
            len: 0,
            max_len: capped_max,
            mlock_active,
            dontdump_active,
        })
    }

    /// Construct a page-isolated `PinBuffer` from borrowed bytes, failing closed on `mmap` error
    /// or overlong input (never silently truncates).
    pub fn try_from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_PIN_BYTES {
            return Err(SentinelError::InvalidInput(format!(
                "PIN input exceeds maximum length of {MAX_PIN_BYTES} bytes"
            )));
        }
        let mut buf = Self::new_locked_capacity(bytes.len().max(16))?;
        if !bytes.is_empty() {
            // SAFETY: `buf.ptr` is valid for `buf.map_len >= buf.max_len >= bytes.len()` bytes.
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), buf.ptr, bytes.len());
            }
            buf.len = bytes.len();
        }
        Ok(buf)
    }

    /// Clone a `PinBuffer` directly from one `mlock`ed page to another without heap intermediates.
    pub fn try_clone(&self) -> Result<Self> {
        if self.ptr.is_null() {
            return Err(SentinelError::Security(
                "cannot clone scrubbed PinBuffer".to_string(),
            ));
        }
        Self::try_from_bytes(self.expose_bytes())
    }

    /// Construct a page-isolated `PinBuffer` from owned bytes and immediately zeroize the source `Vec`.
    pub fn from_bytes(mut bytes: Vec<u8>) -> Self {
        let res = Self::try_from_bytes(&bytes);
        bytes.zeroize();
        match res {
            Ok(buf) => buf,
            Err(_) => Self {
                ptr: std::ptr::null_mut(),
                map_len: 0,
                len: 0,
                max_len: 0,
                mlock_active: false,
                dontdump_active: false,
            },
        }
    }

    /// Append a single byte directly into locked memory without heap reallocation.
    pub fn push_byte(&mut self, byte: u8) -> Result<()> {
        if self.ptr.is_null() {
            return Err(SentinelError::Security(
                "PinBuffer is scrubbed or uninitialized".to_string(),
            ));
        }
        if self.len >= self.max_len {
            return Err(SentinelError::InvalidInput(format!(
                "PIN input exceeds maximum length of {} bytes",
                self.max_len
            )));
        }
        // SAFETY: `self.len < self.max_len <= self.map_len` and `self.ptr` is non-null.
        unsafe {
            self.ptr.add(self.len).write(byte);
        }
        self.len += 1;
        Ok(())
    }

    /// Strip trailing CR (`\r`) and LF (`\n`) bytes only (preserving spaces so invalid
    /// whitespace is caught by digit validation), zeroing removed bytes immediately.
    pub fn trim_trailing_crlf(&mut self) {
        if self.ptr.is_null() {
            return;
        }
        while self.len > 0 {
            // SAFETY: `self.len - 1 < self.map_len`.
            let last = unsafe { self.ptr.add(self.len - 1).read() };
            if matches!(last, b'\r' | b'\n') {
                unsafe {
                    std::ptr::write_volatile(self.ptr.add(self.len - 1), 0u8);
                }
                self.len -= 1;
            } else {
                break;
            }
        }
    }

    /// Expose raw PIN bytes strictly for short-lived FFI/APDU construction.
    pub fn expose_bytes(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            return &[];
        }
        // SAFETY: `self.ptr` is valid for `self.len <= self.map_len` initialized bytes.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Length of the stored PIN in bytes.
    pub fn len(&self) -> usize {
        self.len
    }

    /// True if no PIN bytes are present.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Whether `libc::mlock` succeeded for this buffer's dedicated page.
    pub fn is_mlocked(&self) -> bool {
        self.mlock_active
    }

    /// Whether Linux `MADV_DONTDUMP` succeeded for this buffer's dedicated page.
    pub fn is_dontdump_active(&self) -> bool {
        self.dontdump_active
    }

    /// Validate NIST SP 800-73-4 PIV / DoD CAC PIN syntax (6 to 8 ASCII digits).
    pub fn is_valid_piv_pin(&self) -> bool {
        let b = self.expose_bytes();
        (6..=8).contains(&b.len()) && b.iter().all(u8::is_ascii_digit)
    }

    /// Validate legacy CAC-II PIN syntax (4 to 8 ASCII digits).
    pub fn is_valid_legacy_cac_pin(&self) -> bool {
        let b = self.expose_bytes();
        (4..=8).contains(&b.len()) && b.iter().all(u8::is_ascii_digit)
    }

    /// Immediately zeroize the entire backing page BEFORE unlocking and unmapping.
    pub fn scrub(&mut self) {
        if !self.ptr.is_null() && self.map_len > 0 {
            // SAFETY: `self.ptr` is a valid writable anonymous mapping of `self.map_len` bytes.
            unsafe {
                let slice = std::slice::from_raw_parts_mut(self.ptr, self.map_len);
                slice.zeroize();
                compiler_fence(Ordering::SeqCst);
                if self.mlock_active {
                    let _ = libc::munlock(self.ptr.cast::<libc::c_void>(), self.map_len);
                    self.mlock_active = false;
                }
                let _ = libc::munmap(self.ptr.cast::<libc::c_void>(), self.map_len);
            }
            self.ptr = std::ptr::null_mut();
            self.map_len = 0;
        }
        self.len = 0;
        self.mlock_active = false;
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

/// Constant-time byte-slice equality (mitigates timing side channels on hashes/digests/PINs).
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

/// Strip ANSI escape sequences, C0/C1 control characters, and Unicode bidirectional
/// override characters from untrusted inputs (card CNs, UPNs, filenames, subprocess output).
pub fn sanitize_terminal(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Skip CSI (`ESC [`) or OSC (`ESC ]`) sequence payloads where recognizable.
            if matches!(chars.peek(), Some('[' | ']')) {
                let _ = chars.next();
                while let Some(&nc) = chars.peek() {
                    let _ = chars.next();
                    if nc == '\x07' || ('@'..='~').contains(&nc) {
                        break;
                    }
                }
            }
            continue;
        }
        let code = c as u32;
        let is_bidi = matches!(
            code,
            0x200E | 0x200F | 0x061C | 0x202A..=0x202E | 0x2066..=0x2069
        );
        if code < 0x20 || code == 0x7F || (0x80..=0x9F).contains(&code) || is_bidi {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

/// Open a regular file once with `O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`, verify `S_ISREG`
/// via `fstat`, and read at most `max_bytes` (eliminating symlink/FIFO/size TOCTOU races).
pub fn read_regular_file_fd_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                SentinelError::Security(format!(
                    "refusing to read symbolic link: {}",
                    path.display()
                ))
            } else {
                SentinelError::Io(e)
            }
        })?;

    let meta = file.metadata()?;
    let ft = meta.file_type();
    if ft.is_symlink() || ft.is_fifo() || !ft.is_file() {
        return Err(SentinelError::Security(format!(
            "refusing to read non-regular file: {}",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(SentinelError::Security(format!(
            "file {} exceeds maximum permitted size ({} bytes)",
            path.display(),
            max_bytes
        )));
    }

    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes as usize));
    let mut reader = file.take(max_bytes.saturating_add(1));
    reader.read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(SentinelError::Security(format!(
            "file {} grew past maximum permitted size ({} bytes)",
            path.display(),
            max_bytes
        )));
    }
    Ok(buf)
}

/// Ensure every component of `dir` exists and that no newly created or final component
/// is a symlink, returning an open `O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC` directory fd.
fn open_or_create_parent_dir_pinned(parent: &Path) -> Result<OwnedFd> {
    if parent.as_os_str().is_empty() {
        return open_dir_nofollow(Path::new("."));
    }

    // Check existing ancestors and create missing tail directories safely.
    let mut accum = PathBuf::new();
    for comp in parent.components() {
        match comp {
            Component::RootDir => accum.push(Path::new("/")),
            Component::CurDir => {
                if accum.as_os_str().is_empty() {
                    accum.push(".");
                }
            }
            Component::ParentDir => {
                return Err(SentinelError::Security(format!(
                    "refusing parent directory containing '..' traversal: {}",
                    parent.display()
                )));
            }
            Component::Normal(seg) => {
                accum.push(seg);
                match fs::symlink_metadata(&accum) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            return Err(SentinelError::Security(format!(
                                "refusing to traverse symbolic link directory: {}",
                                accum.display()
                            )));
                        }
                        if !meta.file_type().is_dir() {
                            return Err(SentinelError::Security(format!(
                                "path component is not a directory: {}",
                                accum.display()
                            )));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        fs::create_dir(&accum)?;
                    }
                    Err(e) => return Err(SentinelError::Io(e)),
                }
            }
            Component::Prefix(_) => {
                return Err(SentinelError::InvalidInput(
                    "unsupported path prefix".into(),
                ));
            }
        }
    }

    open_dir_nofollow(parent)
}

fn open_dir_nofollow(dir: &Path) -> Result<OwnedFd> {
    let c_dir = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| SentinelError::InvalidInput("directory path contains NUL byte".into()))?;
    // SAFETY: `c_dir` is a valid NUL-terminated path; returned fd is immediately checked and wrapped in `OwnedFd`.
    let fd = unsafe {
        libc::open(
            c_dir.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ELOOP) {
            return Err(SentinelError::Security(format!(
                "refusing symlinked parent directory: {}",
                dir.display()
            )));
        }
        return Err(SentinelError::Io(err));
    }
    // SAFETY: `fd >= 0` is freshly opened and exclusively owned.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Atomically write `content` to `target_path` with permissions `mode` using a pinned
/// `O_DIRECTORY | O_NOFOLLOW` parent fd, `openat(O_CREAT|O_EXCL|O_NOFOLLOW)`, `fchmod`,
/// `fsync`, `renameat`, and parent-directory `fsync`. Refuses symlinks at parent or target.
pub fn write_file_atomic(target_path: &Path, content: &[u8], mode: u32) -> Result<()> {
    let parent = target_path.parent().ok_or_else(|| {
        SentinelError::InvalidInput(format!(
            "target path has no parent directory: {}",
            target_path.display()
        ))
    })?;
    let base_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SentinelError::InvalidInput("invalid target filename".to_string()))?;
    if base_name.contains('/') || base_name == "." || base_name == ".." {
        return Err(SentinelError::Security(format!(
            "invalid target filename: {base_name}"
        )));
    }

    let dir_fd = open_or_create_parent_dir_pinned(parent)?;

    // Reject if the target leaf inside `dir_fd` is already a symlink.
    let c_base = CString::new(base_name)
        .map_err(|_| SentinelError::InvalidInput("target filename contains NUL".into()))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_base.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        return Err(SentinelError::Security(format!(
            "refusing to overwrite symlink target: {}",
            target_path.display()
        )));
    }

    let pid = std::process::id();
    let mut tmp_c_name: Option<CString> = None;
    let mut tmp_file: Option<File> = None;
    for attempt in 0..32u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let candidate_name = format!(".{base_name}.sentinel-{pid}-{nanos}-{attempt}.tmp");
        let c_cand = CString::new(candidate_name)
            .map_err(|_| SentinelError::InvalidInput("temp filename contains NUL".into()))?;
        // SAFETY: Valid directory fd and NUL-terminated leaf filename.
        let fd = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                c_cand.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode as libc::mode_t,
            )
        };
        if fd >= 0 {
            tmp_c_name = Some(c_cand);
            // SAFETY: `fd` is freshly created and exclusively owned.
            tmp_file = Some(unsafe { File::from_raw_fd(fd) });
            break;
        }
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::AlreadyExists {
            continue;
        }
        return Err(SentinelError::Io(err));
    }

    let (c_tmp, mut f) = match (tmp_c_name, tmp_file) {
        (Some(n), Some(f)) => (n, f),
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
        drop(f);
        unsafe {
            let _ = libc::unlinkat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(err);
    }
    drop(f);

    // Re-verify target leaf is not a symlink right before renameat.
    let stat_rc2 = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_base.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc2 == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        unsafe {
            let _ = libc::unlinkat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(SentinelError::Security(format!(
            "refusing to overwrite symlink target: {}",
            target_path.display()
        )));
    }

    // SAFETY: Both filenames are relative to the same pinned directory fd `dir_fd`.
    let rename_rc = unsafe {
        libc::renameat(
            dir_fd.as_raw_fd(),
            c_tmp.as_ptr(),
            dir_fd.as_raw_fd(),
            c_base.as_ptr(),
        )
    };
    if rename_rc != 0 {
        let err = std::io::Error::last_os_error();
        unsafe {
            let _ = libc::unlinkat(dir_fd.as_raw_fd(), c_tmp.as_ptr(), 0);
        }
        return Err(SentinelError::Io(err));
    }

    // Best-effort fsync on parent directory fd so rename durability survives crash.
    unsafe {
        let _ = libc::fsync(dir_fd.as_raw_fd());
    }

    Ok(())
}

/// Verify that a privileged shared library path is canonical, regular, root-owned,
/// non-group/world-writable (including every ancestor directory up to `/`), free of
/// whitespace/control/metachars after canonicalization, and inside trusted system dirs.
pub fn validate_trusted_system_library(raw_path: &str) -> Result<String> {
    validate_clean_path_chars(raw_path, "library path")?;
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
    validate_clean_path_chars(&canon_str, "canonical library path")?;

    const ALLOWED_PREFIXES: &[&str] = &["/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/"];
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

    // Verify every ancestor directory from parent up to `/` is root-owned and non-group/world-writable.
    let mut ancestor = canonical.parent();
    while let Some(dir) = ancestor {
        let dir_meta = fs::metadata(dir)?;
        if dir_meta.uid() != 0 {
            return Err(SentinelError::Security(format!(
                "library ancestor directory {} is not root-owned (uid={})",
                dir.display(),
                dir_meta.uid()
            )));
        }
        if (dir_meta.mode() & 0o022) != 0 {
            return Err(SentinelError::Security(format!(
                "library ancestor directory {} is group- or world-writable (mode={:o})",
                dir.display(),
                dir_meta.mode() & 0o777
            )));
        }
        ancestor = dir.parent();
    }

    Ok(canon_str)
}

fn validate_clean_path_chars(path: &str, label: &str) -> Result<()> {
    if path.is_empty()
        || path.bytes().any(|b| {
            b <= 0x20 || b == 0x7F || matches!(b, b';' | b'`' | b'$' | b'"' | b'\'' | b'#' | b'\\')
        })
    {
        return Err(SentinelError::Security(format!(
            "{label} contains forbidden whitespace, control, or shell characters"
        )));
    }
    Ok(())
}

/// Resolve an OS system executable strictly from fixed absolute system paths (never `$PATH`).
pub fn resolve_system_binary(candidates: &[&str]) -> Result<PathBuf> {
    const TRUSTED_BIN_PREFIXES: &[&str] = &[
        "/usr/bin/",
        "/usr/sbin/",
        "/bin/",
        "/sbin/",
        "/usr/libexec/",
        "/usr/lib/cargo/bin/",
        "/usr/lib/x86_64-linux-gnu/sssd/",
        "/usr/lib/aarch64-linux-gnu/sssd/",
    ];
    for cand in candidates {
        if !cand.starts_with('/') {
            continue;
        }
        let p = Path::new(cand);
        let Ok(canon) = fs::canonicalize(p) else {
            continue;
        };
        let canon_str = canon.to_string_lossy();
        if !TRUSTED_BIN_PREFIXES
            .iter()
            .any(|pref| canon_str.starts_with(pref))
        {
            continue;
        }
        if let Ok(meta) = fs::metadata(&canon) {
            let uid_ok = crate::platform::current_euid() != 0 || meta.uid() == 0;
            if meta.is_file() && uid_ok && (meta.mode() & 0o022) == 0 && (meta.mode() & 0o111) != 0
            {
                return Ok(canon);
            }
        }
    }
    Err(SentinelError::Io(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        format!(
            "system executable not found among: {}",
            candidates.join(", ")
        ),
    )))
}

/// Safely remove a regular file pinned via `O_DIRECTORY | O_NOFOLLOW` parent fd and `unlinkat`,
/// refusing symbolic links or non-regular files. Returns `Ok(true)` if removed, `Ok(false)` if absent.
pub fn remove_file_pinned(target_path: &Path) -> Result<bool> {
    let parent = target_path.parent().ok_or_else(|| {
        SentinelError::InvalidInput(format!(
            "target path has no parent directory: {}",
            target_path.display()
        ))
    })?;
    let base_name = target_path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| SentinelError::InvalidInput("invalid target filename".to_string()))?;
    if base_name.contains('/') || base_name == "." || base_name == ".." {
        return Err(SentinelError::Security(format!(
            "invalid target filename: {base_name}"
        )));
    }

    let dir_fd = match open_dir_nofollow(parent) {
        Ok(fd) => fd,
        Err(SentinelError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };

    let c_base = CString::new(base_name)
        .map_err(|_| SentinelError::InvalidInput("target filename contains NUL".into()))?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let stat_rc = unsafe {
        libc::fstatat(
            dir_fd.as_raw_fd(),
            c_base.as_ptr(),
            &mut st,
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if stat_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == std::io::ErrorKind::NotFound {
            return Ok(false);
        }
        return Err(SentinelError::Io(err));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SentinelError::Security(format!(
            "refusing to unlink non-regular file or symbolic link: {}",
            target_path.display()
        )));
    }

    let rc = unsafe { libc::unlinkat(dir_fd.as_raw_fd(), c_base.as_ptr(), 0) };
    if rc != 0 {
        return Err(SentinelError::Io(std::io::Error::last_os_error()));
    }
    unsafe {
        let _ = libc::fsync(dir_fd.as_raw_fd());
    }
    Ok(true)
}

/// Verify that an existing directory and all its ancestor directories up to `/` are non-symlinks,
/// root-owned (`uid == 0`), and have zero forbidden permission bits set in `forbidden_mode_mask`.
pub fn verify_root_owned_dir_and_ancestors(dir: &Path, forbidden_mode_mask: u32) -> Result<()> {
    let mut cur = Some(dir);
    let mut is_leaf = true;
    while let Some(p) = cur {
        let meta = fs::symlink_metadata(p)?;
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(SentinelError::Security(format!(
                "path {} is not a real directory (symlink or non-dir refused)",
                p.display()
            )));
        }
        if meta.uid() != 0 {
            return Err(SentinelError::Security(format!(
                "directory {} is not root-owned (uid={})",
                p.display(),
                meta.uid()
            )));
        }
        let mask = if is_leaf { forbidden_mode_mask } else { 0o022 };
        if (meta.mode() & mask) != 0 {
            return Err(SentinelError::Security(format!(
                "directory {} has overly permissive mode {:o}",
                p.display(),
                meta.mode() & 0o777
            )));
        }
        is_leaf = false;
        cur = p.parent();
    }
    Ok(())
}

/// Build a `Command` targeting a resolved system executable with a clean `env_clear()`
/// environment containing ONLY sanitized `PATH` and `LC_ALL=C` (zero inherited loader,
/// OpenSSL, GIO/GTK, D-Bus, or p11-kit override variables).
pub fn sanitized_system_command(binary: &Path) -> Command {
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C");
    cmd
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn pin_buffer_redacts_isolates_pages_and_scrubs_cleanly() {
        let mut pin1 = PinBuffer::from_bytes(b"123456".to_vec());
        let mut pin2 = PinBuffer::from_bytes(b"654321".to_vec());
        assert_eq!(pin1.len(), 6);
        assert!(pin1.is_valid_piv_pin());
        assert!(pin1.is_valid_legacy_cac_pin());
        assert_eq!(format!("{pin1:?}"), "<PinBuffer [REDACTED]>");
        assert_eq!(format!("{pin1}"), "<PinBuffer [REDACTED]>");
        assert_eq!(pin1.expose_bytes(), b"123456");

        // Dropping pin2 must NOT affect pin1's dedicated page or bytes.
        let p1_locked_before = pin1.is_mlocked();
        pin2.scrub();
        drop(pin2);
        assert_eq!(pin1.is_mlocked(), p1_locked_before);
        assert_eq!(pin1.expose_bytes(), b"123456");

        pin1.scrub();
        assert!(pin1.is_empty());
        assert!(!pin1.is_mlocked());
        assert!(!pin1.is_valid_piv_pin());
    }

    #[test]
    fn pin_buffer_incremental_push_and_crlf_trim_preserve_spaces() {
        let mut pin = PinBuffer::new_locked_capacity(16).unwrap();
        for &b in b"123456 \r\n" {
            pin.push_byte(b).unwrap();
        }
        pin.trim_trailing_crlf();
        assert_eq!(pin.expose_bytes(), b"123456 ");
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
    fn sanitize_terminal_strips_escape_control_and_bidi_chars() {
        let dirty = "\x1b[31mEvil\x07\nLine\u{9b}\u{202E}spoof\u{2066}";
        let clean = sanitize_terminal(dirty);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\x07'));
        assert!(!clean.contains('\n'));
        assert!(!clean.contains('\u{9b}'));
        assert!(!clean.contains('\u{202E}'));
        assert!(!clean.contains('\u{2066}'));
    }

    #[test]
    fn write_file_atomic_refuses_symlinks_at_target_and_parent() {
        let tmp = PrivateTempDir::new("sentinel-sec-test").unwrap();
        let dir = tmp.path();

        let target = dir.join("secret.conf");
        write_file_atomic(&target, b"hello", 0o600).unwrap();
        let meta = fs::metadata(&target).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);
        assert_eq!(fs::read(&target).unwrap(), b"hello");

        let link = dir.join("link.conf");
        symlink(&target, &link).unwrap();
        let err = write_file_atomic(&link, b"overwrite", 0o600).unwrap_err();
        assert!(matches!(err, SentinelError::Security(_)));

        let real_sub = dir.join("real_sub");
        fs::create_dir(&real_sub).unwrap();
        let sym_sub = dir.join("sym_sub");
        symlink(&real_sub, &sym_sub).unwrap();
        let err_parent = write_file_atomic(&sym_sub.join("out.conf"), b"x", 0o600).unwrap_err();
        assert!(matches!(err_parent, SentinelError::Security(_)));
    }

    #[test]
    fn read_regular_file_fd_bounded_enforces_size_and_rejects_symlinks() {
        let tmp = PrivateTempDir::new("sentinel-read-test").unwrap();
        let f = tmp.path().join("data.txt");
        write_file_atomic(&f, b"0123456789", 0o600).unwrap();
        assert_eq!(read_regular_file_fd_bounded(&f, 10).unwrap(), b"0123456789");
        assert!(read_regular_file_fd_bounded(&f, 5).is_err());

        let link = tmp.path().join("link.txt");
        symlink(&f, &link).unwrap();
        assert!(matches!(
            read_regular_file_fd_bounded(&link, 100),
            Err(SentinelError::Security(_))
        ));
    }

    #[test]
    fn trusted_library_validator_rejects_bad_prefixes_and_spaces() {
        assert!(validate_trusted_system_library("/usr/libevil/foo.so").is_err());
        assert!(validate_trusted_system_library("/usr/local/lib/foo.so").is_err());
        assert!(validate_trusted_system_library("/usr/lib64/foo bar.so").is_err());
        assert!(validate_trusted_system_library("relative/foo.so").is_err());
        assert!(validate_trusted_system_library("/usr/lib64/../tmp/foo.so").is_err());
    }

    #[test]
    fn private_temp_dir_creates_0700_and_cleans_up_on_drop() {
        let path = {
            let tmp = PrivateTempDir::new("sentinel-priv-test").unwrap();
            let meta = fs::symlink_metadata(tmp.path()).unwrap();
            assert!(meta.file_type().is_dir());
            assert_eq!(meta.mode() & 0o777, 0o700);
            tmp.path().to_path_buf()
        };
        assert!(!path.exists());
    }

    #[test]
    fn pin_buffer_rejects_overlong_input_instead_of_truncating() {
        let overlong = vec![b'1'; MAX_PIN_BYTES + 1];
        assert!(PinBuffer::try_from_bytes(&overlong).is_err());
        let exact = vec![b'1'; MAX_PIN_BYTES];
        let buf = PinBuffer::try_from_bytes(&exact).unwrap();
        assert_eq!(buf.len(), MAX_PIN_BYTES);
    }
}
