//! Zero Trust PKCS#11 OpenSSH Agent (`sentinel agent`).
//!
//! Speaks the standard OpenSSH agent protocol (`draft-miller-ssh-agent`) over a
//! user-private Unix-domain socket (`0600` inside `0700` `$XDG_RUNTIME_DIR/sentinel/`),
//! with `SO_PEERCRED` UID verification on every connection.
//!
//! Why this exists alongside standard `ssh-agent`:
//! - Standard OpenSSH `ssh-agent` caches PKCS#11 unlocks indefinitely and cannot
//!   enforce a per-action CAC PIN prompt or configurable Zero Trust PIN timeout.
//! - `sentinel agent` opens a fresh PKCS#11 session per signature, checks token
//!   PIN-retry flags (`CKF_USER_PIN_LOCKED` / `CKF_USER_PIN_FINAL_TRY`), enforces
//!   `pin_timeout_secs` (`0` = strict Zero Trust prompt on every SSH login and
//!   remote `sudo`; `N > 0` = page-isolated mlocked `PinBuffer` cache for `N`
//!   seconds), signs via the hardware CAC chip, and immediately calls `C_Logout`
//!   and `C_CloseSession` so the card chip never stays unlocked in the reader.
//! - Your CAC PIN never leaves your workstation; remote servers (`sshd`, `pam_rssh`,
//!   `pam_ssh_agent_auth`) receive only cryptographic signatures.

use crate::audit::{AuditPhase, AuditSink, format_unix_rfc3339};
use crate::card::read_pin_from_tty;
use crate::error::{Result, SentinelError};
use crate::fips::{sha256_bytes, sha384_bytes, sha512_bytes};
use crate::platform::current_euid;
use crate::security::{
    PinBuffer, PrivateTempDir, constant_time_eq, resolve_system_binary, sanitize_terminal,
    sanitized_system_command, validate_trusted_system_library, write_file_atomic,
};
use crate::ssh::discover_pkcs11_library;
use libloading::{Library, Symbol};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering, compiler_fence};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x509_parser::prelude::*;
use zeroize::Zeroize;

// OpenSSH agent wire protocol message types (RFC 9987 / draft-miller-ssh-agent).
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
const SSH_AGENTC_LOCK: u8 = 22;
const SSH_AGENTC_UNLOCK: u8 = 23;
const SSH_AGENTC_EXTENSION: u8 = 27;
const SSH_AGENT_EXTENSION_FAILURE: u8 = 28;

const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;
const MAX_AGENT_MSG_LEN: usize = 256 * 1024;
const AGENT_FRAME_DEADLINE: Duration = Duration::from_secs(10);
const PIN_PROMPT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_FAILED_UNLOCK_ATTEMPTS: u32 = 5;

// PKCS#11 v2.40 constants (LP64 Linux C ABI).
type CkByte = u8;
type CkBbool = u8;
type CkUlong = libc::c_ulong;
type CkRv = CkUlong;
type CkSlotId = CkUlong;
type CkSessionHandle = CkUlong;
type CkObjectHandle = CkUlong;
type CkFlags = CkUlong;
type CkUserType = CkUlong;
type CkAttributeType = CkUlong;
type CkMechanismType = CkUlong;

const CKR_OK: CkRv = 0x0000_0000;
const CKR_CANT_LOCK: CkRv = 0x0000_000A;
const CKR_BUFFER_TOO_SMALL: CkRv = 0x0000_0150;
const CKR_CRYPTOKI_ALREADY_INITIALIZED: CkRv = 0x0000_0191;
const CKR_USER_ALREADY_LOGGED_IN: CkRv = 0x0000_0100;
const CKR_PIN_INCORRECT: CkRv = 0x0000_00A0;
const CKR_PIN_LOCKED: CkRv = 0x0000_00A4;
const CKR_MECHANISM_INVALID: CkRv = 0x0000_0070;

const CKF_OS_LOCKING_OK: CkFlags = 0x0000_0002;
const CKF_SERIAL_SESSION: CkFlags = 0x0000_0004;
const MAX_CACHED_PIN_SCOPES: usize = 8;
const MAX_AGENT_CONNS: usize = 32;
const MAX_CONTROL_CONNS: usize = 8;

#[repr(C)]
struct CkCInitializeArgs {
    create_mutex: *const c_void,
    destroy_mutex: *const c_void,
    lock_mutex: *const c_void,
    unlock_mutex: *const c_void,
    flags: CkFlags,
    p_reserved: *mut c_void,
}
const CKF_USER_PIN_COUNT_LOW: CkFlags = 0x0002_0000;
const CKF_USER_PIN_FINAL_TRY: CkFlags = 0x0004_0000;
const CKF_USER_PIN_LOCKED: CkFlags = 0x0008_0000;

const CKU_USER: CkUserType = 1;

const CKA_CLASS: CkAttributeType = 0x0000_0000;
const CKA_LABEL: CkAttributeType = 0x0000_0003;
const CKA_VALUE: CkAttributeType = 0x0000_0011;
const CKA_CERTIFICATE_TYPE: CkAttributeType = 0x0000_0080;
const CKA_ID: CkAttributeType = 0x0000_0102;
const CKA_SIGN: CkAttributeType = 0x0000_0108;

const CKO_CERTIFICATE: CkUlong = 0x0000_0001;
const CKO_PRIVATE_KEY: CkUlong = 0x0000_0003;
const CKC_X_509: CkUlong = 0x0000_0000;

const CKM_RSA_PKCS: CkMechanismType = 0x0000_0001;
const CKM_SHA256_RSA_PKCS: CkMechanismType = 0x0000_0040;
const CKM_SHA512_RSA_PKCS: CkMechanismType = 0x0000_0042;
const CKM_ECDSA: CkMechanismType = 0x0000_1041;

// ASN.1 DigestInfo prefixes for PKCS#1 v1.5 RSA fallback via CKM_RSA_PKCS.
const DIGEST_INFO_SHA256: &[u8] = &[
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];
const DIGEST_INFO_SHA512: &[u8] = &[
    0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03, 0x05,
    0x00, 0x04, 0x40,
];

#[repr(C)]
struct CkVersion {
    major: CkByte,
    minor: CkByte,
}

#[repr(C)]
struct CkTokenInfo {
    label: [u8; 32],
    manufacturer_id: [u8; 32],
    model: [u8; 16],
    serial_number: [u8; 16],
    flags: CkFlags,
    ul_max_session_count: CkUlong,
    ul_session_count: CkUlong,
    ul_max_rw_session_count: CkUlong,
    ul_rw_session_count: CkUlong,
    ul_max_pin_len: CkUlong,
    ul_min_pin_len: CkUlong,
    ul_total_public_memory: CkUlong,
    ul_free_public_memory: CkUlong,
    ul_total_private_memory: CkUlong,
    ul_free_private_memory: CkUlong,
    hardware_version: CkVersion,
    firmware_version: CkVersion,
    utc_time: [u8; 16],
}

#[repr(C)]
struct CkAttribute {
    attr_type: CkAttributeType,
    p_value: *mut c_void,
    ul_value_len: CkUlong,
}

#[repr(C)]
struct CkMechanism {
    mechanism: CkMechanismType,
    p_parameter: *mut c_void,
    ul_parameter_len: CkUlong,
}

#[repr(C)]
struct CkFunctionList {
    version: CkVersion,
    c_initialize: Option<unsafe extern "C" fn(*mut c_void) -> CkRv>,
    c_finalize: Option<unsafe extern "C" fn(*mut c_void) -> CkRv>,
    c_get_info: *const c_void,
    c_get_function_list: *const c_void,
    c_get_slot_list: Option<unsafe extern "C" fn(CkBbool, *mut CkSlotId, *mut CkUlong) -> CkRv>,
    c_get_slot_info: *const c_void,
    c_get_token_info: Option<unsafe extern "C" fn(CkSlotId, *mut CkTokenInfo) -> CkRv>,
    c_get_mechanism_list: *const c_void,
    c_get_mechanism_info: *const c_void,
    c_init_token: *const c_void,
    c_init_pin: *const c_void,
    c_set_pin: *const c_void,
    c_open_session: Option<
        unsafe extern "C" fn(
            CkSlotId,
            CkFlags,
            *mut c_void,
            *const c_void,
            *mut CkSessionHandle,
        ) -> CkRv,
    >,
    c_close_session: Option<unsafe extern "C" fn(CkSessionHandle) -> CkRv>,
    c_close_all_sessions: *const c_void,
    c_get_session_info: *const c_void,
    c_get_operation_state: *const c_void,
    c_set_operation_state: *const c_void,
    c_login: Option<unsafe extern "C" fn(CkSessionHandle, CkUserType, *const u8, CkUlong) -> CkRv>,
    c_logout: Option<unsafe extern "C" fn(CkSessionHandle) -> CkRv>,
    c_create_object: *const c_void,
    c_copy_object: *const c_void,
    c_destroy_object: *const c_void,
    c_get_object_size: *const c_void,
    c_get_attribute_value: Option<
        unsafe extern "C" fn(CkSessionHandle, CkObjectHandle, *mut CkAttribute, CkUlong) -> CkRv,
    >,
    c_set_attribute_value: *const c_void,
    c_find_objects_init:
        Option<unsafe extern "C" fn(CkSessionHandle, *mut CkAttribute, CkUlong) -> CkRv>,
    c_find_objects: Option<
        unsafe extern "C" fn(CkSessionHandle, *mut CkObjectHandle, CkUlong, *mut CkUlong) -> CkRv,
    >,
    c_find_objects_final: Option<unsafe extern "C" fn(CkSessionHandle) -> CkRv>,
    c_encrypt_init: *const c_void,
    c_encrypt: *const c_void,
    c_encrypt_update: *const c_void,
    c_encrypt_final: *const c_void,
    c_decrypt_init: *const c_void,
    c_decrypt: *const c_void,
    c_decrypt_update: *const c_void,
    c_decrypt_final: *const c_void,
    c_digest_init: *const c_void,
    c_digest: *const c_void,
    c_digest_update: *const c_void,
    c_digest_key: *const c_void,
    c_digest_final: *const c_void,
    c_sign_init:
        Option<unsafe extern "C" fn(CkSessionHandle, *mut CkMechanism, CkObjectHandle) -> CkRv>,
    c_sign: Option<
        unsafe extern "C" fn(CkSessionHandle, *const u8, CkUlong, *mut u8, *mut CkUlong) -> CkRv,
    >,
}

/// Request context passed to the user PIN prompt callback when an SSH login or remote `sudo`
/// asks the physical CAC chip to sign a challenge.
#[derive(Debug, Clone, Serialize)]
pub struct AgentSignPrompt {
    pub key_label: String,
    pub token_label: String,
    pub algorithm: String,
    /// Unverified display hint parsed from peer `/proc/<pid>/cmdline` (never cache authority).
    pub target_host: Option<String>,
    /// Cryptographically verified OpenSSH `SHA256:...` server hostkey fingerprint from
    /// `session-bind@openssh.com`, or `None` if the peer did not supply a valid session bind.
    pub verified_hostkey_fp: Option<String>,
    /// Human-readable description of parsed RFC 4252 userauth context or honest non-binding note.
    pub auth_context: Option<String>,
    /// True only when a cryptographically verified `session-bind@openssh.com` marked forwarding.
    pub is_forwarded: bool,
    pub final_try_warning: bool,
    pub retries_low_warning: bool,
    pub peer_pid: i32,
}

/// Structured live event recorded by the Zero Trust agent for GUI display and diagnostics.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentActivityEvent {
    pub timestamp_utc: String,
    pub action: String,
    pub key_label: String,
    pub algorithm: String,
    pub outcome: String,
    pub detail: String,
}

/// Callback invoked whenever the Zero Trust agent needs the user's CAC PIN (e.g., Slint
/// modal dialog, `zenity --password`, or `/dev/tty`). Returning `Ok(None)` denies the request.
pub type PinPromptFn = Arc<dyn Fn(&AgentSignPrompt) -> Result<Option<PinBuffer>> + Send + Sync>;

/// Optional event sink notified whenever a signing request completes or is denied.
pub type ActivityEventFn = Arc<dyn Fn(AgentActivityEvent) + Send + Sync>;

/// Configuration for running `sentinel agent`.
#[derive(Clone)]
pub struct AgentConfig {
    pub socket_path: PathBuf,
    pub pkcs11_lib: Option<String>,
    /// `0` = strict Zero Trust (prompt for CAC PIN on every SSH login and every remote `sudo`).
    /// `> 0` = cache page-isolated mlocked `PinBuffer` for that many seconds (e.g. `60` = 1 min).
    pub pin_timeout_secs: u64,
}

/// Default per-user Zero Trust agent Unix socket path (`$XDG_RUNTIME_DIR/sentinel/agent.sock`).
pub fn default_agent_socket_path() -> PathBuf {
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("sentinel").join("agent.sock");
    }
    let uid = current_euid();
    std::env::temp_dir()
        .join(format!("sentinel-{uid}"))
        .join("agent.sock")
}

/// Default per-user Zero Trust agent control socket path (`$XDG_RUNTIME_DIR/sentinel/control.sock`).
pub fn default_control_socket_path() -> PathBuf {
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        return PathBuf::from(runtime).join("sentinel").join("control.sock");
    }
    let uid = current_euid();
    std::env::temp_dir()
        .join(format!("sentinel-{uid}"))
        .join("control.sock")
}

/// Discovered hardware-backed OpenSSH identity from a PKCS#11 token.
#[derive(Debug, Clone)]
pub struct AgentIdentity {
    pub slot_id: u64,
    pub cka_id: Vec<u8>,
    pub key_type: String,
    pub key_blob: Vec<u8>,
    pub comment: String,
    pub token_label: String,
    pub token_serial: String,
    pub priority: u8,
}

struct CachedPin {
    pin: PinBuffer,
    hostkey_fp: Option<String>,
    expires_at: Instant,
}

#[derive(Default)]
struct ScopedPinCache {
    entries: HashMap<String, CachedPin>,
}

impl ScopedPinCache {
    fn prune_expired(&mut self) {
        let now = Instant::now();
        let expired_keys: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, v)| now >= v.expires_at)
            .map(|(k, _)| k.clone())
            .collect();
        for k in expired_keys {
            if let Some(mut v) = self.entries.remove(&k) {
                v.pin.scrub();
            }
        }
    }

    fn get_valid(
        &mut self,
        scope_key: &str,
        verified_hostkey_sha256: Option<&str>,
    ) -> Option<PinBuffer> {
        self.prune_expired();

        // Fail closed: ONLY cryptographically verified `session-bind@openssh.com` connections
        // may read from or populate the timed PIN cache. Unbound callers (or spoofed argv peers)
        // ALWAYS trigger a fresh CAC PIN prompt.
        let fp = verified_hostkey_sha256?;
        let entry = self.entries.get_mut(scope_key)?;
        match entry.hostkey_fp.as_deref() {
            Some(cached_fp) if cached_fp == fp => entry.pin.try_clone().ok(),
            _ => {
                if let Some(mut stale) = self.entries.remove(scope_key) {
                    stale.pin.scrub();
                }
                None
            }
        }
    }

    fn insert(
        &mut self,
        scope_key: String,
        pin: PinBuffer,
        hostkey_fp: Option<String>,
        expires_at: Instant,
    ) {
        self.prune_expired();
        if let Some(mut prev) = self.entries.remove(&scope_key) {
            prev.pin.scrub();
        }
        // Cap cache size to avoid exhausting RLIMIT_MEMLOCK (typically 64 KiB = 16 pages).
        while self.entries.len() >= MAX_CACHED_PIN_SCOPES {
            let oldest_key = self
                .entries
                .iter()
                .min_by_key(|(_, v)| v.expires_at)
                .map(|(k, _)| k.clone());
            if let Some(k) = oldest_key {
                if let Some(mut evicted) = self.entries.remove(&k) {
                    evicted.pin.scrub();
                }
            } else {
                break;
            }
        }
        self.entries.insert(
            scope_key,
            CachedPin {
                pin,
                hostkey_fp,
                expires_at,
            },
        );
    }

    fn clamp_ttl(&mut self, max_secs: u64) {
        self.prune_expired();
        let cap = Instant::now() + Duration::from_secs(max_secs);
        for entry in self.entries.values_mut() {
            if entry.expires_at > cap {
                entry.expires_at = cap;
            }
        }
    }

    fn clear_all(&mut self) {
        for (_, mut entry) in self.entries.drain() {
            entry.pin.scrub();
        }
    }
}

impl Drop for ScopedPinCache {
    fn drop(&mut self) {
        self.clear_all();
    }
}

struct Pkcs11Module {
    // Kept resident in process singleton registry so restarting the agent never triggers
    // concurrent C_Initialize / premature C_Finalize UB against an active session.
    _lib: Library,
    funcs: *const CkFunctionList,
}

// SAFETY: Access to `Pkcs11Module` is serialized under a process-wide `Arc<Mutex<Pkcs11Module>>`.
unsafe impl Send for Pkcs11Module {}

static SHARED_PKCS11_MODULES: OnceLock<Mutex<HashMap<String, Arc<Mutex<Pkcs11Module>>>>> =
    OnceLock::new();

fn load_shared_pkcs11_module(path: &str) -> Result<Arc<Mutex<Pkcs11Module>>> {
    let validated = validate_trusted_system_library(path)?;
    let registry = SHARED_PKCS11_MODULES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = registry
        .lock()
        .map_err(|_| SentinelError::Security("PKCS#11 registry lock poisoned".into()))?;
    if let Some(existing) = map.get(&validated) {
        return Ok(Arc::clone(existing));
    }
    let loaded = Arc::new(Mutex::new(Pkcs11Module::load_validated(&validated)?));
    map.insert(validated, Arc::clone(&loaded));
    Ok(loaded)
}

impl Pkcs11Module {
    fn load_validated(validated: &str) -> Result<Self> {
        // SAFETY: `validated` is a canonicalized, root-owned, non-writable system shared library.
        let lib = unsafe { Library::new(validated) }.map_err(|e| {
            SentinelError::Io(std::io::Error::other(format!(
                "failed to load PKCS#11 library {validated}: {e}"
            )))
        })?;
        // SAFETY: Standard PKCS#11 entry point `C_GetFunctionList`.
        let get_fl: Symbol<'_, unsafe extern "C" fn(*mut *const CkFunctionList) -> CkRv> =
            unsafe { lib.get(b"C_GetFunctionList\0") }.map_err(|e| {
                SentinelError::Security(format!(
                    "PKCS#11 module {validated} missing C_GetFunctionList: {e}"
                ))
            })?;
        let mut fl_ptr: *const CkFunctionList = std::ptr::null();
        // SAFETY: Calling `C_GetFunctionList` with valid output pointer.
        let rv = unsafe { get_fl(&mut fl_ptr) };
        if rv != CKR_OK || fl_ptr.is_null() {
            return Err(SentinelError::Security(format!(
                "C_GetFunctionList failed on {validated} (rv=0x{rv:08x})"
            )));
        }
        // SAFETY: `fl_ptr` is valid for the lifetime of `_lib`.
        let init_fn = unsafe { (*fl_ptr).c_initialize }.ok_or_else(|| {
            SentinelError::Security("PKCS#11 function list missing C_Initialize".to_string())
        })?;
        let mut init_args = CkCInitializeArgs {
            create_mutex: std::ptr::null(),
            destroy_mutex: std::ptr::null(),
            lock_mutex: std::ptr::null(),
            unlock_mutex: std::ptr::null(),
            flags: CKF_OS_LOCKING_OK,
            p_reserved: std::ptr::null_mut(),
        };
        // SAFETY: Initialize PKCS#11 requesting OS thread locking (`CKF_OS_LOCKING_OK`),
        // falling back to NULL only on `CKR_CANT_LOCK`.
        let mut init_rv =
            unsafe { init_fn((&mut init_args as *mut CkCInitializeArgs).cast::<c_void>()) };
        if init_rv == CKR_CANT_LOCK {
            init_rv = unsafe { init_fn(std::ptr::null_mut()) };
        }
        if init_rv != CKR_OK && init_rv != CKR_CRYPTOKI_ALREADY_INITIALIZED {
            return Err(SentinelError::Security(format!(
                "C_Initialize failed (rv=0x{init_rv:08x})"
            )));
        }
        Ok(Self {
            _lib: lib,
            funcs: fl_ptr,
        })
    }

    fn funcs(&self) -> &CkFunctionList {
        // SAFETY: `self.funcs` was checked non-null and remains live while `self._lib` is alive.
        unsafe { &*self.funcs }
    }

    fn list_signing_identities(&self) -> Result<Vec<AgentIdentity>> {
        let f = self.funcs();
        let get_slots = f
            .c_get_slot_list
            .ok_or_else(|| SentinelError::Security("missing C_GetSlotList".into()))?;
        let get_token_info = f
            .c_get_token_info
            .ok_or_else(|| SentinelError::Security("missing C_GetTokenInfo".into()))?;
        let open_session = f
            .c_open_session
            .ok_or_else(|| SentinelError::Security("missing C_OpenSession".into()))?;
        let close_session = f
            .c_close_session
            .ok_or_else(|| SentinelError::Security("missing C_CloseSession".into()))?;
        let find_init = f
            .c_find_objects_init
            .ok_or_else(|| SentinelError::Security("missing C_FindObjectsInit".into()))?;
        let find_objs = f
            .c_find_objects
            .ok_or_else(|| SentinelError::Security("missing C_FindObjects".into()))?;
        let find_final = f
            .c_find_objects_final
            .ok_or_else(|| SentinelError::Security("missing C_FindObjectsFinal".into()))?;

        let mut slots = Vec::new();
        for _ in 0..3 {
            let mut slot_count: CkUlong = 0;
            // SAFETY: Query present token slots (`tokenPresent = 1`).
            let rv = unsafe { get_slots(1, std::ptr::null_mut(), &mut slot_count) };
            if rv != CKR_OK {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 C_GetSlotList count query failed (rv=0x{rv:08x})"
                )));
            }
            if slot_count == 0 {
                return Ok(Vec::new());
            }
            let cap = (slot_count as usize).min(64);
            let mut buf = vec![0 as CkSlotId; cap];
            let mut actual_count = buf.len() as CkUlong;
            let rv2 = unsafe { get_slots(1, buf.as_mut_ptr(), &mut actual_count) };
            if rv2 == CKR_BUFFER_TOO_SMALL {
                continue;
            }
            if rv2 != CKR_OK {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 C_GetSlotList failed (rv=0x{rv2:08x})"
                )));
            }
            buf.truncate((actual_count as usize).min(buf.len()));
            slots = buf;
            break;
        }

        let mut identities = Vec::new();
        for slot in slots {
            let mut tinfo: CkTokenInfo = unsafe { std::mem::zeroed() };
            let (token_label, token_serial) =
                if unsafe { get_token_info(slot, &mut tinfo) } == CKR_OK {
                    (
                        sanitize_terminal(String::from_utf8_lossy(&tinfo.label).trim()),
                        sanitize_terminal(String::from_utf8_lossy(&tinfo.serial_number).trim()),
                    )
                } else {
                    ("Smart Card".to_string(), String::new())
                };

            let mut session: CkSessionHandle = 0;
            let srv = unsafe {
                open_session(
                    slot,
                    CKF_SERIAL_SESSION,
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    &mut session,
                )
            };
            if srv != CKR_OK {
                continue;
            }

            let mut cert_class = CKO_CERTIFICATE;
            let mut cert_type = CKC_X_509;
            let mut tmpl = [
                CkAttribute {
                    attr_type: CKA_CLASS,
                    p_value: (&mut cert_class as *mut CkUlong).cast::<c_void>(),
                    ul_value_len: std::mem::size_of::<CkUlong>() as CkUlong,
                },
                CkAttribute {
                    attr_type: CKA_CERTIFICATE_TYPE,
                    p_value: (&mut cert_type as *mut CkUlong).cast::<c_void>(),
                    ul_value_len: std::mem::size_of::<CkUlong>() as CkUlong,
                },
            ];

            if unsafe { find_init(session, tmpl.as_mut_ptr(), tmpl.len() as CkUlong) } == CKR_OK {
                let mut total_seen = 0usize;
                loop {
                    let mut handles = [0 as CkObjectHandle; 32];
                    let mut found: CkUlong = 0;
                    if unsafe {
                        find_objs(
                            session,
                            handles.as_mut_ptr(),
                            handles.len() as CkUlong,
                            &mut found,
                        )
                    } != CKR_OK
                        || found == 0
                    {
                        break;
                    }
                    let count = (found as usize).min(handles.len());
                    for &obj in &handles[..count] {
                        let Some(der) = self.read_attr_bytes(session, obj, CKA_VALUE) else {
                            continue;
                        };
                        let Some(cka_id) = self.read_attr_bytes(session, obj, CKA_ID) else {
                            continue;
                        };
                        let label = self
                            .read_attr_bytes(session, obj, CKA_LABEL)
                            .map(|b| sanitize_terminal(String::from_utf8_lossy(&b).trim()))
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| "CAC Certificate".to_string());

                        if let Some((key_type, key_blob, priority)) =
                            extract_ssh_signing_identity_from_x509(&der, &cka_id, &label)
                        {
                            if !identities
                                .iter()
                                .any(|existing: &AgentIdentity| existing.key_blob == key_blob)
                            {
                                identities.push(AgentIdentity {
                                    slot_id: slot,
                                    cka_id,
                                    key_type,
                                    key_blob,
                                    comment: label,
                                    token_label: token_label.clone(),
                                    token_serial: token_serial.clone(),
                                    priority,
                                });
                            }
                        }
                    }
                    total_seen += count;
                    if total_seen >= 128 {
                        break;
                    }
                }
                let _ = unsafe { find_final(session) };
            }
            let _ = unsafe { close_session(session) };
        }

        identities.sort_by_key(|id| id.priority);
        Ok(identities)
    }

    fn read_attr_bytes(
        &self,
        session: CkSessionHandle,
        obj: CkObjectHandle,
        attr_type: CkAttributeType,
    ) -> Option<Vec<u8>> {
        let get_attr = self.funcs().c_get_attribute_value?;
        let mut attr = CkAttribute {
            attr_type,
            p_value: std::ptr::null_mut(),
            ul_value_len: 0,
        };
        if unsafe { get_attr(session, obj, &mut attr, 1) } != CKR_OK {
            return None;
        }
        let len = attr.ul_value_len as usize;
        if len == 0 || len > 65536 {
            return None;
        }
        let mut buf = vec![0u8; len];
        attr.p_value = buf.as_mut_ptr().cast::<c_void>();
        if unsafe { get_attr(session, obj, &mut attr, 1) } != CKR_OK {
            return None;
        }
        let actual_len = attr.ul_value_len as usize;
        if actual_len == 0 || actual_len > buf.len() {
            return None;
        }
        buf.truncate(actual_len);
        Some(buf)
    }

    fn query_token_pin_flags(&self, slot_id: u64) -> (bool, bool, bool) {
        let Some(get_token_info) = self.funcs().c_get_token_info else {
            return (false, false, false);
        };
        let mut tinfo: CkTokenInfo = unsafe { std::mem::zeroed() };
        if unsafe { get_token_info(slot_id as CkSlotId, &mut tinfo) } != CKR_OK {
            return (false, false, false);
        }
        let locked = (tinfo.flags & CKF_USER_PIN_LOCKED) != 0;
        let final_try = (tinfo.flags & CKF_USER_PIN_FINAL_TRY) != 0;
        let low = (tinfo.flags & CKF_USER_PIN_COUNT_LOW) != 0;
        (locked, final_try, low)
    }

    /// Open a fresh PKCS#11 session, log in with `pin`, sign `data` with the matching private key,
    /// and unconditionally call `C_Logout` + `C_CloseSession` before returning.
    fn sign_with_pin(
        &self,
        identity: &AgentIdentity,
        data: &[u8],
        flags: u32,
        pin: &PinBuffer,
    ) -> Result<(String, Vec<u8>)> {
        let f = self.funcs();
        let open_session = f
            .c_open_session
            .ok_or_else(|| SentinelError::Security("missing C_OpenSession".into()))?;
        let close_session = f
            .c_close_session
            .ok_or_else(|| SentinelError::Security("missing C_CloseSession".into()))?;
        let login = f
            .c_login
            .ok_or_else(|| SentinelError::Security("missing C_Login".into()))?;
        let logout = f
            .c_logout
            .ok_or_else(|| SentinelError::Security("missing C_Logout".into()))?;
        let find_init = f
            .c_find_objects_init
            .ok_or_else(|| SentinelError::Security("missing C_FindObjectsInit".into()))?;
        let find_objs = f
            .c_find_objects
            .ok_or_else(|| SentinelError::Security("missing C_FindObjects".into()))?;
        let find_final = f
            .c_find_objects_final
            .ok_or_else(|| SentinelError::Security("missing C_FindObjectsFinal".into()))?;
        let sign_init = f
            .c_sign_init
            .ok_or_else(|| SentinelError::Security("missing C_SignInit".into()))?;
        let sign_fn = f
            .c_sign
            .ok_or_else(|| SentinelError::Security("missing C_Sign".into()))?;

        let mut session: CkSessionHandle = 0;
        let srv = unsafe {
            open_session(
                identity.slot_id as CkSlotId,
                CKF_SERIAL_SESSION,
                std::ptr::null_mut(),
                std::ptr::null(),
                &mut session,
            )
        };
        if srv != CKR_OK {
            return Err(SentinelError::Security(format!(
                "PKCS#11 C_OpenSession failed (rv=0x{srv:08x})"
            )));
        }

        // Guard ensures C_Logout and C_CloseSession ALWAYS execute on exit.
        struct SessionGuard {
            session: CkSessionHandle,
            logout: unsafe extern "C" fn(CkSessionHandle) -> CkRv,
            close: unsafe extern "C" fn(CkSessionHandle) -> CkRv,
        }
        impl Drop for SessionGuard {
            fn drop(&mut self) {
                unsafe {
                    let _ = (self.logout)(self.session);
                    let _ = (self.close)(self.session);
                }
            }
        }
        let _guard = SessionGuard {
            session,
            logout,
            close: close_session,
        };

        let pin_bytes = pin.expose_bytes();
        if pin_bytes.is_empty() || pin_bytes.len() > 64 {
            return Err(SentinelError::InvalidInput(
                "refusing empty or overlong PIN before PKCS#11 C_Login".into(),
            ));
        }
        let mut lrv = unsafe {
            login(
                session,
                CKU_USER,
                pin_bytes.as_ptr(),
                pin_bytes.len() as CkUlong,
            )
        };
        // Never allow CKR_USER_ALREADY_LOGGED_IN to bypass hardware PIN verification or poison
        // ScopedPinCache: explicitly C_Logout and re-verify the provided PIN against the card.
        if lrv == CKR_USER_ALREADY_LOGGED_IN {
            let _ = unsafe { logout(session) };
            lrv = unsafe {
                login(
                    session,
                    CKU_USER,
                    pin_bytes.as_ptr(),
                    pin_bytes.len() as CkUlong,
                )
            };
        }
        if lrv == CKR_PIN_INCORRECT {
            return Err(SentinelError::Security("incorrect smart card PIN".into()));
        }
        if lrv == CKR_PIN_LOCKED {
            return Err(SentinelError::Security(
                "smart card PIN is LOCKED (refusing further attempts)".into(),
            ));
        }
        if lrv != CKR_OK {
            return Err(SentinelError::Security(format!(
                "PKCS#11 C_Login failed (rv=0x{lrv:08x})"
            )));
        }

        let mut priv_class = CKO_PRIVATE_KEY;
        let mut sign_true: CkBbool = 1;
        let mut cka_id_copy = identity.cka_id.clone();
        let mut tmpl = [
            CkAttribute {
                attr_type: CKA_CLASS,
                p_value: (&mut priv_class as *mut CkUlong).cast::<c_void>(),
                ul_value_len: std::mem::size_of::<CkUlong>() as CkUlong,
            },
            CkAttribute {
                attr_type: CKA_ID,
                p_value: cka_id_copy.as_mut_ptr().cast::<c_void>(),
                ul_value_len: cka_id_copy.len() as CkUlong,
            },
            CkAttribute {
                attr_type: CKA_SIGN,
                p_value: (&mut sign_true as *mut CkBbool).cast::<c_void>(),
                ul_value_len: std::mem::size_of::<CkBbool>() as CkUlong,
            },
        ];

        let priv_key = {
            let firv = unsafe { find_init(session, tmpl.as_mut_ptr(), tmpl.len() as CkUlong) };
            if firv != CKR_OK {
                return Err(SentinelError::Security(format!(
                    "C_FindObjectsInit for private key failed (rv=0x{firv:08x})"
                )));
            }
            let mut key_handle: CkObjectHandle = 0;
            let mut found: CkUlong = 0;
            let frv = unsafe { find_objs(session, &mut key_handle, 1, &mut found) };
            let _ = unsafe { find_final(session) };
            if frv != CKR_OK || found == 0 {
                // Retry without CKA_SIGN filter (some CAC applets leave CKA_SIGN unset on PIV Auth).
                let firv2 = unsafe { find_init(session, tmpl.as_mut_ptr(), 2) };
                if firv2 != CKR_OK {
                    return Err(SentinelError::Security(
                        "matching private key not found on smart card".into(),
                    ));
                }
                let mut kh2: CkObjectHandle = 0;
                let mut f2: CkUlong = 0;
                let frv2 = unsafe { find_objs(session, &mut kh2, 1, &mut f2) };
                let _ = unsafe { find_final(session) };
                if frv2 != CKR_OK || f2 == 0 {
                    return Err(SentinelError::Security(
                        "matching private key not found on smart card".into(),
                    ));
                }
                kh2
            } else {
                key_handle
            }
        };

        if identity.key_type == "ssh-rsa" {
            let (algo_name, mech_type, digest_fallback) = if (flags & SSH_AGENT_RSA_SHA2_512) != 0 {
                let digest = sha512_bytes(data)?;
                let mut di = Vec::with_capacity(DIGEST_INFO_SHA512.len() + 64);
                di.extend_from_slice(DIGEST_INFO_SHA512);
                di.extend_from_slice(&digest);
                ("rsa-sha2-512", CKM_SHA512_RSA_PKCS, Some(di))
            } else if (flags & SSH_AGENT_RSA_SHA2_256) != 0 {
                let digest = sha256_bytes(data)?;
                let mut di = Vec::with_capacity(DIGEST_INFO_SHA256.len() + 32);
                di.extend_from_slice(DIGEST_INFO_SHA256);
                di.extend_from_slice(&digest);
                ("rsa-sha2-256", CKM_SHA256_RSA_PKCS, Some(di))
            } else {
                return Err(SentinelError::Security(
                    "refusing legacy SHA-1 ssh-rsa signature (require rsa-sha2-256 or rsa-sha2-512)"
                        .into(),
                ));
            };

            let mut mech = CkMechanism {
                mechanism: mech_type,
                p_parameter: std::ptr::null_mut(),
                ul_parameter_len: 0,
            };
            let mut input_slice: &[u8] = data;
            let mut irv = unsafe { sign_init(session, &mut mech, priv_key) };
            if irv == CKR_MECHANISM_INVALID {
                if let Some(ref di) = digest_fallback {
                    mech.mechanism = CKM_RSA_PKCS;
                    input_slice = di.as_slice();
                    irv = unsafe { sign_init(session, &mut mech, priv_key) };
                }
            }
            if irv != CKR_OK {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 C_SignInit failed for {algo_name} (rv=0x{irv:08x})"
                )));
            }

            let mut sig_len: CkUlong = 0;
            let l1 = unsafe {
                sign_fn(
                    session,
                    input_slice.as_ptr(),
                    input_slice.len() as CkUlong,
                    std::ptr::null_mut(),
                    &mut sig_len,
                )
            };
            if l1 != CKR_OK || sig_len == 0 || sig_len > 2048 {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 C_Sign length query failed (rv=0x{l1:08x})"
                )));
            }
            let mut sig = vec![0u8; sig_len as usize];
            let l2 = unsafe {
                sign_fn(
                    session,
                    input_slice.as_ptr(),
                    input_slice.len() as CkUlong,
                    sig.as_mut_ptr(),
                    &mut sig_len,
                )
            };
            let actual_sig_len = sig_len as usize;
            if l2 != CKR_OK || actual_sig_len == 0 || actual_sig_len > sig.len() {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 C_Sign failed for {algo_name} (rv=0x{l2:08x}, len={actual_sig_len})"
                )));
            }
            sig.truncate(actual_sig_len);
            Ok((algo_name.to_string(), sig))
        } else if identity.key_type == "ecdsa-sha2-nistp256"
            || identity.key_type == "ecdsa-sha2-nistp384"
        {
            let hash: Vec<u8> = if identity.key_type == "ecdsa-sha2-nistp256" {
                sha256_bytes(data)?.to_vec()
            } else {
                sha384_bytes(data)?.to_vec()
            };
            let expected_raw_len = if identity.key_type == "ecdsa-sha2-nistp256" {
                64usize
            } else {
                96usize
            };
            let mut mech = CkMechanism {
                mechanism: CKM_ECDSA,
                p_parameter: std::ptr::null_mut(),
                ul_parameter_len: 0,
            };
            let irv = unsafe { sign_init(session, &mut mech, priv_key) };
            if irv != CKR_OK {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 C_SignInit failed for ECDSA (rv=0x{irv:08x})"
                )));
            }
            let mut sig_len: CkUlong = 0;
            let l1 = unsafe {
                sign_fn(
                    session,
                    hash.as_ptr(),
                    hash.len() as CkUlong,
                    std::ptr::null_mut(),
                    &mut sig_len,
                )
            };
            if l1 != CKR_OK || sig_len == 0 || sig_len > 256 || sig_len % 2 != 0 {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 ECDSA C_Sign length query failed (rv=0x{l1:08x})"
                )));
            }
            let mut raw = vec![0u8; sig_len as usize];
            let l2 = unsafe {
                sign_fn(
                    session,
                    hash.as_ptr(),
                    hash.len() as CkUlong,
                    raw.as_mut_ptr(),
                    &mut sig_len,
                )
            };
            let actual_raw_len = sig_len as usize;
            if l2 != CKR_OK || actual_raw_len != expected_raw_len || actual_raw_len > raw.len() {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 ECDSA C_Sign failed (rv=0x{l2:08x}, len={actual_raw_len})"
                )));
            }
            raw.truncate(actual_raw_len);
            let half = raw.len() / 2;
            let mut ssh_ecdsa_sig = Vec::with_capacity(raw.len() + 16);
            write_ssh_mpint(&mut ssh_ecdsa_sig, &raw[..half]);
            write_ssh_mpint(&mut ssh_ecdsa_sig, &raw[half..]);
            Ok((identity.key_type.clone(), ssh_ecdsa_sig))
        } else {
            Err(SentinelError::InvalidInput(format!(
                "unsupported SSH key type: {}",
                identity.key_type
            )))
        }
    }
}

/// Extract an OpenSSH public key blob (`ssh-rsa` or `ecdsa-sha2-nistp256`/`384`) from an X.509
/// smart card certificate, skipping encryption-only certificates (`!digitalSignature`) and
/// prioritizing PIV Authentication (`9A`) first.
pub fn extract_ssh_signing_identity_from_x509(
    der: &[u8],
    cka_id: &[u8],
    label: &str,
) -> Option<(String, Vec<u8>, u8)> {
    let (_, cert) = X509Certificate::from_der(der).ok()?;

    // Exclude pure encryption/key-management certificates (they cannot sign SSH challenges).
    if let Ok(Some(ku)) = cert.key_usage() {
        if !ku.value.digital_signature() {
            return None;
        }
    }

    let spki = cert.public_key();
    let parsed = spki.parsed().ok()?;
    let (key_type, key_blob) = match parsed {
        x509_parser::public_key::PublicKey::RSA(rsa) => {
            let mut blob = Vec::new();
            write_ssh_string(&mut blob, b"ssh-rsa");
            write_ssh_mpint(&mut blob, rsa.exponent);
            write_ssh_mpint(&mut blob, rsa.modulus);
            ("ssh-rsa".to_string(), blob)
        }
        x509_parser::public_key::PublicKey::EC(ec) => {
            let curve_oid = spki.algorithm.parameters.as_ref()?.as_oid().ok()?;
            let oid_str = curve_oid.to_id_string();
            let (ktype, curve) = match oid_str.as_str() {
                "1.2.840.10045.3.1.7" => ("ecdsa-sha2-nistp256", "nistp256"),
                "1.3.132.0.34" => ("ecdsa-sha2-nistp384", "nistp384"),
                _ => return None,
            };
            let mut blob = Vec::new();
            write_ssh_string(&mut blob, ktype.as_bytes());
            write_ssh_string(&mut blob, curve.as_bytes());
            write_ssh_string(&mut blob, ec.data());
            (ktype.to_string(), blob)
        }
        _ => return None,
    };

    let lower = label.to_ascii_lowercase();
    let priority = if cka_id == [0x01]
        || (lower.contains("piv auth") && !lower.contains("card auth"))
        || lower.contains("cert 4")
    {
        0
    } else if lower.contains("card auth") || cka_id == [0x04] || lower.contains("cert 5") {
        2
    } else {
        1
    };

    Some((key_type, key_blob, priority))
}

/// Live controllable handle for a running Zero Trust PKCS#11 SSH agent.
/// Signing backend abstraction so the full OpenSSH agent protocol (`session-bind`, `LOCK`,
/// `REMOVE_ALL`, caching, stop-race guards) can be tested end-to-end with a software mock
/// without requiring physical PKCS#11 hardware in CI.
trait AgentSignerBackend: Send + Sync {
    fn list_signing_identities(&self) -> Result<Vec<AgentIdentity>>;
    fn query_token_pin_flags(&self, slot_id: u64) -> (bool, bool, bool);
    fn sign_with_pin(
        &self,
        identity: &AgentIdentity,
        data: &[u8],
        flags: u32,
        pin: &PinBuffer,
    ) -> Result<(String, Vec<u8>)>;
}

impl AgentSignerBackend for Mutex<Pkcs11Module> {
    fn list_signing_identities(&self) -> Result<Vec<AgentIdentity>> {
        let guard = self
            .lock()
            .map_err(|_| SentinelError::Security("PKCS#11 module lock poisoned".into()))?;
        guard.list_signing_identities()
    }

    fn query_token_pin_flags(&self, slot_id: u64) -> (bool, bool, bool) {
        self.lock()
            .map(|m| m.query_token_pin_flags(slot_id))
            .unwrap_or((false, false, false))
    }

    fn sign_with_pin(
        &self,
        identity: &AgentIdentity,
        data: &[u8],
        flags: u32,
        pin: &PinBuffer,
    ) -> Result<(String, Vec<u8>)> {
        let guard = self
            .lock()
            .map_err(|_| SentinelError::Security("PKCS#11 module lock poisoned".into()))?;
        guard.sign_with_pin(identity, data, flags, pin)
    }
}

#[derive(Clone)]
pub struct ZeroTrustAgentHandle {
    pub socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    pin_timeout_secs: Arc<AtomicU64>,
    lock_epoch: Arc<AtomicU64>,
    cached_pins: Arc<Mutex<ScopedPinCache>>,
    lock_passphrase_hash: Arc<Mutex<Option<[u8; 32]>>>,
    identities_removed: Arc<AtomicBool>,
    join_handle: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    socket_identity: Option<(u64, u64)>,
}

impl ZeroTrustAgentHandle {
    /// Update the live PIN cache timeout (`0` = strict Zero Trust prompt on every SSH and `sudo`).
    /// Lowering a nonzero timeout immediately shortens existing cached entries to the new TTL.
    pub fn set_pin_timeout_secs(&self, secs: u64) {
        self.pin_timeout_secs.store(secs, Ordering::SeqCst);
        if secs == 0 {
            self.lock_now();
        } else if let Ok(mut guard) = self.cached_pins.lock() {
            guard.clamp_ttl(secs);
        }
    }

    /// Read the active PIN cache timeout in seconds.
    pub fn pin_timeout_secs(&self) -> u64 {
        self.pin_timeout_secs.load(Ordering::SeqCst)
    }

    /// Return `true` if `stop()` has been called.
    pub fn is_stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Return `true` if locked via RFC 9987 `SSH_AGENTC_LOCK`.
    pub fn is_locked(&self) -> bool {
        self.lock_passphrase_hash
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(true)
    }

    /// Re-enable hardware identity enumeration after a fresh card re-insertion clears
    /// a prior `SSH_AGENTC_REMOVE_ALL_IDENTITIES`.
    pub fn reset_removed_identities(&self) {
        self.identities_removed.store(false, Ordering::SeqCst);
    }

    /// Immediately zeroize and discard all cached per-host `PinBuffer` entries, advancing
    /// `lock_epoch` so any in-flight PIN prompt cannot populate the cache after locking.
    pub fn lock_now(&self) {
        self.lock_epoch.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut guard) = self.cached_pins.lock() {
            guard.clear_all();
        }
    }

    /// Signal the listener thread to stop, join it cleanly (avoiding socket-unlink races with
    /// newly started daemons), scrub any cached PIN, and remove our own Unix socket if unchanged.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.lock_now();
        // Wake the accept loop cleanly if blocked.
        let _ = UnixStream::connect(&self.socket_path);
        if let Ok(mut jg) = self.join_handle.lock() {
            if let Some(jh) = jg.take() {
                if jh.thread().id() != std::thread::current().id() {
                    let _ = jh.join();
                }
            }
        }
        let _ = remove_socket_if_owned_matching(&self.socket_path, self.socket_identity);
    }
}

struct ExclusiveFileLock {
    _file: fs::File,
}

fn acquire_socket_lock(socket_path: &Path) -> Result<ExclusiveFileLock> {
    let lock_path = socket_path.with_extension("lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&lock_path)?;
    let _ = fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600));
    // SAFETY: Valid open file descriptor for advisory `flock(LOCK_EX | LOCK_NB)`.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        return Err(SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            format!(
                "another Sentinel agent already owns {}",
                socket_path.display()
            ),
        )));
    }
    Ok(ExclusiveFileLock { _file: file })
}

/// Start the Zero Trust PKCS#11 SSH agent on a background thread and return its control handle.
pub fn start_zero_trust_agent(
    config: AgentConfig,
    pin_prompt: PinPromptFn,
    on_event: Option<ActivityEventFn>,
    audit: AuditSink,
) -> Result<ZeroTrustAgentHandle> {
    let pkcs11_path = discover_pkcs11_library(config.pkcs11_lib.as_deref())?;
    let module = load_shared_pkcs11_module(&pkcs11_path)?;

    prepare_private_socket_dir(&config.socket_path)?;
    let socket_lock = acquire_socket_lock(&config.socket_path)?;
    remove_socket_if_owned_matching(&config.socket_path, None)?;

    let listener = UnixListener::bind(&config.socket_path)?;
    fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
    let sock_identity = fs::symlink_metadata(&config.socket_path)
        .ok()
        .map(|m| (m.dev(), m.ino()));
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let pin_timeout_secs = Arc::new(AtomicU64::new(config.pin_timeout_secs));
    let lock_epoch = Arc::new(AtomicU64::new(1));
    let cached_pins = Arc::new(Mutex::new(ScopedPinCache::default()));
    let lock_passphrase_hash: Arc<Mutex<Option<[u8; 32]>>> = Arc::new(Mutex::new(None));
    let failed_unlock_attempts = Arc::new(AtomicU32::new(0));
    let identities_removed = Arc::new(AtomicBool::new(false));
    let active_conns = Arc::new(AtomicUsize::new(0));

    let stop_t = Arc::clone(&stop);
    let timeout_t = Arc::clone(&pin_timeout_secs);
    let epoch_t = Arc::clone(&lock_epoch);
    let cache_t = Arc::clone(&cached_pins);
    let lock_hash_t = Arc::clone(&lock_passphrase_hash);
    let failed_unlocks_t = Arc::clone(&failed_unlock_attempts);
    let removed_t = Arc::clone(&identities_removed);
    let sock_for_thread = config.socket_path.clone();

    let jh = std::thread::Builder::new()
        .name("sentinel-zt-agent".to_string())
        .spawn(move || {
            let _hold_lock = socket_lock;
            let mut last_prune = Instant::now();
            while !stop_t.load(Ordering::SeqCst) {
                if last_prune.elapsed() >= Duration::from_secs(5) {
                    if let Ok(mut guard) = cache_t.lock() {
                        guard.prune_expired();
                    }
                    last_prune = Instant::now();
                }

                // Wait on listener fd via `poll(2)` (zero idle busy-spin wakeups!).
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: Valid single pollfd pointer for 250ms wake interval.
                let prc = unsafe { libc::poll(&mut pfd, 1, 250) };
                if stop_t.load(Ordering::SeqCst) {
                    break;
                }
                if prc <= 0 {
                    continue;
                }

                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_t.load(Ordering::SeqCst) {
                            break;
                        }
                        if active_conns.load(Ordering::SeqCst) >= MAX_AGENT_CONNS {
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));
                        let peer_pid = match verify_peer_uid(&stream) {
                            Ok(pid) => pid,
                            Err(e) => {
                                audit.record_outcome_safe(
                                    "agent.peer",
                                    AuditPhase::Denied,
                                    &sock_for_thread.to_string_lossy(),
                                    &e.to_string(),
                                );
                                continue;
                            }
                        };
                        active_conns.fetch_add(1, Ordering::SeqCst);
                        let conns_c = Arc::clone(&active_conns);
                        let stop_c = Arc::clone(&stop_t);
                        let mod_c: Arc<dyn AgentSignerBackend> = module.clone();
                        let prompt_c = Arc::clone(&pin_prompt);
                        let ev_c = on_event.clone();
                        let timeout_c = Arc::clone(&timeout_t);
                        let epoch_c = Arc::clone(&epoch_t);
                        let cache_c = Arc::clone(&cache_t);
                        let lock_hash_c = Arc::clone(&lock_hash_t);
                        let failed_unlocks_c = Arc::clone(&failed_unlocks_t);
                        let removed_c = Arc::clone(&removed_t);
                        let audit_c = audit.clone();
                        let sock_c = sock_for_thread.clone();
                        let spawn_res = std::thread::Builder::new()
                            .name("sentinel-agent-conn".to_string())
                            .spawn(move || {
                                struct ConnGuard(Arc<AtomicUsize>);
                                impl Drop for ConnGuard {
                                    fn drop(&mut self) {
                                        self.0.fetch_sub(1, Ordering::SeqCst);
                                    }
                                }
                                let _cg = ConnGuard(conns_c);
                                handle_agent_connection(
                                    stream,
                                    peer_pid,
                                    &stop_c,
                                    mod_c.as_ref(),
                                    &prompt_c,
                                    &ev_c,
                                    &timeout_c,
                                    &epoch_c,
                                    &cache_c,
                                    &lock_hash_c,
                                    &failed_unlocks_c,
                                    &removed_c,
                                    &audit_c,
                                    &sock_c,
                                );
                            });
                        if spawn_res.is_err() {
                            active_conns.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            let _ = remove_socket_if_owned_matching(&sock_for_thread, sock_identity);
        })?;

    Ok(ZeroTrustAgentHandle {
        socket_path: config.socket_path,
        stop,
        pin_timeout_secs,
        lock_epoch,
        cached_pins,
        lock_passphrase_hash,
        identities_removed,
        join_handle: Arc::new(Mutex::new(Some(jh))),
        socket_identity: sock_identity,
    })
}

/// Check whether a native OS system-modal pinentry helper (`pinentry-gnome3` or `pinentry-qt`)
/// is installed so Wayland/GNOME/KDE can pop the PIN dialog directly over active terminals.
pub fn find_system_pinentry_binary() -> Option<PathBuf> {
    let is_kde = std::env::var("XDG_CURRENT_DESKTOP")
        .map(|d| d.to_ascii_uppercase().contains("KDE"))
        .unwrap_or(false);
    if is_kde {
        resolve_system_binary(&["/usr/bin/pinentry-qt", "/usr/bin/pinentry-gnome3"]).ok()
    } else {
        resolve_system_binary(&["/usr/bin/pinentry-gnome3", "/usr/bin/pinentry-qt"]).ok()
    }
}

fn assuan_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\r' => out.push_str("%0D"),
            '\n' => out.push_str("%0A"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    s.chars().take(max_chars).collect()
}

fn assuan_unescape_to_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Read one newline-terminated Assuan line directly byte-by-byte without an unzeroized `BufReader`,
/// always scrubbing partial output and the scratch byte on I/O errors.
#[cfg(test)]
fn read_assuan_line_raw<R: Read>(reader: &mut R, out: &mut Vec<u8>) -> Result<usize> {
    zeroize_vec_full(out);
    let mut byte = [0u8; 1];
    let mut count = 0usize;
    while count < 2048 {
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                count += 1;
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    out.push(byte[0]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                byte.zeroize();
                zeroize_vec_full(out);
                return Err(SentinelError::Io(e));
            }
        }
    }
    byte.zeroize();
    Ok(count)
}

/// Poll an fd with a hard wall-clock deadline before reading an Assuan line so hung prompts
/// never wedge the agent indefinitely.
fn read_assuan_line_fd_with_deadline<R: Read + AsRawFd>(
    reader: &mut R,
    out: &mut Vec<u8>,
    deadline: Instant,
) -> Result<usize> {
    zeroize_vec_full(out);
    let fd = reader.as_raw_fd();
    let mut byte = [0u8; 1];
    let mut count = 0usize;
    while count < 2048 {
        let now = Instant::now();
        if now >= deadline {
            byte.zeroize();
            zeroize_vec_full(out);
            return Err(SentinelError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "PIN prompt timed out",
            )));
        }
        let rem_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, 500) as i32;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: Valid single pollfd pointer for bounded wait.
        let prc = unsafe { libc::poll(&mut pfd, 1, rem_ms) };
        if prc < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            byte.zeroize();
            zeroize_vec_full(out);
            return Err(SentinelError::Io(err));
        }
        if prc == 0 {
            continue;
        }
        match reader.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                count += 1;
                if byte[0] == b'\n' {
                    break;
                }
                if byte[0] != b'\r' {
                    out.push(byte[0]);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                byte.zeroize();
                zeroize_vec_full(out);
                return Err(SentinelError::Io(e));
            }
        }
    }
    byte.zeroize();
    Ok(count)
}

/// Soundly zeroize both initialized bytes and uninitialized spare capacity of a `Vec<u8>`
/// without ever calling `set_len(cap)` on uninitialized memory.
fn zeroize_vec_full(v: &mut Vec<u8>) {
    v.as_mut_slice().zeroize();
    for slot in v.spare_capacity_mut() {
        // SAFETY: `MaybeUninit::as_mut_ptr` points to valid writable backing storage inside
        // the Vec's allocation; writing zeros via `write_volatile` never creates a reference
        // to uninitialized memory.
        unsafe {
            std::ptr::write_volatile(slot.as_mut_ptr(), 0u8);
        }
    }
    compiler_fence(Ordering::SeqCst);
    v.clear();
}

/// Prompt for the user's DoD CAC PIN via the OS privileged system-modal prompter
/// (`pinentry-gnome3` / `pinentry-qt`) over Assuan stdin/stdout.
///
/// Uses an RAII `ChildGuard` (no zombie leaks on early error), checks every setup `"OK"` reply,
/// reads stdout byte-by-byte without an unzeroized `BufReader`, supports chunked `D ` lines,
/// and copies PIN bytes directly into a page-isolated `mlock`ed `PinBuffer`.
pub fn prompt_pin_via_system_pinentry(req: &AgentSignPrompt) -> Result<Option<PinBuffer>> {
    let Some(pinentry_bin) = find_system_pinentry_binary() else {
        return Err(SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "system pinentry helper not found",
        )));
    };

    let mut cmd = Command::new(&pinentry_bin);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for key in [
        "DBUS_SESSION_BUS_ADDRESS",
        "WAYLAND_DISPLAY",
        "DISPLAY",
        "XDG_RUNTIME_DIR",
        "XDG_SESSION_TYPE",
        "XDG_CURRENT_DESKTOP",
        "HOME",
        "USER",
        "LANG",
        "LC_ALL",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }

    struct ChildGuard(Option<Child>);
    impl Drop for ChildGuard {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }

    let mut child = cmd.spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| SentinelError::Io(std::io::Error::other("pinentry missing stdin")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| SentinelError::Io(std::io::Error::other("pinentry missing stdout")))?;
    let mut child_guard = ChildGuard(Some(child));

    let deadline = Instant::now() + PIN_PROMPT_TIMEOUT;
    let mut raw_line = Vec::with_capacity(256);
    // Consume initial greeting ("OK Pleased to meet you").
    let _ = read_assuan_line_fd_with_deadline(&mut stdout, &mut raw_line, deadline)?;
    let greeting_ok = raw_line.starts_with(b"OK");
    zeroize_vec_full(&mut raw_line);
    if !greeting_ok {
        return Err(SentinelError::Security(
            "pinentry did not emit OK greeting".into(),
        ));
    }

    let warn_suffix = if req.final_try_warning {
        "\nWARNING: FINAL PIN ATTEMPT REMAINING."
    } else if req.retries_low_warning {
        "\nNotice: Smart card PIN retry count is low."
    } else {
        ""
    };
    let clean_fp = req
        .verified_hostkey_fp
        .as_deref()
        .map(|h| truncate_chars(&sanitize_terminal(h), 96));
    let clean_hint = req
        .target_host
        .as_deref()
        .map(|h| truncate_chars(&sanitize_terminal(h), 96));
    let host_phrase = match (&clean_fp, &clean_hint, req.is_forwarded) {
        (Some(fp), Some(hint), true) => {
            format!(" (FORWARDED; verified hostkey {fp}; unverified hint: {hint})")
        }
        (Some(fp), None, true) => format!(" (FORWARDED; verified hostkey {fp})"),
        (Some(fp), Some(hint), false) => {
            format!(" (verified hostkey {fp}; hint: {hint})")
        }
        (Some(fp), None, false) => format!(" (verified hostkey {fp})"),
        (None, Some(hint), true) => {
            format!(" (FORWARDED; UNVERIFIED host hint: {hint})")
        }
        (None, Some(hint), false) => format!(" (UNVERIFIED host hint: {hint})"),
        (None, None, true) => " (FORWARDED; unverified host)".to_string(),
        (None, None, false) => " (unverified caller; no session-bind)".to_string(),
    };
    let ctx_suffix = req
        .auth_context
        .as_deref()
        .map(|c| format!("\nContext: {}", truncate_chars(&sanitize_terminal(c), 160)))
        .unwrap_or_default();
    let clean_key = truncate_chars(&sanitize_terminal(&req.key_label), 128);
    let clean_algo = truncate_chars(&sanitize_terminal(&req.algorithm), 48);
    let desc = format!(
        "Authorize signing{host_phrase} with {clean_key} ({clean_algo}).{ctx_suffix}{warn_suffix}"
    );

    let setup_cmds = [
        "SETTITLE Sentinel".to_string(),
        format!("SETDESC {}", assuan_escape(&desc)),
        "SETPROMPT CAC PIN:".to_string(),
        "SETOK Approve".to_string(),
        "SETCANCEL Deny".to_string(),
    ];

    for c in &setup_cmds {
        writeln!(stdin, "{c}")?;
        stdin.flush()?;
        let _ = read_assuan_line_fd_with_deadline(&mut stdout, &mut raw_line, deadline)?;
        let ok = raw_line.starts_with(b"OK");
        zeroize_vec_full(&mut raw_line);
        if !ok {
            return Err(SentinelError::Security(
                "pinentry rejected prompt setup command".into(),
            ));
        }
    }

    writeln!(stdin, "GETPIN")?;
    stdin.flush()?;

    let mut locked_pin = PinBuffer::new_locked_capacity(128)?;
    let mut got_data = false;
    loop {
        let n = match read_assuan_line_fd_with_deadline(&mut stdout, &mut raw_line, deadline) {
            Ok(n) => n,
            Err(e) => {
                zeroize_vec_full(&mut raw_line);
                locked_pin.scrub();
                return Err(e);
            }
        };
        if n == 0 {
            zeroize_vec_full(&mut raw_line);
            break;
        }
        if raw_line.starts_with(b"D ") {
            let mut unescaped = assuan_unescape_to_bytes(&raw_line[2..]);
            zeroize_vec_full(&mut raw_line);
            for &b in &unescaped {
                if locked_pin.push_byte(b).is_err() {
                    zeroize_vec_full(&mut unescaped);
                    locked_pin.scrub();
                    return Err(SentinelError::InvalidInput(
                        "PIN input exceeds maximum supported length".into(),
                    ));
                }
            }
            got_data = !locked_pin.is_empty();
            zeroize_vec_full(&mut unescaped);
        } else if raw_line.starts_with(b"OK") {
            zeroize_vec_full(&mut raw_line);
            break;
        } else if raw_line.starts_with(b"ERR") {
            let err_text = String::from_utf8_lossy(&raw_line).to_ascii_lowercase();
            zeroize_vec_full(&mut raw_line);
            let is_cancel = err_text.contains("83886179") || err_text.contains("cancel");
            locked_pin.scrub();
            if !is_cancel {
                return Err(SentinelError::Io(std::io::Error::other(format!(
                    "system pinentry failed: {}",
                    err_text.trim()
                ))));
            }
            got_data = false;
            break;
        } else {
            zeroize_vec_full(&mut raw_line);
        }
    }

    let _ = writeln!(stdin, "BYE");
    let _ = stdin.flush();
    drop(stdin);
    // Bounded exit wait (max 2s) before ChildKillGuard terminates a hung helper (Codex Low #1).
    let exit_deadline = Instant::now() + Duration::from_secs(2);
    if let Some(ref mut c) = child_guard.0 {
        while Instant::now() < exit_deadline {
            match c.try_wait() {
                Ok(Some(_)) => {
                    child_guard.0 = None;
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(25)),
                Err(_) => break,
            }
        }
    }
    if got_data && !locked_pin.is_empty() {
        Ok(Some(locked_pin))
    } else {
        locked_pin.scrub();
        Ok(None)
    }
}

/// Format verified hostkey fingerprint, forwarding posture, and auth context identically for
/// CLI Zenity and `/dev/tty` fallback prompts (AxL residual #1). Unbound callers NEVER render
/// as a verified local/direct target.
pub fn format_fallback_pin_prompt(req: &AgentSignPrompt) -> (String, String) {
    let warn = if req.final_try_warning {
        " [FINAL PIN ATTEMPT REMAINING]"
    } else if req.retries_low_warning {
        " [LOW PIN RETRIES]"
    } else {
        ""
    };
    let target_clause = match (&req.verified_hostkey_fp, req.target_host.as_deref()) {
        (Some(fp), Some(h)) if req.is_forwarded => format!(
            "FORWARDED via verified host {} (unverified hint: {})",
            sanitize_terminal(fp),
            sanitize_terminal(h)
        ),
        (Some(fp), None) if req.is_forwarded => {
            format!("FORWARDED via verified host {}", sanitize_terminal(fp))
        }
        (Some(fp), Some(h)) => format!(
            "verified host {} (unverified hint: {})",
            sanitize_terminal(fp),
            sanitize_terminal(h)
        ),
        (Some(fp), None) => format!("verified host {}", sanitize_terminal(fp)),
        (None, Some(h)) => format!(
            "UNVERIFIED CALLER (no OpenSSH session-bind; may be forwarded or local; unverified hint: {})",
            sanitize_terminal(h)
        ),
        (None, None) => {
            "UNVERIFIED CALLER (no OpenSSH session-bind; may be forwarded or local)".to_string()
        }
    };
    let ctx_suffix = req
        .auth_context
        .as_deref()
        .map(|c| format!(" | {}", sanitize_terminal(c)))
        .unwrap_or_default();
    let tty_prompt = format!(
        "Sentinel Zero Trust CAC PIN [{target_clause}] ({} / {}){ctx_suffix}{warn}: ",
        sanitize_terminal(&req.key_label),
        sanitize_terminal(&req.algorithm)
    );
    let zenity_body = format!(
        "Authorize {} signing with {}\nTarget: {target_clause}{ctx_suffix}{warn}\nEnter DoD CAC PIN:",
        sanitize_terminal(&req.algorithm),
        sanitize_terminal(&req.key_label)
    );
    (tty_prompt, zenity_body)
}

/// Default CLI PIN prompt: serialized across concurrent connections so prompts never overlap or
/// race on TTY state; prefers OS system-modal `pinentry-gnome3`/`pinentry-qt`, then hardened
/// `zenity --no-markup`, then raw `/dev/tty`.
pub fn default_cli_pin_prompt() -> PinPromptFn {
    let prompt_mutex = Arc::new(Mutex::new(()));
    Arc::new(move |req: &AgentSignPrompt| {
        let _guard = prompt_mutex
            .lock()
            .map_err(|_| SentinelError::Security("CLI PIN prompt lock poisoned".into()))?;

        let has_gui = std::env::var_os("WAYLAND_DISPLAY").is_some()
            || std::env::var_os("DISPLAY").is_some()
            || std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some();
        if has_gui && find_system_pinentry_binary().is_some() {
            match prompt_pin_via_system_pinentry(req) {
                Ok(opt) => return Ok(opt),
                Err(_) => {
                    // Fall through to zenity / TTY only on helper failure (never on explicit Cancel).
                }
            }
        }

        let warn = if req.final_try_warning {
            " [FINAL PIN ATTEMPT REMAINING]"
        } else if req.retries_low_warning {
            " [LOW PIN RETRIES]"
        } else {
            ""
        };
        let (prompt_text, zenity_body) = format_fallback_pin_prompt(req);

        if (std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some())
            && let Ok(zenity) = resolve_system_binary(&["/usr/bin/zenity"])
        {
            let title = format!("Sentinel{warn}");
            let mut cmd = Command::new(&zenity);
            cmd.env_clear()
                .env("PATH", "/usr/bin:/bin")
                .args([
                    "--entry",
                    "--hide-text",
                    "--no-markup",
                    "--title",
                    &title,
                    "--text",
                    &zenity_body,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null());
            for key in [
                "WAYLAND_DISPLAY",
                "DISPLAY",
                "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS",
                "HOME",
                "USER",
                "LANG",
                "LC_ALL",
            ] {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
            let mut child = cmd.spawn()?;
            let deadline = Instant::now() + PIN_PROMPT_TIMEOUT;
            let status = loop {
                if let Some(st) = child.try_wait()? {
                    break st;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Ok(None);
                }
                std::thread::sleep(Duration::from_millis(50));
            };
            let mut raw = Vec::new();
            if let Some(stdout) = child.stdout.take() {
                let _ = stdout.take(256).read_to_end(&mut raw);
            }
            if !status.success() {
                zeroize_vec_full(&mut raw);
                return Ok(None);
            }
            while matches!(raw.last(), Some(b'\n' | b'\r')) {
                raw.pop();
            }
            if raw.is_empty() {
                zeroize_vec_full(&mut raw);
                return Ok(None);
            }
            let pin_res = PinBuffer::try_from_bytes(&raw);
            zeroize_vec_full(&mut raw);
            let pin = pin_res?;
            return Ok(Some(pin));
        }

        let pin = read_pin_from_tty(&prompt_text)?;
        if pin.is_empty() {
            return Ok(None);
        }
        Ok(Some(pin))
    })
}

fn prepare_private_socket_dir(socket_path: &Path) -> Result<()> {
    let parent = socket_path
        .parent()
        .ok_or_else(|| SentinelError::InvalidInput("agent socket has no parent dir".into()))?;

    // Refuse putting sockets directly inside shared/system/home root directories so Sentinel
    // can never `chmod 0700 /tmp` or mutate permissions on `$HOME` or `$XDG_RUNTIME_DIR`.
    let forbidden_direct = [
        Some(PathBuf::from("/")),
        Some(PathBuf::from("/tmp")),
        Some(PathBuf::from("/var/tmp")),
        Some(PathBuf::from("/run")),
        std::env::var_os("HOME").map(PathBuf::from),
        std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from),
    ];
    if forbidden_direct.iter().flatten().any(|f| f == parent) {
        return Err(SentinelError::Security(format!(
            "refusing to bind Sentinel socket directly inside shared/root directory {}; use a dedicated private subdirectory",
            parent.display()
        )));
    }

    match fs::symlink_metadata(parent) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(SentinelError::Security(format!(
                    "refusing non-directory agent socket parent: {}",
                    parent.display()
                )));
            }
            if meta.uid() != current_euid() {
                return Err(SentinelError::Security(format!(
                    "agent socket dir {} not owned by current user",
                    parent.display()
                )));
            }
            if (meta.mode() & 0o077) != 0 {
                return Err(SentinelError::Security(format!(
                    "agent socket dir {} has overly permissive mode {:o} (must be 0700)",
                    parent.display(),
                    meta.mode() & 0o777
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)?;
            let meta = fs::symlink_metadata(parent)?;
            if meta.file_type().is_symlink()
                || !meta.file_type().is_dir()
                || meta.uid() != current_euid()
            {
                return Err(SentinelError::Security(format!(
                    "failed to create private socket directory {}",
                    parent.display()
                )));
            }
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
        Err(e) => return Err(SentinelError::Io(e)),
    }
    Ok(())
}

fn remove_socket_if_owned_matching(
    socket_path: &Path,
    expected_dev_ino: Option<(u64, u64)>,
) -> Result<()> {
    match fs::symlink_metadata(socket_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                return Err(SentinelError::Security(format!(
                    "refusing to remove non-socket path at {}",
                    socket_path.display()
                )));
            }
            if meta.uid() != current_euid() {
                return Err(SentinelError::Security(format!(
                    "refusing to remove socket owned by another UID at {}",
                    socket_path.display()
                )));
            }
            if let Some((dev, ino)) = expected_dev_ino {
                if meta.dev() != dev || meta.ino() != ino {
                    // A newer daemon already replaced this socket; never unlink it!
                    return Ok(());
                }
            }
            fs::remove_file(socket_path)?;
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(SentinelError::Io(e)),
    }
}

fn verify_peer_uid(stream: &UnixStream) -> Result<i32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: Valid Unix domain socket fd and properly sized `ucred` struct.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(SentinelError::Security(
            "failed to read SO_PEERCRED on agent client".into(),
        ));
    }
    if cred.uid != current_euid() {
        return Err(SentinelError::Security(format!(
            "rejected agent client from unauthorized UID {} (expected {})",
            cred.uid,
            current_euid()
        )));
    }
    Ok(cred.pid)
}

#[allow(clippy::too_many_arguments)]
fn handle_agent_connection(
    mut stream: UnixStream,
    peer_pid: i32,
    stop: &Arc<AtomicBool>,
    backend: &dyn AgentSignerBackend,
    pin_prompt: &PinPromptFn,
    on_event: &Option<ActivityEventFn>,
    pin_timeout_secs: &Arc<AtomicU64>,
    lock_epoch: &Arc<AtomicU64>,
    cached_pins: &Arc<Mutex<ScopedPinCache>>,
    lock_passphrase_hash: &Arc<Mutex<Option<[u8; 32]>>>,
    failed_unlock_attempts: &Arc<AtomicU32>,
    identities_removed: &Arc<AtomicBool>,
    audit: &AuditSink,
    socket_path: &Path,
) {
    let peer_target_hint = resolve_peer_ssh_target(peer_pid);
    let mut verified_bind: Option<VerifiedSessionBind> = None;
    let mut saw_sign_request = false;
    let mut seen_session_ids: Vec<Vec<u8>> = Vec::new();

    while !stop.load(Ordering::SeqCst) {
        let Ok((msg_type, mut payload)) =
            read_agent_message_with_deadline(&mut stream, stop, AGENT_FRAME_DEADLINE)
        else {
            break;
        };
        if stop.load(Ordering::SeqCst) {
            zeroize_vec_full(&mut payload);
            break;
        }
        let is_locked = lock_passphrase_hash
            .lock()
            .map(|g| g.is_some())
            .unwrap_or(true);
        // Default-deny authority check for agent-mutating RFC 9987 control messages
        // (LOCK, UNLOCK, REMOVE_ALL_IDENTITIES): unbound connections (including forwarded
        // SSH clients that skip session-bind@openssh.com) never inherit local trust.
        let conn_is_verified_direct = verified_bind
            .as_ref()
            .map(|b| !b.is_forwarding)
            .unwrap_or(false);
        let bind_state_label = match verified_bind.as_ref() {
            None => "unbound",
            Some(b) if b.is_forwarding => "forwarded",
            Some(_) => "verified_direct",
        };

        let reply = match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                if is_locked || identities_removed.load(Ordering::SeqCst) {
                    encode_identities_answer(&[])
                } else {
                    let ids = backend.list_signing_identities().unwrap_or_default();
                    encode_identities_answer(&ids)
                }
            }
            SSH_AGENTC_EXTENSION => {
                let mut pos = 0usize;
                let ext_name = read_ssh_string(&payload, &mut pos).ok();
                if ext_name == Some(b"session-bind@openssh.com") {
                    if saw_sign_request && verified_bind.is_none() {
                        audit.record_outcome_safe(
                            "agent.session_bind",
                            AuditPhase::Denied,
                            &socket_path.to_string_lossy(),
                            &format!(
                                "peer_pid={peer_pid} sent late session-bind after signing on unbound connection"
                            ),
                        );
                        vec![SSH_AGENT_EXTENSION_FAILURE]
                    } else if seen_session_ids.len() >= 4 {
                        audit.record_outcome_safe(
                            "agent.session_bind",
                            AuditPhase::Denied,
                            &socket_path.to_string_lossy(),
                            &format!(
                                "peer_pid={peer_pid} exceeded per-connection session-bind limit"
                            ),
                        );
                        vec![SSH_AGENT_EXTENSION_FAILURE]
                    } else {
                        match verify_session_bind_extension(&payload) {
                            Ok(bind) => {
                                if seen_session_ids
                                    .iter()
                                    .any(|sid| sid.as_slice() == bind.session_id.as_slice())
                                {
                                    audit.record_outcome_safe(
                                        "agent.session_bind",
                                        AuditPhase::Denied,
                                        &socket_path.to_string_lossy(),
                                        &format!(
                                            "peer_pid={peer_pid} sent duplicate session_id in session-bind"
                                        ),
                                    );
                                    vec![SSH_AGENT_EXTENSION_FAILURE]
                                } else if let Some(prev) = &mut verified_bind {
                                    if prev.hostkey_sha256 != bind.hostkey_sha256 {
                                        audit.record_outcome_safe(
                                            "agent.session_bind",
                                            AuditPhase::Denied,
                                            &socket_path.to_string_lossy(),
                                            &format!(
                                                "peer_pid={peer_pid} attempted mid-connection hostkey rebind"
                                            ),
                                        );
                                        vec![SSH_AGENT_EXTENSION_FAILURE]
                                    } else {
                                        if bind.is_forwarding {
                                            prev.is_forwarding = true;
                                        }
                                        seen_session_ids.push(bind.session_id);
                                        vec![SSH_AGENT_SUCCESS]
                                    }
                                } else {
                                    audit.record_outcome_safe(
                                        "agent.session_bind",
                                        AuditPhase::Completed,
                                        &socket_path.to_string_lossy(),
                                        &format!(
                                            "peer_pid={peer_pid} verified session-bind hostkey={} forwarded={}",
                                            bind.ssh_fingerprint, bind.is_forwarding
                                        ),
                                    );
                                    seen_session_ids.push(bind.session_id.clone());
                                    verified_bind = Some(bind);
                                    vec![SSH_AGENT_SUCCESS]
                                }
                            }
                            Err(reason) => {
                                audit.record_outcome_safe(
                                    "agent.session_bind",
                                    AuditPhase::Denied,
                                    &socket_path.to_string_lossy(),
                                    &format!(
                                        "peer_pid={peer_pid} rejected session-bind@openssh.com: {reason}"
                                    ),
                                );
                                vec![SSH_AGENT_EXTENSION_FAILURE]
                            }
                        }
                    }
                } else {
                    vec![SSH_AGENT_EXTENSION_FAILURE]
                }
            }
            SSH_AGENTC_SIGN_REQUEST => {
                saw_sign_request = true;
                if is_locked || identities_removed.load(Ordering::SeqCst) {
                    vec![SSH_AGENT_FAILURE]
                } else {
                    handle_sign_request(
                        &payload,
                        peer_pid,
                        peer_target_hint.as_deref(),
                        verified_bind.as_ref(),
                        stop,
                        backend,
                        pin_prompt,
                        on_event,
                        pin_timeout_secs,
                        lock_epoch,
                        cached_pins,
                        lock_passphrase_hash,
                        identities_removed,
                        audit,
                        socket_path,
                    )
                }
            }
            SSH_AGENTC_LOCK => {
                let res = if !conn_is_verified_direct || is_locked {
                    if !conn_is_verified_direct {
                        audit.record_outcome_safe(
                            "agent.lock",
                            AuditPhase::Denied,
                            &socket_path.to_string_lossy(),
                            &format!(
                                "denied SSH_AGENTC_LOCK from {bind_state_label} session (peer_pid={peer_pid})"
                            ),
                        );
                    }
                    vec![SSH_AGENT_FAILURE]
                } else {
                    let mut pos = 0usize;
                    let pass_res = read_ssh_string(&payload, &mut pos);
                    match pass_res.and_then(sha256_bytes) {
                        Ok(hash) => {
                            let newly_locked = lock_passphrase_hash
                                .lock()
                                .map(|mut lg| {
                                    if lg.is_some() {
                                        false
                                    } else {
                                        *lg = Some(hash);
                                        true
                                    }
                                })
                                .unwrap_or(false);
                            if newly_locked {
                                lock_epoch.fetch_add(1, Ordering::SeqCst);
                                if let Ok(mut guard) = cached_pins.lock() {
                                    guard.clear_all();
                                }
                                failed_unlock_attempts.store(0, Ordering::SeqCst);
                                audit.record_outcome_safe(
                                    "agent.lock",
                                    AuditPhase::Completed,
                                    &socket_path.to_string_lossy(),
                                    &format!(
                                        "peer_pid={peer_pid} locked agent via SSH_AGENTC_LOCK"
                                    ),
                                );
                                vec![SSH_AGENT_SUCCESS]
                            } else {
                                vec![SSH_AGENT_FAILURE]
                            }
                        }
                        Err(_) => vec![SSH_AGENT_FAILURE],
                    }
                };
                zeroize_vec_full(&mut payload);
                res
            }
            SSH_AGENTC_UNLOCK => {
                let prior_fails = failed_unlock_attempts.load(Ordering::SeqCst);
                let res = if !conn_is_verified_direct || prior_fails >= MAX_FAILED_UNLOCK_ATTEMPTS {
                    audit.record_outcome_safe(
                        "agent.unlock",
                        AuditPhase::Denied,
                        &socket_path.to_string_lossy(),
                        &format!(
                            "denied SSH_AGENTC_UNLOCK (session={bind_state_label}, failed_unlocks={prior_fails}, peer_pid={peer_pid})"
                        ),
                    );
                    vec![SSH_AGENT_FAILURE]
                } else {
                    let mut pos = 0usize;
                    match read_ssh_string(&payload, &mut pos).and_then(sha256_bytes) {
                        Ok(candidate) => {
                            let unlocked = lock_passphrase_hash
                                .lock()
                                .ok()
                                .and_then(|mut lg| {
                                    let stored = (*lg)?;
                                    if constant_time_eq(&stored, &candidate) {
                                        *lg = None;
                                        Some(true)
                                    } else {
                                        Some(false)
                                    }
                                })
                                .unwrap_or(false);
                            if unlocked {
                                failed_unlock_attempts.store(0, Ordering::SeqCst);
                                // Note (Codex #2): unlock NEVER clears `identities_removed`;
                                // card re-insertion or explicit `restore_identities` restores them.
                                audit.record_outcome_safe(
                                    "agent.unlock",
                                    AuditPhase::Completed,
                                    &socket_path.to_string_lossy(),
                                    &format!(
                                        "peer_pid={peer_pid} unlocked agent via SSH_AGENTC_UNLOCK"
                                    ),
                                );
                                vec![SSH_AGENT_SUCCESS]
                            } else {
                                let attempts = failed_unlock_attempts
                                    .fetch_add(1, Ordering::SeqCst)
                                    .saturating_add(1);
                                std::thread::sleep(Duration::from_millis(250));
                                audit.record_outcome_safe(
                                    "agent.unlock",
                                    AuditPhase::Denied,
                                    &socket_path.to_string_lossy(),
                                    &format!(
                                        "peer_pid={peer_pid} failed SSH_AGENTC_UNLOCK attempt #{attempts}"
                                    ),
                                );
                                vec![SSH_AGENT_FAILURE]
                            }
                        }
                        Err(_) => vec![SSH_AGENT_FAILURE],
                    }
                };
                zeroize_vec_full(&mut payload);
                res
            }
            SSH_AGENTC_REMOVE_ALL_IDENTITIES => {
                if !conn_is_verified_direct || is_locked {
                    if !conn_is_verified_direct {
                        audit.record_outcome_safe(
                            "agent.remove_all",
                            AuditPhase::Denied,
                            &socket_path.to_string_lossy(),
                            &format!(
                                "denied SSH_AGENTC_REMOVE_ALL_IDENTITIES from {bind_state_label} session (peer_pid={peer_pid})"
                            ),
                        );
                    }
                    vec![SSH_AGENT_FAILURE]
                } else {
                    lock_epoch.fetch_add(1, Ordering::SeqCst);
                    if let Ok(mut guard) = cached_pins.lock() {
                        guard.clear_all();
                    }
                    identities_removed.store(true, Ordering::SeqCst);
                    audit.record_outcome_safe(
                        "agent.remove_all",
                        AuditPhase::Completed,
                        &socket_path.to_string_lossy(),
                        &format!(
                            "peer_pid={peer_pid} removed agent identities via SSH_AGENTC_REMOVE_ALL_IDENTITIES"
                        ),
                    );
                    vec![SSH_AGENT_SUCCESS]
                }
            }
            _ => vec![SSH_AGENT_FAILURE],
        };

        if write_agent_message(&mut stream, &reply).is_err() {
            break;
        }
    }
}

/// Extract the target SSH host from `/proc/<pid>/cmdline` for a same-UID peer process
/// so timed PIN caches stay isolated per target server and prompts show the target host.
fn resolve_peer_ssh_target(peer_pid: i32) -> Option<String> {
    if peer_pid <= 0 {
        return None;
    }
    let raw = fs::read(format!("/proc/{peer_pid}/cmdline")).ok()?;
    let args: Vec<String> = raw
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).to_string())
        .collect();
    parse_ssh_cmdline_target(&args)
}

fn parse_ssh_cmdline_target(args: &[String]) -> Option<String> {
    let bin = Path::new(args.first()?.as_str())
        .file_name()
        .and_then(|n| n.to_str())?
        .to_ascii_lowercase();

    if bin == "scp" {
        const SCP_OPTS_WITH_ARG: &[char] = &['c', 'D', 'F', 'i', 'J', 'l', 'o', 'P', 'S'];
        let mut i = 1usize;
        let mut after_dd = false;
        while i < args.len() {
            let tok = args[i].as_str();
            if !after_dd {
                if tok == "--" {
                    after_dd = true;
                    i += 1;
                    continue;
                }
                if tok.starts_with('-') && tok.len() >= 2 {
                    let mut consumes_next = false;
                    let chars: Vec<char> = tok[1..].chars().collect();
                    for (idx, &ch) in chars.iter().enumerate() {
                        if SCP_OPTS_WITH_ARG.contains(&ch) {
                            if idx + 1 == chars.len() {
                                consumes_next = true;
                            }
                            break;
                        }
                    }
                    i += if consumes_next { 2 } else { 1 };
                    continue;
                }
            }
            if !tok.starts_with('/') && !tok.starts_with('.') {
                if let Some((left, _)) = tok.split_once(':') {
                    let host = normalize_target_host(left);
                    if !host.is_empty() {
                        return Some(host);
                    }
                }
            }
            i += 1;
        }
        return None;
    }

    if bin != "ssh" && bin != "sftp" {
        return None;
    }

    // OpenSSH options that consume an argument token (handles bundled flags like `-tl user host`).
    const OPTS_WITH_ARG: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'P', 'p', 'Q',
        'R', 'S', 'W', 'w',
    ];

    let mut i = 1usize;
    let mut explicit_port: Option<String> = None;
    let mut after_double_dash = false;
    while i < args.len() {
        let tok = args[i].as_str();
        if !after_double_dash {
            if tok == "--" {
                after_double_dash = true;
                i += 1;
                continue;
            }
            if tok.starts_with('-') && tok.len() >= 2 {
                let chars: Vec<char> = tok[1..].chars().collect();
                let mut consumes_next = false;
                for (idx, &ch) in chars.iter().enumerate() {
                    if OPTS_WITH_ARG.contains(&ch) {
                        if ch == 'p' || ch == 'P' {
                            let val = if idx + 1 < chars.len() {
                                chars[idx + 1..].iter().collect::<String>()
                            } else {
                                args.get(i + 1).cloned().unwrap_or_default()
                            };
                            if val.bytes().all(|b| b.is_ascii_digit())
                                && !val.is_empty()
                                && val != "22"
                            {
                                explicit_port = Some(val);
                            }
                        }
                        if idx + 1 == chars.len() {
                            consumes_next = true;
                        }
                        break;
                    }
                }
                i += if consumes_next { 2 } else { 1 };
                continue;
            }
        }

        let mut host = normalize_target_host(tok);
        if !host.is_empty() {
            if let Some(p) = explicit_port {
                if !host.contains(':') {
                    host = format!("{host}:{p}");
                }
            }
            return Some(truncate_chars(&host, 128));
        }
        i += 1;
    }
    None
}

fn normalize_target_host(raw: &str) -> String {
    let without_scheme = raw.strip_prefix("ssh://").unwrap_or(raw);
    let after_at = without_scheme
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(without_scheme);
    let cleaned = if let Some(rest) = after_at.strip_prefix('[') {
        if let Some((ip6, tail)) = rest.split_once(']') {
            if let Some(port) = tail.strip_prefix(':') {
                if !port.is_empty() && port != "22" && port.bytes().all(|b| b.is_ascii_digit()) {
                    format!("[{ip6}]:{port}")
                } else {
                    ip6.to_string()
                }
            } else {
                ip6.to_string()
            }
        } else {
            rest.to_string()
        }
    } else if after_at.matches(':').count() == 1 {
        let (h, p) = after_at.split_once(':').unwrap_or((after_at, ""));
        if !p.is_empty() && p != "22" && p.bytes().all(|b| b.is_ascii_digit()) {
            format!("{h}:{p}")
        } else {
            h.to_string()
        }
    } else {
        after_at.to_string()
    };
    truncate_chars(&sanitize_terminal(cleaned.trim()).to_ascii_lowercase(), 128)
}

/// Cryptographically verified OpenSSH `session-bind@openssh.com` binding state.
#[derive(Debug, Clone)]
struct VerifiedSessionBind {
    hostkey_sha256: String,
    ssh_fingerprint: String,
    session_id: Vec<u8>,
    is_forwarding: bool,
}

fn encode_base64_standard(data: &[u8], pad: bool) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    let mut chunks = data.chunks_exact(3);
    for c in chunks.by_ref() {
        let n = ((c[0] as u32) << 16) | ((c[1] as u32) << 8) | (c[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    let rem = chunks.remainder();
    if rem.len() == 1 {
        let n = (rem[0] as u32) << 16;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        if pad {
            out.push('=');
            out.push('=');
        }
    } else if rem.len() == 2 {
        let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        if pad {
            out.push('=');
        }
    }
    out
}

fn der_push_len(out: &mut Vec<u8>, len: usize) {
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xFF {
        out.push(0x81);
        out.push(len as u8);
    } else if len <= 0xFFFF {
        out.push(0x82);
        out.push((len >> 8) as u8);
        out.push((len & 0xFF) as u8);
    } else {
        out.push(0x83);
        out.push((len >> 16) as u8);
        out.push(((len >> 8) & 0xFF) as u8);
        out.push((len & 0xFF) as u8);
    }
}

fn der_wrap_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 6);
    out.push(tag);
    der_push_len(&mut out, body.len());
    out.extend_from_slice(body);
    out
}

fn der_encode_unsigned_int(raw: &[u8]) -> Vec<u8> {
    let trimmed = raw
        .iter()
        .position(|&b| b != 0)
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    let mut body = Vec::with_capacity(trimmed.len() + 1);
    if trimmed.is_empty() {
        body.push(0x00);
    } else {
        if (trimmed[0] & 0x80) != 0 {
            body.push(0x00);
        }
        body.extend_from_slice(trimmed);
    }
    der_wrap_tlv(0x02, &body)
}

fn der_to_spki_pem(der: &[u8]) -> String {
    let b64 = encode_base64_standard(der, true);
    let mut pem = String::with_capacity(b64.len() + 80);
    pem.push_str("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        if let Ok(line) = std::str::from_utf8(chunk) {
            pem.push_str(line);
            pem.push('\n');
        }
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    pem
}

/// Verify an OpenSSH `session-bind@openssh.com` extension cryptographically per PROTOCOL.agent
/// using `/usr/bin/openssl` (supports `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, and
/// `ssh-rsa` with `rsa-sha2-256`/`rsa-sha2-512`; rejects forged signatures and legacy SHA-1).
fn verify_session_bind_extension(
    payload: &[u8],
) -> std::result::Result<VerifiedSessionBind, String> {
    let mut pos = 0usize;
    let ext_name = read_ssh_string(payload, &mut pos).map_err(|e| e.to_string())?;
    if ext_name != b"session-bind@openssh.com" {
        return Err("not session-bind@openssh.com".into());
    }
    let hostkey_blob = read_ssh_string(payload, &mut pos).map_err(|e| e.to_string())?;
    let session_id = read_ssh_string(payload, &mut pos).map_err(|e| e.to_string())?;
    let signature_blob = read_ssh_string(payload, &mut pos).map_err(|e| e.to_string())?;
    let is_forwarding = payload
        .get(pos)
        .map(|&b| b != 0)
        .ok_or_else(|| "missing is_forwarding byte".to_string())?;
    if hostkey_blob.is_empty() || session_id.is_empty() || session_id.len() > 128 {
        return Err("invalid hostkey or session_id length".into());
    }

    let mut hk_pos = 0usize;
    let key_type = read_ssh_string(hostkey_blob, &mut hk_pos).map_err(|e| e.to_string())?;
    let mut sig_pos = 0usize;
    let sig_type = read_ssh_string(signature_blob, &mut sig_pos).map_err(|e| e.to_string())?;
    let sig_raw = read_ssh_string(signature_blob, &mut sig_pos).map_err(|e| e.to_string())?;

    let openssl = resolve_system_binary(&["/usr/bin/openssl"]).map_err(|e| e.to_string())?;
    let tmp = PrivateTempDir::new("sentinel-sessbind").map_err(|e| e.to_string())?;
    let msg_path = tmp.path().join("session_id.bin");
    let sig_path = tmp.path().join("sig.bin");
    write_file_atomic(&msg_path, session_id, 0o600).map_err(|e| e.to_string())?;

    let verified = match key_type {
        b"ssh-ed25519" => {
            if sig_type != b"ssh-ed25519" || sig_raw.len() != 64 {
                return Err("invalid ed25519 session-bind signature format".into());
            }
            let pub_bytes =
                read_ssh_string(hostkey_blob, &mut hk_pos).map_err(|e| e.to_string())?;
            if pub_bytes.len() != 32 {
                return Err("invalid ed25519 hostkey length".into());
            }
            const ED25519_SPKI_HDR: &[u8] = &[
                0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
            ];
            let mut spki = Vec::with_capacity(44);
            spki.extend_from_slice(ED25519_SPKI_HDR);
            spki.extend_from_slice(pub_bytes);
            let pub_path = tmp.path().join("pub.der");
            write_file_atomic(&pub_path, &spki, 0o600).map_err(|e| e.to_string())?;
            write_file_atomic(&sig_path, sig_raw, 0o600).map_err(|e| e.to_string())?;

            let out = sanitized_system_command(&openssl)
                .args(["pkeyutl", "-verify", "-pubin", "-inkey"])
                .arg(&pub_path)
                .args(["-keyform", "DER", "-rawin", "-in"])
                .arg(&msg_path)
                .arg("-sigfile")
                .arg(&sig_path)
                .output()
                .map_err(|e| e.to_string())?;
            out.status.success()
        }
        b"ecdsa-sha2-nistp256" | b"ecdsa-sha2-nistp384" | b"ecdsa-sha2-nistp521" => {
            if sig_type != key_type {
                return Err("ecdsa signature type mismatch".into());
            }
            let curve_name =
                read_ssh_string(hostkey_blob, &mut hk_pos).map_err(|e| e.to_string())?;
            let ec_point = read_ssh_string(hostkey_blob, &mut hk_pos).map_err(|e| e.to_string())?;
            let (hdr, expected_curve, expected_pt_len, digest_flag): (&[u8], &[u8], usize, &str) =
                match key_type {
                    b"ecdsa-sha2-nistp256" => (
                        &[
                            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
                            0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03,
                            0x42, 0x00,
                        ],
                        b"nistp256",
                        65,
                        "-sha256",
                    ),
                    b"ecdsa-sha2-nistp384" => (
                        &[
                            0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
                            0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
                        ],
                        b"nistp384",
                        97,
                        "-sha384",
                    ),
                    _ => (
                        &[
                            0x30, 0x81, 0x9b, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d,
                            0x02, 0x01, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x23, 0x03, 0x81, 0x86,
                            0x00,
                        ],
                        b"nistp521",
                        133,
                        "-sha512",
                    ),
                };
            if curve_name != expected_curve || ec_point.len() != expected_pt_len {
                return Err("ecdsa curve or point length mismatch".into());
            }
            let mut rs_pos = 0usize;
            let r_raw = read_ssh_string(sig_raw, &mut rs_pos).map_err(|e| e.to_string())?;
            let s_raw = read_ssh_string(sig_raw, &mut rs_pos).map_err(|e| e.to_string())?;
            let mut seq_body = Vec::with_capacity(r_raw.len() + s_raw.len() + 12);
            seq_body.extend_from_slice(&der_encode_unsigned_int(r_raw));
            seq_body.extend_from_slice(&der_encode_unsigned_int(s_raw));
            let der_sig = der_wrap_tlv(0x30, &seq_body);

            let mut spki = Vec::with_capacity(hdr.len() + ec_point.len());
            spki.extend_from_slice(hdr);
            spki.extend_from_slice(ec_point);
            let pub_path = tmp.path().join("pub.pem");
            write_file_atomic(&pub_path, der_to_spki_pem(&spki).as_bytes(), 0o600)
                .map_err(|e| e.to_string())?;
            write_file_atomic(&sig_path, &der_sig, 0o600).map_err(|e| e.to_string())?;

            let out = sanitized_system_command(&openssl)
                .args(["dgst", digest_flag, "-verify"])
                .arg(&pub_path)
                .arg("-signature")
                .arg(&sig_path)
                .arg(&msg_path)
                .output()
                .map_err(|e| e.to_string())?;
            out.status.success()
        }
        b"ssh-rsa" => {
            let digest_flag = match sig_type {
                b"rsa-sha2-256" => "-sha256",
                b"rsa-sha2-512" => "-sha512",
                _ => {
                    return Err("refusing non-SHA2 RSA session-bind signature algorithm".into());
                }
            };
            let e_raw = read_ssh_string(hostkey_blob, &mut hk_pos).map_err(|e| e.to_string())?;
            let n_raw = read_ssh_string(hostkey_blob, &mut hk_pos).map_err(|e| e.to_string())?;
            let n_trimmed = n_raw
                .iter()
                .position(|&b| b != 0)
                .map(|i| &n_raw[i..])
                .unwrap_or(&[]);
            if n_trimmed.len() < 256 {
                return Err("refusing RSA hostkey shorter than 2048 bits".into());
            }
            let mut rsa_body = Vec::with_capacity(n_raw.len() + e_raw.len() + 16);
            rsa_body.extend_from_slice(&der_encode_unsigned_int(n_raw));
            rsa_body.extend_from_slice(&der_encode_unsigned_int(e_raw));
            let rsa_pub_seq = der_wrap_tlv(0x30, &rsa_body);
            let mut bitstr = Vec::with_capacity(rsa_pub_seq.len() + 1);
            bitstr.push(0x00);
            bitstr.extend_from_slice(&rsa_pub_seq);
            let rsa_bitstr = der_wrap_tlv(0x03, &bitstr);
            const RSA_ALG_ID: &[u8] = &[
                0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05,
                0x00,
            ];
            let mut spki_body = Vec::with_capacity(RSA_ALG_ID.len() + rsa_bitstr.len());
            spki_body.extend_from_slice(RSA_ALG_ID);
            spki_body.extend_from_slice(&rsa_bitstr);
            let spki = der_wrap_tlv(0x30, &spki_body);

            let pub_path = tmp.path().join("pub.pem");
            write_file_atomic(&pub_path, der_to_spki_pem(&spki).as_bytes(), 0o600)
                .map_err(|e| e.to_string())?;
            write_file_atomic(&sig_path, sig_raw, 0o600).map_err(|e| e.to_string())?;

            let out = sanitized_system_command(&openssl)
                .args(["dgst", digest_flag, "-verify"])
                .arg(&pub_path)
                .arg("-signature")
                .arg(&sig_path)
                .arg(&msg_path)
                .output()
                .map_err(|e| e.to_string())?;
            out.status.success()
        }
        _ => return Err("unsupported session-bind hostkey algorithm".into()),
    };

    if !verified {
        return Err("cryptographic signature verification failed".into());
    }

    let raw_sha = sha256_bytes(hostkey_blob).map_err(|e| e.to_string())?;
    let hostkey_sha256 = crate::fips::encode_hex_lower(&raw_sha);
    let ssh_fingerprint = format!("SHA256:{}", encode_base64_standard(&raw_sha, false));
    Ok(VerifiedSessionBind {
        hostkey_sha256,
        ssh_fingerprint,
        session_id: session_id.to_vec(),
        is_forwarding,
    })
}

/// Best-effort RFC 4252 userauth sign-data parser so PIN prompts describe what is being signed
/// honestly (or state clearly when a payload is a generic remote sudo / non-userauth challenge).
fn describe_sign_request_context(
    data: &[u8],
    verified_bind: Option<&VerifiedSessionBind>,
) -> String {
    let mut pos = 0usize;
    let parsed = (|| -> Result<(Vec<u8>, String, String)> {
        let sess_id = read_ssh_string(data, &mut pos)?.to_vec();
        if data.get(pos).copied() != Some(50) {
            return Err(SentinelError::InvalidInput(
                "not SSH_MSG_USERAUTH_REQUEST".into(),
            ));
        }
        pos += 1;
        let user = String::from_utf8_lossy(read_ssh_string(data, &mut pos)?).to_string();
        let service = String::from_utf8_lossy(read_ssh_string(data, &mut pos)?).to_string();
        let method = read_ssh_string(data, &mut pos)?;
        if method != b"publickey" || data.get(pos).copied() != Some(1) {
            return Err(SentinelError::InvalidInput("not publickey auth".into()));
        }
        Ok((
            sess_id,
            sanitize_terminal(&user),
            sanitize_terminal(&service),
        ))
    })();

    match (parsed, verified_bind) {
        (Ok((sess_id, user, service)), Some(bind)) => {
            if sess_id == bind.session_id {
                format!("SSH {service} login as '{user}' (session-bound)")
            } else {
                format!(
                    "Forwarded SSH {service} login as '{user}' (different remote session; agent cannot bind command)"
                )
            }
        }
        (Ok((_, user, service)), None) => {
            format!("SSH {service} login as '{user}' (no verified session-bind)")
        }
        (Err(_), Some(bind)) if bind.is_forwarding => {
            "Remote sudo or non-userauth challenge on forwarded channel (command not cryptographically bound)"
                .to_string()
        }
        (Err(_), _) => {
            "Generic signing challenge (host/command not cryptographically bound by SSH agent protocol)"
                .to_string()
        }
    }
}

/// Build a PIN cache scope key STRICTLY from a cryptographically verified `session-bind`
/// hostkey and forwarding state. Never derives cache scope from `/proc/<pid>/cmdline`.
fn build_verified_pin_cache_scope(
    token_serial: &str,
    verified_bind: &VerifiedSessionBind,
) -> String {
    format!(
        "{token_serial}::verified:{}::fwd={}",
        verified_bind.hostkey_sha256, verified_bind.is_forwarding
    )
}

#[allow(clippy::too_many_arguments)]
fn handle_sign_request(
    payload: &[u8],
    peer_pid: i32,
    peer_target_hint: Option<&str>,
    verified_bind: Option<&VerifiedSessionBind>,
    stop: &Arc<AtomicBool>,
    backend: &dyn AgentSignerBackend,
    pin_prompt: &PinPromptFn,
    on_event: &Option<ActivityEventFn>,
    pin_timeout_secs: &Arc<AtomicU64>,
    lock_epoch: &Arc<AtomicU64>,
    cached_pins: &Arc<Mutex<ScopedPinCache>>,
    lock_passphrase_hash: &Arc<Mutex<Option<[u8; 32]>>>,
    identities_removed: &Arc<AtomicBool>,
    audit: &AuditSink,
    socket_path: &Path,
) -> Vec<u8> {
    if stop.load(Ordering::SeqCst) {
        return vec![SSH_AGENT_FAILURE];
    }
    let Ok((key_blob, data, flags)) = parse_sign_request(payload) else {
        return vec![SSH_AGENT_FAILURE];
    };

    let Ok(ids) = backend.list_signing_identities() else {
        return vec![SSH_AGENT_FAILURE];
    };
    let Some(identity) = ids.into_iter().find(|id| id.key_blob == key_blob) else {
        return vec![SSH_AGENT_FAILURE];
    };
    let (locked, final_try, low_try) = backend.query_token_pin_flags(identity.slot_id);

    let algo_label = if identity.key_type == "ssh-rsa" {
        if (flags & SSH_AGENT_RSA_SHA2_512) != 0 {
            "rsa-sha2-512"
        } else if (flags & SSH_AGENT_RSA_SHA2_256) != 0 {
            "rsa-sha2-256"
        } else {
            emit_event(
                on_event,
                "sign",
                &identity.comment,
                "ssh-rsa",
                "DENIED",
                "Refused legacy SHA-1 ssh-rsa request",
            );
            audit.record_outcome_safe(
                "agent.sign",
                AuditPhase::Denied,
                &socket_path.to_string_lossy(),
                "refused legacy SHA-1 ssh-rsa signature request",
            );
            return vec![SSH_AGENT_FAILURE];
        }
    } else {
        identity.key_type.as_str()
    };

    let is_forwarded = verified_bind.map(|b| b.is_forwarding).unwrap_or(false);
    let verified_fp_display = verified_bind.map(|b| b.ssh_fingerprint.clone());
    let auth_context = describe_sign_request_context(&data, verified_bind);
    let audit_target_label = verified_fp_display
        .as_deref()
        .or(peer_target_hint)
        .unwrap_or("unverified");

    if locked {
        emit_event(
            on_event,
            "sign",
            &identity.comment,
            algo_label,
            "DENIED",
            "Smart card PIN is LOCKED",
        );
        audit.record_outcome_safe(
            "agent.sign",
            AuditPhase::Denied,
            &socket_path.to_string_lossy(),
            "refused sign request: smart card PIN is locked",
        );
        return vec![SSH_AGENT_FAILURE];
    }

    let pre_epoch = lock_epoch.load(Ordering::SeqCst);
    let timeout_secs = pin_timeout_secs.load(Ordering::SeqCst);
    let cache_scope_opt =
        verified_bind.map(|b| build_verified_pin_cache_scope(&identity.token_serial, b));
    let mut from_cache = false;
    let pin_opt: Option<PinBuffer> = if timeout_secs > 0 {
        match (verified_bind, cache_scope_opt.as_deref()) {
            (Some(bind), Some(scope_key)) => cached_pins
                .lock()
                .ok()
                .and_then(|mut guard| guard.get_valid(scope_key, Some(&bind.hostkey_sha256)))
                .inspect(|_| {
                    from_cache = true;
                }),
            _ => None,
        }
    } else {
        None
    };

    let pin = match pin_opt {
        Some(p) => p,
        None => {
            let prompt_req = AgentSignPrompt {
                key_label: identity.comment.clone(),
                token_label: identity.token_label.clone(),
                algorithm: algo_label.to_string(),
                target_host: peer_target_hint.map(ToString::to_string),
                verified_hostkey_fp: verified_fp_display.clone(),
                auth_context: Some(auth_context.clone()),
                is_forwarded,
                final_try_warning: final_try,
                retries_low_warning: low_try,
                peer_pid,
            };
            match (pin_prompt)(&prompt_req) {
                Ok(Some(p)) => p,
                Ok(None) => {
                    emit_event(
                        on_event,
                        "sign",
                        &identity.comment,
                        algo_label,
                        "DENIED",
                        &format!("User cancelled PIN prompt ({audit_target_label})"),
                    );
                    audit.record_outcome_safe(
                        "agent.sign",
                        AuditPhase::Denied,
                        &socket_path.to_string_lossy(),
                        &format!(
                            "user denied sign request for {} (target={audit_target_label})",
                            identity.comment
                        ),
                    );
                    return vec![SSH_AGENT_FAILURE];
                }
                Err(e) => {
                    emit_event(
                        on_event,
                        "sign",
                        &identity.comment,
                        algo_label,
                        "ERROR",
                        &e.to_string(),
                    );
                    return vec![SSH_AGENT_FAILURE];
                }
            }
        }
    };

    // Guard against stop, lock, or REMOVE_ALL_IDENTITIES occurring while a prompt OR cached-PIN
    // clone was in flight (Codex Medium #1).
    let agent_locked_now = lock_passphrase_hash
        .lock()
        .map(|g| g.is_some())
        .unwrap_or(true);
    if stop.load(Ordering::SeqCst)
        || agent_locked_now
        || identities_removed.load(Ordering::SeqCst)
        || lock_epoch.load(Ordering::SeqCst) != pre_epoch
    {
        drop(pin);
        audit.record_outcome_safe(
            "agent.sign",
            AuditPhase::Denied,
            &socket_path.to_string_lossy(),
            "aborted in-flight sign request because agent stopped, locked, or removed identities",
        );
        return vec![SSH_AGENT_FAILURE];
    }

    if !pin.is_mlocked() {
        eprintln!(
            "sentinel: WARNING: mlock failed for PinBuffer (check RLIMIT_MEMLOCK); PIN memory may be pageable"
        );
    }

    audit.record_outcome_safe(
        "agent.sign",
        AuditPhase::Intent,
        &socket_path.to_string_lossy(),
        &format!(
            "sign intent for {} ({algo_label}, target={audit_target_label}, verified={}, forwarded={is_forwarded}, cached={from_cache}, mlocked={})",
            identity.comment,
            verified_bind.is_some(),
            pin.is_mlocked()
        ),
    );

    let sign_res = backend.sign_with_pin(&identity, &data, flags, &pin);

    match sign_res {
        Ok((algo_name, sig_bytes)) => {
            // Only cache PINs for cryptographically verified session-bind connections when
            // timeout > 0 and no lock/stop happened while signing.
            let current_timeout = pin_timeout_secs.load(Ordering::SeqCst);
            if current_timeout > 0 && !from_cache && !stop.load(Ordering::SeqCst) {
                if let (Some(bind), Some(scope_key)) = (verified_bind, cache_scope_opt.as_ref()) {
                    if let Ok(mut guard) = cached_pins.lock() {
                        if lock_epoch.load(Ordering::SeqCst) == pre_epoch {
                            if let Ok(cloned) = pin.try_clone() {
                                guard.insert(
                                    scope_key.clone(),
                                    cloned,
                                    Some(bind.hostkey_sha256.clone()),
                                    Instant::now() + Duration::from_secs(current_timeout),
                                );
                            }
                        }
                    }
                }
            }
            drop(pin);

            let fwd_tag = if is_forwarded { "[FORWARDED] " } else { "" };
            let detail = if from_cache {
                format!(
                    "{fwd_tag}{audit_target_label} - Approved via verified hostkey timer ({current_timeout}s)"
                )
            } else {
                format!("{fwd_tag}{audit_target_label} - Approved via fresh CAC PIN")
            };
            emit_event(
                on_event,
                "sign",
                &identity.comment,
                &algo_name,
                "APPROVED",
                &detail,
            );
            audit.record_outcome_safe(
                "agent.sign",
                AuditPhase::Completed,
                &socket_path.to_string_lossy(),
                &format!(
                    "signed SSH challenge using {} ({algo_name}, target={audit_target_label}, verified={}, forwarded={is_forwarded}, cached={from_cache})",
                    identity.comment,
                    verified_bind.is_some()
                ),
            );
            encode_sign_response(&algo_name, &sig_bytes)
        }
        Err(e) => {
            // Never retain cached PINs after an authentication failure.
            lock_epoch.fetch_add(1, Ordering::SeqCst);
            if let Ok(mut guard) = cached_pins.lock() {
                guard.clear_all();
            }
            drop(pin);
            let msg = e.to_string();
            emit_event(
                on_event,
                "sign",
                &identity.comment,
                algo_label,
                "FAILED",
                &msg,
            );
            audit.record_outcome_safe(
                "agent.sign",
                AuditPhase::Denied,
                &socket_path.to_string_lossy(),
                &format!("CAC sign failed for {}: {msg}", identity.comment),
            );
            vec![SSH_AGENT_FAILURE]
        }
    }
}

fn emit_event(
    sink: &Option<ActivityEventFn>,
    action: &str,
    key_label: &str,
    algorithm: &str,
    outcome: &str,
    detail: &str,
) {
    if let Some(cb) = sink {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        cb(AgentActivityEvent {
            timestamp_utc: format_unix_rfc3339(secs),
            action: action.to_string(),
            key_label: key_label.to_string(),
            algorithm: algorithm.to_string(),
            outcome: outcome.to_string(),
            detail: sanitize_terminal(detail),
        });
    }
}

pub fn write_ssh_string(buf: &mut Vec<u8>, data: &[u8]) {
    buf.extend_from_slice(&(data.len() as u32).to_be_bytes());
    buf.extend_from_slice(data);
}

pub fn write_ssh_mpint(buf: &mut Vec<u8>, raw: &[u8]) {
    let trimmed = raw
        .iter()
        .position(|&b| b != 0)
        .map(|i| &raw[i..])
        .unwrap_or(&[]);
    if trimmed.is_empty() {
        buf.extend_from_slice(&0u32.to_be_bytes());
        return;
    }
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let total = trimmed.len() + usize::from(needs_pad);
    buf.extend_from_slice(&(total as u32).to_be_bytes());
    if needs_pad {
        buf.push(0x00);
    }
    buf.extend_from_slice(trimmed);
}

fn read_ssh_string<'a>(input: &'a [u8], pos: &mut usize) -> Result<&'a [u8]> {
    let hdr_end = pos
        .checked_add(4)
        .ok_or_else(|| SentinelError::InvalidInput("ssh string len overflow".into()))?;
    if hdr_end > input.len() {
        return Err(SentinelError::InvalidInput(
            "truncated ssh string len".into(),
        ));
    }
    let len = u32::from_be_bytes([
        input[*pos],
        input[*pos + 1],
        input[*pos + 2],
        input[*pos + 3],
    ]) as usize;
    *pos = hdr_end;
    let body_end = pos
        .checked_add(len)
        .ok_or_else(|| SentinelError::InvalidInput("ssh string body overflow".into()))?;
    if body_end > input.len() {
        return Err(SentinelError::InvalidInput(
            "truncated ssh string body".into(),
        ));
    }
    let slice = &input[*pos..body_end];
    *pos = body_end;
    Ok(slice)
}

fn parse_sign_request(payload: &[u8]) -> Result<(Vec<u8>, Vec<u8>, u32)> {
    let mut pos = 0usize;
    let key_blob = read_ssh_string(payload, &mut pos)?.to_vec();
    let data = read_ssh_string(payload, &mut pos)?.to_vec();
    let flags = if pos + 4 <= payload.len() {
        u32::from_be_bytes([
            payload[pos],
            payload[pos + 1],
            payload[pos + 2],
            payload[pos + 3],
        ])
    } else {
        0
    };
    Ok((key_blob, data, flags))
}

fn encode_identities_answer(ids: &[AgentIdentity]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(&(ids.len() as u32).to_be_bytes());
    for id in ids {
        write_ssh_string(&mut out, &id.key_blob);
        write_ssh_string(&mut out, id.comment.as_bytes());
    }
    out
}

fn encode_sign_response(algo_name: &str, sig_bytes: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(algo_name.len() + sig_bytes.len() + 16);
    write_ssh_string(&mut inner, algo_name.as_bytes());
    write_ssh_string(&mut inner, sig_bytes);

    let mut out = Vec::with_capacity(inner.len() + 8);
    out.push(SSH_AGENT_SIGN_RESPONSE);
    write_ssh_string(&mut out, &inner);
    out
}

/// Read a full length-prefixed OpenSSH agent message under a strict total wall-clock deadline
/// so 1-byte-at-a-time Slowloris peers cannot hold connection slots open indefinitely.
fn read_exact_with_deadline(
    stream: &mut UnixStream,
    buf: &mut [u8],
    stop: &AtomicBool,
    deadline: Instant,
) -> Result<()> {
    let mut filled = 0usize;
    while filled < buf.len() {
        if stop.load(Ordering::SeqCst) {
            return Err(SentinelError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "agent stopping",
            )));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(SentinelError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "agent frame deadline exceeded",
            )));
        }
        let slice_wait = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(250));
        let _ = stream.set_read_timeout(Some(slice_wait));
        match stream.read(&mut buf[filled..]) {
            Ok(0) => {
                return Err(SentinelError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "agent peer disconnected",
                )));
            }
            Ok(n) => filled += n,
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) =>
            {
                continue;
            }
            Err(e) => return Err(SentinelError::Io(e)),
        }
    }
    Ok(())
}

fn read_agent_message_with_deadline(
    stream: &mut UnixStream,
    stop: &AtomicBool,
    max_frame_dur: Duration,
) -> Result<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    // Wait idly for the first header byte up to 5s (limits idle connection slot exhaustion,
    // Codex Medium #3), then enforce `max_frame_dur` strictly through full body completion.
    let idle_deadline = Instant::now() + Duration::from_secs(5);
    read_exact_with_deadline(stream, &mut len_buf[..1], stop, idle_deadline)?;
    let frame_deadline = Instant::now() + max_frame_dur;
    read_exact_with_deadline(stream, &mut len_buf[1..], stop, frame_deadline)?;

    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_MSG_LEN {
        return Err(SentinelError::Security(format!(
            "invalid SSH agent message length: {len}"
        )));
    }
    let mut body = vec![0u8; len];
    read_exact_with_deadline(stream, &mut body, stop, frame_deadline)?;
    let msg_type = body[0];
    let payload = body[1..].to_vec();
    zeroize_vec_full(&mut body);
    Ok((msg_type, payload))
}

fn write_agent_message<W: Write>(writer: &mut W, body: &[u8]) -> Result<()> {
    writer.write_all(&(body.len() as u32).to_be_bytes())?;
    writer.write_all(body)?;
    writer.flush()?;
    Ok(())
}

/// Live status snapshot returned by a background `sentinel agent` over `control.sock`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentControlStatus {
    pub running: bool,
    pub socket_path: String,
    pub pin_timeout_secs: u64,
    pub lock_on_removal: bool,
    pub recent_events: Vec<AgentActivityEvent>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
enum AgentControlRequest {
    Status,
    SetTimeout { secs: u64 },
    LockNow,
    RestoreIdentities,
    SetLockOnRemoval { enabled: bool },
    Stop,
}

#[derive(Debug, Serialize, Deserialize)]
struct AgentControlResponse {
    ok: bool,
    message: String,
    status: Option<AgentControlStatus>,
}

/// Handle to stop and join the same-UID `control.sock` IPC listener cleanly.
pub struct AgentControlServerHandle {
    control_path: PathBuf,
    stop: Arc<AtomicBool>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
    socket_identity: Option<(u64, u64)>,
}

impl AgentControlServerHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = UnixStream::connect(&self.control_path);
        if let Ok(mut jg) = self.join_handle.lock() {
            if let Some(jh) = jg.take() {
                if jh.thread().id() != std::thread::current().id() {
                    let _ = jh.join();
                }
            }
        }
        let _ = remove_socket_if_owned_matching(&self.control_path, self.socket_identity);
    }
}

impl Drop for AgentControlServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start a same-UID (`0600` + `SO_PEERCRED`) JSON control server on `control_path` with:
/// - Bounded concurrent handlers (`MAX_CONTROL_CONNS = 8`) + strict 2s wall-clock deadline (anti-Slowloris)
/// - Immutable `max_pin_timeout_secs` policy ceiling (prevents silent Zero Trust downgrade)
/// - Optional `allow_ipc_stop` (`false` under `systemd --user` so stopping goes via `systemctl --user`)
/// - Full Dread Ledger auditing of every policy mutation with `peer_pid`
pub fn start_agent_control_server(
    control_path: PathBuf,
    agent_handle: ZeroTrustAgentHandle,
    recent_events: Arc<Mutex<Vec<AgentActivityEvent>>>,
    lock_on_removal: Arc<AtomicBool>,
    max_pin_timeout_secs: u64,
    allow_ipc_stop: bool,
    audit: AuditSink,
) -> Result<AgentControlServerHandle> {
    prepare_private_socket_dir(&control_path)?;
    remove_socket_if_owned_matching(&control_path, None)?;

    let listener = UnixListener::bind(&control_path)?;
    fs::set_permissions(&control_path, fs::Permissions::from_mode(0o600))?;
    let sock_identity = fs::symlink_metadata(&control_path)
        .ok()
        .map(|m| (m.dev(), m.ino()));
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let path_c = control_path.clone();
    let active_conns = Arc::new(AtomicUsize::new(0));

    let jh = std::thread::Builder::new()
        .name("sentinel-agent-ctl".to_string())
        .spawn(move || {
            while !stop_c.load(Ordering::SeqCst) && !agent_handle.is_stopped() {
                let mut pfd = libc::pollfd {
                    fd: listener.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: Valid single pollfd pointer for 250ms wake interval.
                let prc = unsafe { libc::poll(&mut pfd, 1, 250) };
                if stop_c.load(Ordering::SeqCst) || agent_handle.is_stopped() {
                    break;
                }
                if prc <= 0 {
                    continue;
                }

                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop_c.load(Ordering::SeqCst) || agent_handle.is_stopped() {
                            break;
                        }
                        if active_conns.load(Ordering::SeqCst) >= MAX_CONTROL_CONNS {
                            drop(stream);
                            continue;
                        }
                        active_conns.fetch_add(1, Ordering::SeqCst);
                        let conns_w = Arc::clone(&active_conns);
                        let agent_w = agent_handle.clone();
                        let events_w = Arc::clone(&recent_events);
                        let lock_w = Arc::clone(&lock_on_removal);
                        let stop_w = Arc::clone(&stop_c);
                        let audit_w = audit.clone();
                        let ctl_path_w = path_c.clone();

                        let spawn_res = std::thread::Builder::new()
                            .name("sentinel-ctl-req".to_string())
                            .spawn(move || {
                                struct CtlConnGuard(Arc<AtomicUsize>);
                                impl Drop for CtlConnGuard {
                                    fn drop(&mut self) {
                                        self.0.fetch_sub(1, Ordering::SeqCst);
                                    }
                                }
                                let _cg = CtlConnGuard(conns_w);
                                handle_control_client(
                                    stream,
                                    &agent_w,
                                    &events_w,
                                    &lock_w,
                                    &stop_w,
                                    max_pin_timeout_secs,
                                    allow_ipc_stop,
                                    &audit_w,
                                    &ctl_path_w,
                                );
                            });
                        if spawn_res.is_err() {
                            active_conns.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                }
            }
            let _ = remove_socket_if_owned_matching(&path_c, sock_identity);
        })?;

    Ok(AgentControlServerHandle {
        control_path,
        stop,
        join_handle: Mutex::new(Some(jh)),
        socket_identity: sock_identity,
    })
}

#[allow(clippy::too_many_arguments)]
fn handle_control_client(
    mut stream: UnixStream,
    agent_handle: &ZeroTrustAgentHandle,
    recent_events: &Arc<Mutex<Vec<AgentActivityEvent>>>,
    lock_on_removal: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
    max_pin_timeout_secs: u64,
    allow_ipc_stop: bool,
    audit: &AuditSink,
    ctl_path: &Path,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let Ok(peer_pid) = verify_peer_uid(&stream) else {
        return;
    };

    // Strict 2-second total wall-clock deadline prevents 1-byte-at-a-time Slowloris stalls.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut raw = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    while raw.len() < 4096 && Instant::now() < deadline {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                if byte[0] == b'\n' {
                    break;
                }
                raw.push(byte[0]);
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                if Instant::now() >= deadline {
                    return;
                }
            }
            Err(_) => return,
        }
    }
    let Ok(text) = String::from_utf8(raw) else {
        return;
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return;
    }

    let resp = match serde_json::from_str::<AgentControlRequest>(trimmed) {
        Ok(AgentControlRequest::Status) => AgentControlResponse {
            ok: true,
            message: "ok".to_string(),
            status: Some(snapshot_control_status(
                agent_handle,
                recent_events,
                lock_on_removal,
            )),
        },
        Ok(AgentControlRequest::SetTimeout { secs }) => {
            if secs > max_pin_timeout_secs {
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Denied,
                    &ctl_path.to_string_lossy(),
                    &format!(
                        "peer_pid={peer_pid} attempted to raise pin_timeout to {secs}s above policy ceiling {max_pin_timeout_secs}s"
                    ),
                );
                AgentControlResponse {
                    ok: false,
                    message: format!(
                        "timeout {secs}s exceeds policy ceiling of {max_pin_timeout_secs}s"
                    ),
                    status: None,
                }
            } else {
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Intent,
                    &ctl_path.to_string_lossy(),
                    &format!("peer_pid={peer_pid} setting pin_timeout_secs={secs}"),
                );
                agent_handle.set_pin_timeout_secs(secs);
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Completed,
                    &ctl_path.to_string_lossy(),
                    &format!("peer_pid={peer_pid} set pin_timeout_secs={secs}"),
                );
                AgentControlResponse {
                    ok: true,
                    message: format!("updated pin_timeout_secs={secs}"),
                    status: Some(snapshot_control_status(
                        agent_handle,
                        recent_events,
                        lock_on_removal,
                    )),
                }
            }
        }
        Ok(AgentControlRequest::LockNow) => {
            audit.record_outcome_safe(
                "agent.control",
                AuditPhase::Intent,
                &ctl_path.to_string_lossy(),
                &format!("peer_pid={peer_pid} scrubbing cached PINs via LockNow"),
            );
            agent_handle.lock_now();
            audit.record_outcome_safe(
                "agent.control",
                AuditPhase::Completed,
                &ctl_path.to_string_lossy(),
                &format!("peer_pid={peer_pid} scrubbed cached PINs via LockNow"),
            );
            AgentControlResponse {
                ok: true,
                message: "scrubbed cached PINs".to_string(),
                status: Some(snapshot_control_status(
                    agent_handle,
                    recent_events,
                    lock_on_removal,
                )),
            }
        }
        Ok(AgentControlRequest::RestoreIdentities) => {
            audit.record_outcome_safe(
                "agent.control",
                AuditPhase::Intent,
                &ctl_path.to_string_lossy(),
                &format!("peer_pid={peer_pid} restoring removed agent identities"),
            );
            agent_handle.reset_removed_identities();
            audit.record_outcome_safe(
                "agent.control",
                AuditPhase::Completed,
                &ctl_path.to_string_lossy(),
                &format!("peer_pid={peer_pid} restored agent identities"),
            );
            AgentControlResponse {
                ok: true,
                message: "restored hardware identities".to_string(),
                status: Some(snapshot_control_status(
                    agent_handle,
                    recent_events,
                    lock_on_removal,
                )),
            }
        }
        Ok(AgentControlRequest::SetLockOnRemoval { enabled }) => {
            if !enabled && lock_on_removal.load(Ordering::SeqCst) {
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Denied,
                    &ctl_path.to_string_lossy(),
                    &format!(
                        "peer_pid={peer_pid} denied disabling lock_on_removal over unauthenticated IPC"
                    ),
                );
                AgentControlResponse {
                    ok: false,
                    message: "disabling lock-on-removal over control IPC is refused; update desktop policy and restart the service"
                        .to_string(),
                    status: None,
                }
            } else {
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Intent,
                    &ctl_path.to_string_lossy(),
                    &format!("peer_pid={peer_pid} syncing lock_on_removal={enabled}"),
                );
                lock_on_removal.store(enabled, Ordering::SeqCst);
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Completed,
                    &ctl_path.to_string_lossy(),
                    &format!("peer_pid={peer_pid} synced lock_on_removal={enabled}"),
                );
                AgentControlResponse {
                    ok: true,
                    message: format!("lock_on_removal={enabled}"),
                    status: Some(snapshot_control_status(
                        agent_handle,
                        recent_events,
                        lock_on_removal,
                    )),
                }
            }
        }
        Ok(AgentControlRequest::Stop) => {
            if !allow_ipc_stop {
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Denied,
                    &ctl_path.to_string_lossy(),
                    &format!("peer_pid={peer_pid} denied IPC Stop on systemd-managed agent"),
                );
                AgentControlResponse {
                    ok: false,
                    message: "agent is managed by systemd; stop via 'systemctl --user stop sentinel-agent.service'".to_string(),
                    status: None,
                }
            } else {
                audit.record_outcome_safe(
                    "agent.control",
                    AuditPhase::Completed,
                    &ctl_path.to_string_lossy(),
                    &format!("peer_pid={peer_pid} stopped agent via control socket"),
                );
                agent_handle.stop();
                stop_flag.store(true, Ordering::SeqCst);
                AgentControlResponse {
                    ok: true,
                    message: "stopping agent".to_string(),
                    status: None,
                }
            }
        }
        Err(_) => AgentControlResponse {
            ok: false,
            message: "invalid control request".to_string(),
            status: None,
        },
    };

    if let Ok(json) = serde_json::to_string(&resp) {
        let _ = writeln!(stream, "{json}");
        let _ = stream.flush();
    }
}

fn snapshot_control_status(
    agent_handle: &ZeroTrustAgentHandle,
    recent_events: &Arc<Mutex<Vec<AgentActivityEvent>>>,
    lock_on_removal: &Arc<AtomicBool>,
) -> AgentControlStatus {
    let events = recent_events.lock().map(|g| g.clone()).unwrap_or_default();
    AgentControlStatus {
        running: !agent_handle.is_stopped(),
        socket_path: agent_handle.socket_path.to_string_lossy().to_string(),
        pin_timeout_secs: agent_handle.pin_timeout_secs(),
        lock_on_removal: lock_on_removal.load(Ordering::SeqCst),
        recent_events: events,
    }
}

fn send_control_request(
    control_path: &Path,
    req: &AgentControlRequest,
) -> Result<AgentControlResponse> {
    let mut stream = UnixStream::connect(control_path)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    // Verify the listening server process belongs to our own UID before trusting its response.
    let _ = verify_peer_uid(&stream)?;
    let payload = serde_json::to_string(req)
        .map_err(|e| SentinelError::Io(std::io::Error::other(e.to_string())))?;
    writeln!(stream, "{payload}")?;
    stream.flush()?;

    let mut line = String::new();
    let mut reader = BufReader::new(stream.take(64 * 1024));
    reader.read_line(&mut line)?;
    let resp: AgentControlResponse = serde_json::from_str(line.trim())
        .map_err(|e| SentinelError::Security(format!("malformed agent control response: {e}")))?;
    if !resp.ok {
        return Err(SentinelError::InvalidInput(resp.message));
    }
    Ok(resp)
}

/// Query an already-running background `sentinel agent` via `control.sock`.
pub fn query_running_agent(control_path: &Path) -> Option<AgentControlStatus> {
    send_control_request(control_path, &AgentControlRequest::Status)
        .ok()
        .and_then(|r| r.status)
}

/// Update `pin_timeout_secs` on an already-running background `sentinel agent`.
pub fn send_agent_set_timeout(control_path: &Path, secs: u64) -> Result<AgentControlStatus> {
    send_control_request(control_path, &AgentControlRequest::SetTimeout { secs })?
        .status
        .ok_or_else(|| SentinelError::Io(std::io::Error::other("missing status in response")))
}

/// Scrub all cached per-host PINs on an already-running background `sentinel agent`.
pub fn send_agent_lock_now(control_path: &Path) -> Result<()> {
    let _ = send_control_request(control_path, &AgentControlRequest::LockNow)?;
    Ok(())
}

/// Restore hardware identity enumeration on a background agent after `SSH_AGENTC_REMOVE_ALL_IDENTITIES`.
pub fn send_agent_restore_identities(control_path: &Path) -> Result<()> {
    let _ = send_control_request(control_path, &AgentControlRequest::RestoreIdentities)?;
    Ok(())
}

/// Sync the live `lock_on_removal` flag on an already-running background `sentinel agent`.
pub fn send_agent_set_lock_on_removal(control_path: &Path, enabled: bool) -> Result<()> {
    let _ = send_control_request(
        control_path,
        &AgentControlRequest::SetLockOnRemoval { enabled },
    )?;
    Ok(())
}

static AGENT_TERM_SIGNAL: AtomicBool = AtomicBool::new(false);

extern "C" fn on_agent_term_signal(_sig: libc::c_int) {
    AGENT_TERM_SIGNAL.store(true, Ordering::SeqCst);
}

/// Install an async-signal-safe `SIGINT`/`SIGTERM`/`SIGHUP` handler via `libc::sigaction`
/// (`sa_flags = 0`) for headless `sentinel agent` so `systemctl --user stop` exits cleanly.
pub fn install_agent_termination_handler() {
    AGENT_TERM_SIGNAL.store(false, Ordering::SeqCst);
    // SAFETY: Async-signal-safe handler performing only an atomic store.
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_agent_term_signal as *const () as usize;
        sa.sa_flags = 0;
        let _ = libc::sigemptyset(&mut sa.sa_mask);
        let _ = libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGHUP, &sa, std::ptr::null_mut());
    }
}

/// Returns `true` once `SIGINT` or `SIGTERM` has been received.
pub fn agent_termination_requested() -> bool {
    AGENT_TERM_SIGNAL.load(Ordering::SeqCst)
}

/// Ask an already-running background `sentinel agent` to stop cleanly.
pub fn send_agent_stop(control_path: &Path) -> Result<()> {
    let _ = send_control_request(control_path, &AgentControlRequest::Stop)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_mpint_and_sign_request_wire_protocol() {
        assert_eq!(assuan_escape("hello\n100%"), "hello%0A100%25");
        assert_eq!(assuan_unescape_to_bytes(b"12%2534%0A"), b"12%34\n");

        let mut buf = Vec::new();
        write_ssh_mpint(&mut buf, &[0x00, 0x00, 0x80, 0x01]);
        assert_eq!(buf, vec![0, 0, 0, 3, 0x00, 0x80, 0x01]);

        let mut req = Vec::new();
        write_ssh_string(&mut req, b"keyblob");
        write_ssh_string(&mut req, b"challenge");
        req.extend_from_slice(&SSH_AGENT_RSA_SHA2_256.to_be_bytes());
        let (k, d, f) = parse_sign_request(&req).unwrap();
        assert_eq!(k, b"keyblob");
        assert_eq!(d, b"challenge");
        assert_eq!(f, SSH_AGENT_RSA_SHA2_256);

        let resp = encode_sign_response("rsa-sha2-256", &[0xAA, 0xBB]);
        assert_eq!(resp[0], SSH_AGENT_SIGN_RESPONSE);
    }

    #[test]
    fn parses_ssh_targets_and_isolates_pin_cache_per_server() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(
            parse_ssh_cmdline_target(&s(&["ssh", "192.168.0.217", "sudo -k && sudo id"])),
            Some("192.168.0.217".to_string())
        );
        assert_eq!(
            parse_ssh_cmdline_target(&s(&[
                "/usr/bin/ssh",
                "-t",
                "-o",
                "ForwardAgent=yes",
                "-p",
                "2222",
                "sentinel@192.168.122.74",
                "sudo id"
            ])),
            Some("192.168.122.74:2222".to_string())
        );
        // Bundled flags with trailing value option MUST NOT treat the option value as hostname!
        assert_eq!(
            parse_ssh_cmdline_target(&s(&["ssh", "-tl", "admin", "192.168.0.217"])),
            Some("192.168.0.217".to_string())
        );
        assert_eq!(
            parse_ssh_cmdline_target(&s(&["ssh", "-tp", "2201", "127.0.0.1"])),
            Some("127.0.0.1:2201".to_string())
        );
        assert_eq!(
            parse_ssh_cmdline_target(&s(&[
                "scp",
                "-o",
                "StrictHostKeyChecking=yes",
                "/tmp/a.pub",
                "codefxr@192.168.0.217:/tmp/"
            ])),
            Some("192.168.0.217".to_string())
        );

        let mut cache = ScopedPinCache::default();
        let bind_rocky = VerifiedSessionBind {
            hostkey_sha256: "a".repeat(64),
            ssh_fingerprint: "SHA256:rocky".to_string(),
            session_id: vec![1, 2, 3],
            is_forwarding: false,
        };
        let bind_ubuntu = VerifiedSessionBind {
            hostkey_sha256: "b".repeat(64),
            ssh_fingerprint: "SHA256:ubuntu".to_string(),
            session_id: vec![4, 5, 6],
            is_forwarding: false,
        };
        let rocky_scope = build_verified_pin_cache_scope("TOK001", &bind_rocky);
        let ubuntu_scope = build_verified_pin_cache_scope("TOK001", &bind_ubuntu);
        cache.insert(
            rocky_scope.clone(),
            PinBuffer::from_bytes(b"123456".to_vec()),
            Some(bind_rocky.hostkey_sha256.clone()),
            Instant::now() + Duration::from_secs(60),
        );

        // Verified hostkey matches hit cache; different hostkey, unbound caller (`None`), or
        // forwarded vs direct channel mismatch all miss!
        assert!(
            cache
                .get_valid(&rocky_scope, Some(&bind_rocky.hostkey_sha256))
                .is_some()
        );
        assert!(
            cache
                .get_valid(&ubuntu_scope, Some(&bind_ubuntu.hostkey_sha256))
                .is_none()
        );
        assert!(cache.get_valid(&rocky_scope, None).is_none());
        assert!(
            cache
                .get_valid(&rocky_scope, Some(&"c".repeat(64)))
                .is_none()
        );
        // Mismatched hostkey evicted the stale entry.
        assert!(
            cache
                .get_valid(&rocky_scope, Some(&bind_rocky.hostkey_sha256))
                .is_none()
        );
    }

    #[test]
    fn zeroize_vec_full_wipes_spare_capacity_without_ub_and_clears_len() {
        let mut v = Vec::with_capacity(256);
        v.extend_from_slice(b"D 12345678\n");
        v.truncate(2);
        zeroize_vec_full(&mut v);
        assert!(v.is_empty());
        assert_eq!(v.capacity(), 256);
        // Verify spare capacity bytes were zeroed without invoking `set_len(cap)` UB.
        for slot in v.spare_capacity_mut() {
            // SAFETY: `zeroize_vec_full` just initialized every byte in spare capacity to 0.
            let b = unsafe { slot.assume_init() };
            assert_eq!(b, 0u8);
        }
    }

    #[test]
    fn assuan_read_error_scrubs_partial_pin_buffer() {
        struct PartialThenErrReader {
            prefix: &'static [u8],
            pos: usize,
        }
        impl Read for PartialThenErrReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.pos < self.prefix.len() {
                    buf[0] = self.prefix[self.pos];
                    self.pos += 1;
                    Ok(1)
                } else {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::BrokenPipe,
                        "simulated pinentry crash",
                    ))
                }
            }
        }
        let mut reader = PartialThenErrReader {
            prefix: b"D 987654",
            pos: 0,
        };
        let mut line = Vec::with_capacity(64);
        assert!(read_assuan_line_raw(&mut reader, &mut line).is_err());
        assert!(line.is_empty());
        for slot in line.spare_capacity_mut() {
            let b = unsafe { slot.assume_init() };
            assert_eq!(b, 0u8);
        }
    }

    #[test]
    fn control_socket_denies_timeout_escalation_lock_disable_and_ipc_stop() {
        let tmp = crate::security::PrivateTempDir::new("sentinel-ctl-strict-test").unwrap();
        let ctl_sock = tmp.path().join("control.sock");
        let fake_agent_sock = tmp.path().join("agent.sock");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));

        let handle = ZeroTrustAgentHandle {
            socket_path: fake_agent_sock,
            stop: Arc::new(AtomicBool::new(false)),
            pin_timeout_secs: Arc::new(AtomicU64::new(0)),
            lock_epoch: Arc::new(AtomicU64::new(1)),
            cached_pins: Arc::new(Mutex::new(ScopedPinCache::default())),
            lock_passphrase_hash: Arc::new(Mutex::new(None)),
            identities_removed: Arc::new(AtomicBool::new(false)),
            join_handle: Arc::new(Mutex::new(None)),
            socket_identity: None,
        };
        let events = Arc::new(Mutex::new(Vec::new()));
        let lock_flag = Arc::new(AtomicBool::new(true));

        // Strict timeout-0 agent: ceiling = 0, allow_ipc_stop = false.
        let srv = start_agent_control_server(
            ctl_sock.clone(),
            handle.clone(),
            events,
            Arc::clone(&lock_flag),
            0,
            false,
            audit.clone(),
        )
        .unwrap();

        assert!(send_agent_set_timeout(&ctl_sock, 300).is_err());
        assert_eq!(handle.pin_timeout_secs(), 0);

        assert!(send_agent_set_lock_on_removal(&ctl_sock, false).is_err());
        assert!(lock_flag.load(Ordering::SeqCst));

        assert!(send_agent_stop(&ctl_sock).is_err());
        assert!(!handle.is_stopped());

        srv.stop();
        assert!(audit.verify_chain().unwrap().valid);
        let log_txt = fs::read_to_string(audit.path()).unwrap();
        assert!(log_txt.contains("\"phase\":\"denied\""));
    }

    #[test]
    fn session_bind_verifies_ed25519_and_rejects_forged_signatures() {
        let openssl = resolve_system_binary(&["/usr/bin/openssl", "/bin/openssl"])
            .expect("/usr/bin/openssl must be installed to run session-bind tests");
        let tmp = PrivateTempDir::new("sentinel-sessbind-unit").unwrap();
        let priv_pem = tmp.path().join("ed25519.pem");
        let pub_der = tmp.path().join("ed25519.pub.der");
        let msg_bin = tmp.path().join("session_id.bin");
        let sig_bin = tmp.path().join("sig.bin");

        assert!(
            sanitized_system_command(&openssl)
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(&priv_pem)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            sanitized_system_command(&openssl)
                .args(["pkey", "-in"])
                .arg(&priv_pem)
                .args(["-pubout", "-outform", "DER", "-out"])
                .arg(&pub_der)
                .status()
                .unwrap()
                .success()
        );
        let spki = fs::read(&pub_der).unwrap();
        let raw_pub = &spki[spki.len() - 32..];
        let session_id = b"0123456789abcdef0123456789abcdef";
        fs::write(&msg_bin, session_id).unwrap();
        assert!(
            sanitized_system_command(&openssl)
                .args(["pkeyutl", "-sign", "-inkey"])
                .arg(&priv_pem)
                .args(["-rawin", "-in"])
                .arg(&msg_bin)
                .arg("-out")
                .arg(&sig_bin)
                .status()
                .unwrap()
                .success()
        );
        let raw_sig = fs::read(&sig_bin).unwrap();

        let mut hostkey_blob = Vec::new();
        write_ssh_string(&mut hostkey_blob, b"ssh-ed25519");
        write_ssh_string(&mut hostkey_blob, raw_pub);

        let mut sig_blob = Vec::new();
        write_ssh_string(&mut sig_blob, b"ssh-ed25519");
        write_ssh_string(&mut sig_blob, &raw_sig);

        let mut ext_payload = Vec::new();
        write_ssh_string(&mut ext_payload, b"session-bind@openssh.com");
        write_ssh_string(&mut ext_payload, &hostkey_blob);
        write_ssh_string(&mut ext_payload, session_id);
        write_ssh_string(&mut ext_payload, &sig_blob);
        ext_payload.push(1u8);

        let verified = verify_session_bind_extension(&ext_payload).expect("valid ed25519 bind");
        assert!(verified.is_forwarding);
        assert!(verified.ssh_fingerprint.starts_with("SHA256:"));

        // Flip 1 bit in signature -> MUST fail verification!
        let mut forged_sig = raw_sig.clone();
        forged_sig[0] ^= 0x01;
        let mut forged_sig_blob = Vec::new();
        write_ssh_string(&mut forged_sig_blob, b"ssh-ed25519");
        write_ssh_string(&mut forged_sig_blob, &forged_sig);
        let mut forged_payload = Vec::new();
        write_ssh_string(&mut forged_payload, b"session-bind@openssh.com");
        write_ssh_string(&mut forged_payload, &hostkey_blob);
        write_ssh_string(&mut forged_payload, session_id);
        write_ssh_string(&mut forged_payload, &forged_sig_blob);
        forged_payload.push(0u8);
        assert!(verify_session_bind_extension(&forged_payload).is_err());

        // End-to-end wire protocol proof: honest session-bind returns SSH_AGENT_SUCCESS and
        // reuses cached PIN across 2 signs; forged bind returns EXTENSION_FAILURE and NEVER
        // reuses cached PIN; unbound connection also NEVER reuses cached PIN.
        struct BindMockSigner(AgentIdentity);
        impl AgentSignerBackend for BindMockSigner {
            fn list_signing_identities(&self) -> Result<Vec<AgentIdentity>> {
                Ok(vec![self.0.clone()])
            }
            fn query_token_pin_flags(&self, _slot_id: u64) -> (bool, bool, bool) {
                (false, false, false)
            }
            fn sign_with_pin(
                &self,
                _identity: &AgentIdentity,
                _data: &[u8],
                _flags: u32,
                _pin: &PinBuffer,
            ) -> Result<(String, Vec<u8>)> {
                Ok(("rsa-sha2-256".to_string(), vec![0xAA, 0xBB]))
            }
        }
        let signer = Arc::new(BindMockSigner(AgentIdentity {
            slot_id: 1,
            cka_id: vec![1],
            key_type: "ssh-rsa".to_string(),
            key_blob: b"bind-mock-rsa".to_vec(),
            comment: "PIV Auth".to_string(),
            token_label: "PIV_II".to_string(),
            token_serial: "SER123".to_string(),
            priority: 0,
        }));
        let prompts = Arc::new(AtomicUsize::new(0));
        let p_c = Arc::clone(&prompts);
        let pin_prompt: PinPromptFn = Arc::new(move |_| {
            p_c.fetch_add(1, Ordering::SeqCst);
            Ok(Some(PinBuffer::from_bytes(b"123456".to_vec())))
        });
        let audit = AuditSink::new(tmp.path().join("bind-audit.jsonl"));
        let stop = Arc::new(AtomicBool::new(false));
        let timeout = Arc::new(AtomicU64::new(60));
        let epoch = Arc::new(AtomicU64::new(1));
        let cache = Arc::new(Mutex::new(ScopedPinCache::default()));
        let lock_hash = Arc::new(Mutex::new(None));
        let failed_unlocks = Arc::new(AtomicU32::new(0));
        let removed = Arc::new(AtomicBool::new(false));
        let sock_path = tmp.path().join("bind.sock");

        let send_recv = |c: &mut UnixStream, body: &[u8]| -> Vec<u8> {
            write_agent_message(c, body).unwrap();
            let mut lbuf = [0u8; 4];
            c.read_exact(&mut lbuf).unwrap();
            let n = u32::from_be_bytes(lbuf) as usize;
            let mut out = vec![0u8; n];
            c.read_exact(&mut out).unwrap();
            out
        };
        let mut sign_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut sign_req, b"bind-mock-rsa");
        write_ssh_string(&mut sign_req, b"challenge");
        sign_req.extend_from_slice(&SSH_AGENT_RSA_SHA2_256.to_be_bytes());

        // Connection 1: valid session-bind -> SSH_AGENT_SUCCESS, 2 signs -> 1 prompt!
        let (mut c1, s1) = UnixStream::pair().unwrap();
        let (st1, sg1, pr1, tm1, ep1, ca1, lk1, fu1, rm1, au1, sp1) = (
            Arc::clone(&stop),
            Arc::clone(&signer),
            Arc::clone(&pin_prompt),
            Arc::clone(&timeout),
            Arc::clone(&epoch),
            Arc::clone(&cache),
            Arc::clone(&lock_hash),
            Arc::clone(&failed_unlocks),
            Arc::clone(&removed),
            audit.clone(),
            sock_path.clone(),
        );
        let j1 = std::thread::spawn(move || {
            handle_agent_connection(
                s1,
                std::process::id() as i32,
                &st1,
                sg1.as_ref(),
                &pr1,
                &None,
                &tm1,
                &ep1,
                &ca1,
                &lk1,
                &fu1,
                &rm1,
                &au1,
                &sp1,
            );
        });
        let mut valid_ext_msg = vec![SSH_AGENTC_EXTENSION];
        valid_ext_msg.extend_from_slice(&ext_payload);
        assert_eq!(send_recv(&mut c1, &valid_ext_msg), vec![SSH_AGENT_SUCCESS]);
        // Duplicate session_id on same connection MUST be refused per PROTOCOL.agent.
        assert_eq!(
            send_recv(&mut c1, &valid_ext_msg),
            vec![SSH_AGENT_EXTENSION_FAILURE]
        );
        // Forwarded connection MUST be refused SSH_AGENTC_LOCK and SSH_AGENTC_REMOVE_ALL_IDENTITIES (AxL #3)!
        let mut fwd_lock = vec![SSH_AGENTC_LOCK];
        write_ssh_string(&mut fwd_lock, b"attacker-lock");
        assert_eq!(send_recv(&mut c1, &fwd_lock), vec![SSH_AGENT_FAILURE]);
        assert_eq!(
            send_recv(&mut c1, &[SSH_AGENTC_REMOVE_ALL_IDENTITIES]),
            vec![SSH_AGENT_FAILURE]
        );
        assert_eq!(send_recv(&mut c1, &sign_req)[0], SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(send_recv(&mut c1, &sign_req)[0], SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(prompts.load(Ordering::SeqCst), 1);
        drop(c1);
        let _ = j1.join();

        // Connection 1b: SAME hostkey, direct (is_forwarding = false) MUST NOT reuse forwarded cache!
        let mut direct_ext = Vec::new();
        write_ssh_string(&mut direct_ext, b"session-bind@openssh.com");
        write_ssh_string(&mut direct_ext, &hostkey_blob);
        write_ssh_string(&mut direct_ext, session_id);
        write_ssh_string(&mut direct_ext, &sig_blob);
        direct_ext.push(0u8);
        let (mut c1b, s1b) = UnixStream::pair().unwrap();
        let (st1b, sg1b, pr1b, tm1b, ep1b, ca1b, lk1b, fu1b, rm1b, au1b, sp1b) = (
            Arc::clone(&stop),
            Arc::clone(&signer),
            Arc::clone(&pin_prompt),
            Arc::clone(&timeout),
            Arc::clone(&epoch),
            Arc::clone(&cache),
            Arc::clone(&lock_hash),
            Arc::clone(&failed_unlocks),
            Arc::clone(&removed),
            audit.clone(),
            sock_path.clone(),
        );
        let j1b = std::thread::spawn(move || {
            handle_agent_connection(
                s1b,
                std::process::id() as i32,
                &st1b,
                sg1b.as_ref(),
                &pr1b,
                &None,
                &tm1b,
                &ep1b,
                &ca1b,
                &lk1b,
                &fu1b,
                &rm1b,
                &au1b,
                &sp1b,
            );
        });
        let mut direct_msg = vec![SSH_AGENTC_EXTENSION];
        direct_msg.extend_from_slice(&direct_ext);
        assert_eq!(send_recv(&mut c1b, &direct_msg), vec![SSH_AGENT_SUCCESS]);
        assert_eq!(send_recv(&mut c1b, &sign_req)[0], SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(prompts.load(Ordering::SeqCst), 2);
        drop(c1b);
        let _ = j1b.join();

        // Connection 2: forged session-bind -> EXTENSION_FAILURE (remains unbound);
        // LOCK/REMOVE_ALL MUST be denied (default-deny), and sign MUST prompt again (no cache hit)!
        let (mut c2, s2) = UnixStream::pair().unwrap();
        let (st2, sg2, pr2, tm2, ep2, ca2, lk2, fu2, rm2, au2, sp2) = (
            Arc::clone(&stop),
            Arc::clone(&signer),
            Arc::clone(&pin_prompt),
            Arc::clone(&timeout),
            Arc::clone(&epoch),
            Arc::clone(&cache),
            Arc::clone(&lock_hash),
            Arc::clone(&failed_unlocks),
            Arc::clone(&removed),
            audit.clone(),
            sock_path.clone(),
        );
        let j2 = std::thread::spawn(move || {
            handle_agent_connection(
                s2,
                std::process::id() as i32,
                &st2,
                sg2.as_ref(),
                &pr2,
                &None,
                &tm2,
                &ep2,
                &ca2,
                &lk2,
                &fu2,
                &rm2,
                &au2,
                &sp2,
            );
        });
        let mut forged_ext_msg = vec![SSH_AGENTC_EXTENSION];
        forged_ext_msg.extend_from_slice(&forged_payload);
        assert_eq!(
            send_recv(&mut c2, &forged_ext_msg),
            vec![SSH_AGENT_EXTENSION_FAILURE]
        );
        assert_eq!(send_recv(&mut c2, &fwd_lock), vec![SSH_AGENT_FAILURE]);
        assert_eq!(
            send_recv(&mut c2, &[SSH_AGENTC_REMOVE_ALL_IDENTITIES]),
            vec![SSH_AGENT_FAILURE]
        );
        assert_eq!(send_recv(&mut c2, &sign_req)[0], SSH_AGENT_SIGN_RESPONSE);
        assert_eq!(prompts.load(Ordering::SeqCst), 3);
        drop(c2);
        let _ = j2.join();

        // RSA-2048 rsa-sha2-256 session-bind shape: valid passes, forged fails.
        let rsa_priv = tmp.path().join("rsa.pem");
        let rsa_pub_der = tmp.path().join("rsa.pub.der");
        let rsa_sig = tmp.path().join("rsa.sig");
        assert!(
            sanitized_system_command(&openssl)
                .args([
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    "rsa_keygen_bits:2048",
                    "-out"
                ])
                .arg(&rsa_priv)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            sanitized_system_command(&openssl)
                .args(["pkey", "-in"])
                .arg(&rsa_priv)
                .args(["-pubout", "-outform", "DER", "-out"])
                .arg(&rsa_pub_der)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            sanitized_system_command(&openssl)
                .args(["dgst", "-sha256", "-sign"])
                .arg(&rsa_priv)
                .args(["-out"])
                .arg(&rsa_sig)
                .arg(&msg_bin)
                .status()
                .unwrap()
                .success()
        );
        // Extract (n, e) from RSA SPKI DER using x509_parser's der_parser helper via openssl asn1parse / raw parse.
        let spki_der = fs::read(&rsa_pub_der).unwrap();
        let (_, spki) = x509_parser::x509::SubjectPublicKeyInfo::from_der(&spki_der).unwrap();
        let bitstr = spki.subject_public_key.as_ref();
        // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
        let mut p = 0usize;
        assert_eq!(bitstr[p], 0x30);
        p += 1;
        let skip_len = |b: &[u8], idx: &mut usize| -> usize {
            let first = b[*idx] as usize;
            *idx += 1;
            if first < 0x80 {
                first
            } else {
                let nb = first & 0x7F;
                let mut l = 0usize;
                for _ in 0..nb {
                    l = (l << 8) | (b[*idx] as usize);
                    *idx += 1;
                }
                l
            }
        };
        let _ = skip_len(bitstr, &mut p);
        assert_eq!(bitstr[p], 0x02);
        p += 1;
        let n_len = skip_len(bitstr, &mut p);
        let rsa_n = &bitstr[p..p + n_len];
        p += n_len;
        assert_eq!(bitstr[p], 0x02);
        p += 1;
        let e_len = skip_len(bitstr, &mut p);
        let rsa_e = &bitstr[p..p + e_len];

        let mut rsa_hostkey = Vec::new();
        write_ssh_string(&mut rsa_hostkey, b"ssh-rsa");
        write_ssh_mpint(&mut rsa_hostkey, rsa_e);
        write_ssh_mpint(&mut rsa_hostkey, rsa_n);
        let rsa_sig_bytes = fs::read(&rsa_sig).unwrap();
        let mut rsa_sig_blob = Vec::new();
        write_ssh_string(&mut rsa_sig_blob, b"rsa-sha2-256");
        write_ssh_string(&mut rsa_sig_blob, &rsa_sig_bytes);

        let mut rsa_ext = Vec::new();
        write_ssh_string(&mut rsa_ext, b"session-bind@openssh.com");
        write_ssh_string(&mut rsa_ext, &rsa_hostkey);
        write_ssh_string(&mut rsa_ext, session_id);
        write_ssh_string(&mut rsa_ext, &rsa_sig_blob);
        rsa_ext.push(0u8);
        assert!(verify_session_bind_extension(&rsa_ext).is_ok());

        let mut bad_rsa_sig = rsa_sig_bytes;
        bad_rsa_sig[0] ^= 0x80;
        let mut bad_rsa_sig_blob = Vec::new();
        write_ssh_string(&mut bad_rsa_sig_blob, b"rsa-sha2-256");
        write_ssh_string(&mut bad_rsa_sig_blob, &bad_rsa_sig);
        let mut bad_rsa_ext = Vec::new();
        write_ssh_string(&mut bad_rsa_ext, b"session-bind@openssh.com");
        write_ssh_string(&mut bad_rsa_ext, &rsa_hostkey);
        write_ssh_string(&mut bad_rsa_ext, session_id);
        write_ssh_string(&mut bad_rsa_ext, &bad_rsa_sig_blob);
        bad_rsa_ext.push(0u8);
        assert!(verify_session_bind_extension(&bad_rsa_ext).is_err());
    }

    #[test]
    fn agent_protocol_enforces_lock_unlock_remove_all_sha1_refusal_unbound_no_cache_and_slowloris()
    {
        struct MockSigner {
            id: AgentIdentity,
            sign_calls: AtomicUsize,
        }
        impl AgentSignerBackend for MockSigner {
            fn list_signing_identities(&self) -> Result<Vec<AgentIdentity>> {
                Ok(vec![self.id.clone()])
            }
            fn query_token_pin_flags(&self, _slot_id: u64) -> (bool, bool, bool) {
                (false, false, false)
            }
            fn sign_with_pin(
                &self,
                _identity: &AgentIdentity,
                _data: &[u8],
                flags: u32,
                _pin: &PinBuffer,
            ) -> Result<(String, Vec<u8>)> {
                self.sign_calls.fetch_add(1, Ordering::SeqCst);
                let algo = if (flags & SSH_AGENT_RSA_SHA2_512) != 0 {
                    "rsa-sha2-512"
                } else {
                    "rsa-sha2-256"
                };
                Ok((algo.to_string(), vec![0xDE, 0xAD, 0xBE, 0xEF]))
            }
        }

        let tmp = PrivateTempDir::new("sentinel-agent-proto-test").unwrap();
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));
        let signer = Arc::new(MockSigner {
            id: AgentIdentity {
                slot_id: 1,
                cka_id: vec![1],
                key_type: "ssh-rsa".to_string(),
                key_blob: b"mock-rsa-keyblob".to_vec(),
                comment: "PIV Auth".to_string(),
                token_label: "PIV_II".to_string(),
                token_serial: "SER123".to_string(),
                priority: 0,
            },
            sign_calls: AtomicUsize::new(0),
        });
        let prompt_calls = Arc::new(AtomicUsize::new(0));
        let pc_c = Arc::clone(&prompt_calls);
        let pin_prompt: PinPromptFn = Arc::new(move |_| {
            pc_c.fetch_add(1, Ordering::SeqCst);
            Ok(Some(PinBuffer::from_bytes(b"123456".to_vec())))
        });

        let stop = Arc::new(AtomicBool::new(false));
        let timeout = Arc::new(AtomicU64::new(60));
        let epoch = Arc::new(AtomicU64::new(1));
        let cache = Arc::new(Mutex::new(ScopedPinCache::default()));
        let lock_hash = Arc::new(Mutex::new(None));
        let failed_unlocks = Arc::new(AtomicU32::new(0));
        let removed = Arc::new(AtomicBool::new(false));
        let sock_path = tmp.path().join("agent.sock");

        // Build a real Ed25519 keypair + signed session-bind payloads (direct & forwarded)
        // so we prove all 3 wire shapes: unbound, bound-forwarded, and verified non-forwarding.
        let openssl = resolve_system_binary(&["/usr/bin/openssl", "/bin/openssl"])
            .expect("openssl required for verified session-bind protocol test");
        let priv_pem = tmp.path().join("proto_ed25519.pem");
        let pub_der = tmp.path().join("proto_ed25519.pub.der");
        let sig_bin = tmp.path().join("proto_ed25519.sig");
        let msg_bin = tmp.path().join("proto_session_id.bin");
        let session_id = b"0123456789abcdef0123456789abcdef";
        fs::write(&msg_bin, session_id).unwrap();
        assert!(
            sanitized_system_command(&openssl)
                .args(["genpkey", "-algorithm", "ED25519", "-out"])
                .arg(&priv_pem)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            sanitized_system_command(&openssl)
                .args(["pkey", "-in"])
                .arg(&priv_pem)
                .args(["-pubout", "-outform", "DER", "-out"])
                .arg(&pub_der)
                .status()
                .unwrap()
                .success()
        );
        assert!(
            sanitized_system_command(&openssl)
                .args(["pkeyutl", "-sign", "-inkey"])
                .arg(&priv_pem)
                .args(["-rawin", "-in"])
                .arg(&msg_bin)
                .args(["-out"])
                .arg(&sig_bin)
                .status()
                .unwrap()
                .success()
        );
        let pub_der_bytes = fs::read(&pub_der).unwrap();
        let raw_pub = &pub_der_bytes[pub_der_bytes.len() - 32..];
        let raw_sig = fs::read(&sig_bin).unwrap();
        let mut hostkey_blob = Vec::new();
        write_ssh_string(&mut hostkey_blob, b"ssh-ed25519");
        write_ssh_string(&mut hostkey_blob, raw_pub);
        let mut sig_blob = Vec::new();
        write_ssh_string(&mut sig_blob, b"ssh-ed25519");
        write_ssh_string(&mut sig_blob, &raw_sig);
        let make_bind_msg = |is_forwarding: u8| -> Vec<u8> {
            let mut msg = vec![SSH_AGENTC_EXTENSION];
            write_ssh_string(&mut msg, b"session-bind@openssh.com");
            write_ssh_string(&mut msg, &hostkey_blob);
            write_ssh_string(&mut msg, session_id);
            write_ssh_string(&mut msg, &sig_blob);
            msg.push(is_forwarding);
            msg
        };
        let direct_bind_msg = make_bind_msg(0);
        let forwarded_bind_msg = make_bind_msg(1);

        let spawn_conn = || -> (UnixStream, std::thread::JoinHandle<()>) {
            let (client, server) = UnixStream::pair().unwrap();
            let s_stop = Arc::clone(&stop);
            let s_signer = Arc::clone(&signer);
            let s_prompt = Arc::clone(&pin_prompt);
            let s_timeout = Arc::clone(&timeout);
            let s_epoch = Arc::clone(&epoch);
            let s_cache = Arc::clone(&cache);
            let s_lock = Arc::clone(&lock_hash);
            let s_fails = Arc::clone(&failed_unlocks);
            let s_rem = Arc::clone(&removed);
            let s_audit = audit.clone();
            let s_path = sock_path.clone();
            let jh = std::thread::spawn(move || {
                handle_agent_connection(
                    server,
                    std::process::id() as i32,
                    &s_stop,
                    s_signer.as_ref(),
                    &s_prompt,
                    &None,
                    &s_timeout,
                    &s_epoch,
                    &s_cache,
                    &s_lock,
                    &s_fails,
                    &s_rem,
                    &s_audit,
                    &s_path,
                );
            });
            (client, jh)
        };

        let send_recv = |c: &mut UnixStream, body: &[u8]| -> Vec<u8> {
            write_agent_message(c, body).unwrap();
            let mut lbuf = [0u8; 4];
            c.read_exact(&mut lbuf).unwrap();
            let n = u32::from_be_bytes(lbuf) as usize;
            let mut out = vec![0u8; n];
            c.read_exact(&mut out).unwrap();
            out
        };

        let mut sha1_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut sha1_req, b"mock-rsa-keyblob");
        write_ssh_string(&mut sha1_req, b"challenge");
        sha1_req.extend_from_slice(&0u32.to_be_bytes());

        let mut sha2_req = vec![SSH_AGENTC_SIGN_REQUEST];
        write_ssh_string(&mut sha2_req, b"mock-rsa-keyblob");
        write_ssh_string(&mut sha2_req, b"challenge");
        sha2_req.extend_from_slice(&SSH_AGENT_RSA_SHA2_256.to_be_bytes());

        let mut lock_req = vec![SSH_AGENTC_LOCK];
        write_ssh_string(&mut lock_req, b"secret-lock");
        let mut bad_unlock = vec![SSH_AGENTC_UNLOCK];
        write_ssh_string(&mut bad_unlock, b"wrong");
        let mut good_unlock = vec![SSH_AGENTC_UNLOCK];
        write_ssh_string(&mut good_unlock, b"secret-lock");

        // 1. Unbound connection:
        //    - Legacy SHA-1 ssh-rsa (flags = 0) MUST be refused.
        //    - LOCK and REMOVE_ALL MUST be denied (default-deny: unbound never inherits local trust!).
        //    - Identities remain intact and signing still works (prompting every time, zero cache).
        let (mut unbound_client, jh_unbound) = spawn_conn();
        assert_eq!(
            send_recv(&mut unbound_client, &sha1_req),
            vec![SSH_AGENT_FAILURE]
        );
        assert_eq!(
            send_recv(&mut unbound_client, &lock_req),
            vec![SSH_AGENT_FAILURE]
        );
        assert_eq!(
            send_recv(&mut unbound_client, &[SSH_AGENTC_REMOVE_ALL_IDENTITIES]),
            vec![SSH_AGENT_FAILURE]
        );
        assert_eq!(
            send_recv(&mut unbound_client, &good_unlock),
            vec![SSH_AGENT_FAILURE]
        );
        let id_still_intact = send_recv(&mut unbound_client, &[SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(id_still_intact[0], SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(id_still_intact[4], 1);
        assert_eq!(
            send_recv(&mut unbound_client, &sha2_req)[0],
            SSH_AGENT_SIGN_RESPONSE
        );
        assert_eq!(
            send_recv(&mut unbound_client, &sha2_req)[0],
            SSH_AGENT_SIGN_RESPONSE
        );
        assert_eq!(prompt_calls.load(Ordering::SeqCst), 2);
        assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 2);
        drop(unbound_client);
        let _ = jh_unbound.join();

        // 2. Verified non-forwarding session-bind connection:
        //    - SSH_AGENTC_LOCK succeeds and suspends identities + signing.
        //    - Neither unbound nor bound-forwarded peers can UNLOCK even with the right passphrase.
        //    - Matching SSH_AGENTC_UNLOCK on verified non-forwarding bind unlocks cleanly.
        let (mut direct_client, jh_direct) = spawn_conn();
        assert_eq!(
            send_recv(&mut direct_client, &direct_bind_msg),
            vec![SSH_AGENT_SUCCESS]
        );
        assert_eq!(
            send_recv(&mut direct_client, &lock_req),
            vec![SSH_AGENT_SUCCESS]
        );
        let id_when_locked = send_recv(&mut direct_client, &[SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(
            id_when_locked,
            vec![SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]
        );
        assert_eq!(
            send_recv(&mut direct_client, &sha2_req),
            vec![SSH_AGENT_FAILURE]
        );

        // Unbound peer trying UNLOCK with correct passphrase MUST fail and leave agent locked.
        let (mut unbound_unlock_client, jh_uu) = spawn_conn();
        assert_eq!(
            send_recv(&mut unbound_unlock_client, &good_unlock),
            vec![SSH_AGENT_FAILURE]
        );
        drop(unbound_unlock_client);
        let _ = jh_uu.join();

        // Bound-forwarded peer trying UNLOCK with correct passphrase MUST fail and leave agent locked
        // without consuming the failed-unlock attempt budget.
        let (mut fwd_unlock_client, jh_fu) = spawn_conn();
        assert_eq!(
            send_recv(&mut fwd_unlock_client, &forwarded_bind_msg),
            vec![SSH_AGENT_SUCCESS]
        );
        assert_eq!(
            send_recv(&mut fwd_unlock_client, &good_unlock),
            vec![SSH_AGENT_FAILURE]
        );
        drop(fwd_unlock_client);
        let _ = jh_fu.join();
        assert_eq!(failed_unlocks.load(Ordering::SeqCst), 0);

        assert_eq!(
            send_recv(&mut direct_client, &bad_unlock),
            vec![SSH_AGENT_FAILURE]
        );
        assert_eq!(failed_unlocks.load(Ordering::SeqCst), 1);
        assert_eq!(
            send_recv(&mut direct_client, &good_unlock),
            vec![SSH_AGENT_SUCCESS]
        );
        assert_eq!(failed_unlocks.load(Ordering::SeqCst), 0);

        // 3. Verified non-forwarding SSH_AGENTC_REMOVE_ALL_IDENTITIES empties identities and refuses signs.
        //    Lock + Unlock MUST NOT restore removed identities (Codex #2)!
        assert_eq!(
            send_recv(&mut direct_client, &[SSH_AGENTC_REMOVE_ALL_IDENTITIES]),
            vec![SSH_AGENT_SUCCESS]
        );
        let id_after_rm = send_recv(&mut direct_client, &[SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(id_after_rm, vec![SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]);
        assert_eq!(
            send_recv(&mut direct_client, &sha2_req),
            vec![SSH_AGENT_FAILURE]
        );

        assert_eq!(
            send_recv(&mut direct_client, &lock_req),
            vec![SSH_AGENT_SUCCESS]
        );
        assert_eq!(
            send_recv(&mut direct_client, &good_unlock),
            vec![SSH_AGENT_SUCCESS]
        );
        let id_after_unlock = send_recv(&mut direct_client, &[SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(
            id_after_unlock,
            vec![SSH_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]
        );
        // Only explicit restore (card re-insertion / control restore) brings identities back.
        removed.store(false, Ordering::SeqCst);
        let id_restored = send_recv(&mut direct_client, &[SSH_AGENTC_REQUEST_IDENTITIES]);
        assert_eq!(id_restored[0], SSH_AGENT_IDENTITIES_ANSWER);
        assert_eq!(id_restored[4], 1);

        // 4. Cross-connection failed-unlock lockout proof: failing 3 attempts on connection A
        //    and 2 attempts on a fresh connection B hits MAX_FAILED_UNLOCK_ATTEMPTS=5; a 6th
        //    attempt with the CORRECT passphrase MUST still be denied (reconnect cannot reset).
        assert_eq!(
            send_recv(&mut direct_client, &lock_req),
            vec![SSH_AGENT_SUCCESS]
        );
        for _ in 0..3 {
            assert_eq!(
                send_recv(&mut direct_client, &bad_unlock),
                vec![SSH_AGENT_FAILURE]
            );
        }
        drop(direct_client);
        let _ = jh_direct.join();

        let (mut direct_client_2, jh_direct_2) = spawn_conn();
        assert_eq!(
            send_recv(&mut direct_client_2, &direct_bind_msg),
            vec![SSH_AGENT_SUCCESS]
        );
        for _ in 0..2 {
            assert_eq!(
                send_recv(&mut direct_client_2, &bad_unlock),
                vec![SSH_AGENT_FAILURE]
            );
        }
        assert_eq!(
            failed_unlocks.load(Ordering::SeqCst),
            MAX_FAILED_UNLOCK_ATTEMPTS
        );
        assert_eq!(
            send_recv(&mut direct_client_2, &good_unlock),
            vec![SSH_AGENT_FAILURE]
        );
        drop(direct_client_2);
        let _ = jh_direct_2.join();
        // Reset lock state before continuing to barrier test.
        if let Ok(mut lg) = lock_hash.lock() {
            *lg = None;
        }
        failed_unlocks.store(0, Ordering::SeqCst);

        // 5. Barrier-synchronized proof (Codex #1): REMOVE_ALL_IDENTITIES while a fresh PIN prompt
        //    is in flight MUST abort signing when the prompt returns!
        let entered_prompt = Arc::new(std::sync::Barrier::new(2));
        let release_prompt = Arc::new(std::sync::Barrier::new(2));
        let b_in = Arc::clone(&entered_prompt);
        let b_rel = Arc::clone(&release_prompt);
        let barrier_prompt: PinPromptFn = Arc::new(move |_| {
            b_in.wait();
            b_rel.wait();
            Ok(Some(PinBuffer::from_bytes(b"123456".to_vec())))
        });
        let r_stop = Arc::clone(&stop);
        let r_signer = Arc::clone(&signer);
        let r_timeout = Arc::clone(&timeout);
        let r_epoch = Arc::clone(&epoch);
        let r_cache = Arc::clone(&cache);
        let r_lock = Arc::clone(&lock_hash);
        let r_rem = Arc::clone(&removed);
        let r_audit = audit.clone();
        let r_path = sock_path.clone();
        let req_payload = sha2_req[1..].to_vec();
        let race_thread = std::thread::spawn(move || {
            handle_sign_request(
                &req_payload,
                1,
                None,
                None,
                &r_stop,
                r_signer.as_ref(),
                &barrier_prompt,
                &None,
                &r_timeout,
                &r_epoch,
                &r_cache,
                &r_lock,
                &r_rem,
                &r_audit,
                &r_path,
            )
        });
        entered_prompt.wait();
        // Fire REMOVE_ALL_IDENTITIES state mutation while fresh PIN prompt is blocked!
        epoch.fetch_add(1, Ordering::SeqCst);
        removed.store(true, Ordering::SeqCst);
        release_prompt.wait();
        assert_eq!(race_thread.join().unwrap(), vec![SSH_AGENT_FAILURE]);
        assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 2);
        removed.store(false, Ordering::SeqCst);

        // 6. Slowloris partial frame MUST hit total frame deadline quickly.
        let (mut slow_client, mut slow_server) = UnixStream::pair().unwrap();
        slow_client
            .write_all(&[0, 0, 0, 50, SSH_AGENTC_SIGN_REQUEST])
            .unwrap();
        let slow_res =
            read_agent_message_with_deadline(&mut slow_server, &stop, Duration::from_millis(120));
        assert!(slow_res.is_err());

        // 7. Stop/lock-epoch abort prevents signing even with cached PIN when stopped.
        stop.store(true, Ordering::SeqCst);
        let stopped_reply = handle_sign_request(
            &sha2_req[1..],
            1,
            None,
            None,
            &stop,
            signer.as_ref(),
            &(Arc::new(|_: &AgentSignPrompt| Ok(Some(PinBuffer::from_bytes(b"123456".to_vec()))))
                as PinPromptFn),
            &None,
            &timeout,
            &epoch,
            &cache,
            &lock_hash,
            &removed,
            &audit,
            &sock_path,
        );
        assert_eq!(stopped_reply, vec![SSH_AGENT_FAILURE]);
        assert_eq!(signer.sign_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn fallback_pin_prompts_display_verified_fp_forwarded_and_unverified_caller_honestly() {
        let verified_fwd = AgentSignPrompt {
            key_label: "PIV Auth".to_string(),
            token_label: "PIV_II".to_string(),
            algorithm: "rsa-sha2-256".to_string(),
            target_host: Some("prod.example.mil".to_string()),
            verified_hostkey_fp: Some("SHA256:abc123".to_string()),
            auth_context: Some("SSH userauth".to_string()),
            is_forwarded: true,
            final_try_warning: false,
            retries_low_warning: false,
            peer_pid: 100,
        };
        let (tty1, zen1) = format_fallback_pin_prompt(&verified_fwd);
        assert!(tty1.contains("FORWARDED") && tty1.contains("SHA256:abc123"));
        assert!(zen1.contains("FORWARDED") && zen1.contains("SHA256:abc123"));

        let unbound_spoofed = AgentSignPrompt {
            key_label: "PIV Auth".to_string(),
            token_label: "PIV_II".to_string(),
            algorithm: "rsa-sha2-256".to_string(),
            target_host: Some("192.168.0.217".to_string()),
            verified_hostkey_fp: None,
            auth_context: None,
            is_forwarded: false,
            final_try_warning: true,
            retries_low_warning: false,
            peer_pid: 101,
        };
        let (tty2, zen2) = format_fallback_pin_prompt(&unbound_spoofed);
        assert!(
            tty2.contains("UNVERIFIED CALLER") && tty2.contains("unverified hint: 192.168.0.217")
        );
        assert!(zen2.contains("UNVERIFIED CALLER") && zen2.contains("FINAL PIN ATTEMPT"));
        assert!(!tty2.contains(" on 192.168.0.217"));

        // Lowering timeout shortens existing cached TTL immediately.
        let mut c = ScopedPinCache::default();
        c.insert(
            "s::verified:fp::fwd=false".to_string(),
            PinBuffer::from_bytes(b"123456".to_vec()),
            Some("fp".to_string()),
            Instant::now() + Duration::from_secs(300),
        );
        c.clamp_ttl(2);
        let exp = c
            .entries
            .get("s::verified:fp::fwd=false")
            .unwrap()
            .expires_at;
        assert!(exp <= Instant::now() + Duration::from_secs(3));
    }

    #[test]
    fn control_socket_round_trips_status_timeout_lock_and_stop() {
        let tmp = crate::security::PrivateTempDir::new("sentinel-ctl-test").unwrap();
        let ctl_sock = tmp.path().join("control.sock");
        let fake_agent_sock = tmp.path().join("agent.sock");
        let audit = AuditSink::new(tmp.path().join("audit.jsonl"));

        let handle = ZeroTrustAgentHandle {
            socket_path: fake_agent_sock.clone(),
            stop: Arc::new(AtomicBool::new(false)),
            pin_timeout_secs: Arc::new(AtomicU64::new(0)),
            lock_epoch: Arc::new(AtomicU64::new(1)),
            cached_pins: Arc::new(Mutex::new(ScopedPinCache::default())),
            lock_passphrase_hash: Arc::new(Mutex::new(None)),
            identities_removed: Arc::new(AtomicBool::new(false)),
            join_handle: Arc::new(Mutex::new(None)),
            socket_identity: None,
        };
        let events = Arc::new(Mutex::new(vec![AgentActivityEvent {
            timestamp_utc: "2026-12-30T22:00:00Z".to_string(),
            action: "sign".to_string(),
            key_label: "PIV Authentication".to_string(),
            algorithm: "rsa-sha2-256".to_string(),
            outcome: "APPROVED".to_string(),
            detail: "192.168.0.217 - Approved via fresh CAC PIN".to_string(),
        }]));
        let lock_flag = Arc::new(AtomicBool::new(false));

        let srv = start_agent_control_server(
            ctl_sock.clone(),
            handle.clone(),
            events,
            Arc::clone(&lock_flag),
            300,
            true,
            audit.clone(),
        )
        .unwrap();

        let st = query_running_agent(&ctl_sock).expect("status should succeed");
        assert!(st.running);
        assert_eq!(st.pin_timeout_secs, 0);
        assert!(!st.lock_on_removal);
        assert_eq!(st.recent_events.len(), 1);

        let st2 = send_agent_set_timeout(&ctl_sock, 60).unwrap();
        assert_eq!(st2.pin_timeout_secs, 60);
        assert_eq!(handle.pin_timeout_secs(), 60);

        // Policy ceiling (300s) MUST reject raising timeout to 3600s!
        assert!(send_agent_set_timeout(&ctl_sock, 3600).is_err());

        send_agent_set_lock_on_removal(&ctl_sock, true).unwrap();
        assert!(lock_flag.load(Ordering::SeqCst));

        send_agent_lock_now(&ctl_sock).unwrap();
        send_agent_stop(&ctl_sock).unwrap();
        assert!(handle.is_stopped());

        srv.stop();
        assert!(audit.verify_chain().unwrap().valid);
    }

    #[test]
    fn pkcs11_function_list_offsets_match_system_opensc_exports() {
        // Always assert static PKCS#11 v2.40 C_FUNCTION_LIST pointer table slot indices
        // (never silently passes without checking offsets even on minimal build hosts).
        let ptr_sz = std::mem::size_of::<usize>();
        let base = std::mem::offset_of!(CkFunctionList, c_initialize);
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_get_slot_list),
            base + 4 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_get_token_info),
            base + 6 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_open_session),
            base + 12 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_login),
            base + 18 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_logout),
            base + 19 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_get_attribute_value),
            base + 24 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_find_objects_init),
            base + 26 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_sign_init),
            base + 42 * ptr_sz
        );
        assert_eq!(
            std::mem::offset_of!(CkFunctionList, c_sign),
            base + 43 * ptr_sz
        );

        let lib_path = [
            "/usr/lib64/opensc-pkcs11.so",
            "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
            "/usr/lib/aarch64-linux-gnu/opensc-pkcs11.so",
            "/usr/lib/opensc-pkcs11.so",
        ]
        .into_iter()
        .find(|p| Path::new(p).is_file());
        let Some(lib_path) = lib_path else {
            return;
        };
        // Load directly inside the test so userns UID-mapped sandboxes still verify C ABI offsets.
        unsafe {
            let lib = Library::new(lib_path).unwrap();
            let get_fl: Symbol<'_, unsafe extern "C" fn(*mut *const CkFunctionList) -> CkRv> =
                lib.get(b"C_GetFunctionList\0").unwrap();
            let mut fl_ptr: *const CkFunctionList = std::ptr::null();
            assert_eq!(get_fl(&mut fl_ptr), CKR_OK);
            assert!(!fl_ptr.is_null());
            let f = &*fl_ptr;

            let sym_init: Symbol<'_, *const c_void> = lib.get(b"C_Initialize\0").unwrap();
            let sym_slots: Symbol<'_, *const c_void> = lib.get(b"C_GetSlotList\0").unwrap();
            let sym_tok: Symbol<'_, *const c_void> = lib.get(b"C_GetTokenInfo\0").unwrap();
            let sym_open: Symbol<'_, *const c_void> = lib.get(b"C_OpenSession\0").unwrap();
            let sym_login: Symbol<'_, *const c_void> = lib.get(b"C_Login\0").unwrap();
            let sym_logout: Symbol<'_, *const c_void> = lib.get(b"C_Logout\0").unwrap();
            let sym_attr: Symbol<'_, *const c_void> = lib.get(b"C_GetAttributeValue\0").unwrap();
            let sym_find: Symbol<'_, *const c_void> = lib.get(b"C_FindObjectsInit\0").unwrap();
            let sym_sign_init: Symbol<'_, *const c_void> = lib.get(b"C_SignInit\0").unwrap();
            let sym_sign: Symbol<'_, *const c_void> = lib.get(b"C_Sign\0").unwrap();

            assert_eq!(f.c_initialize.unwrap() as usize, *sym_init as usize);
            assert_eq!(f.c_get_slot_list.unwrap() as usize, *sym_slots as usize);
            assert_eq!(f.c_get_token_info.unwrap() as usize, *sym_tok as usize);
            assert_eq!(f.c_open_session.unwrap() as usize, *sym_open as usize);
            assert_eq!(f.c_login.unwrap() as usize, *sym_login as usize);
            assert_eq!(f.c_logout.unwrap() as usize, *sym_logout as usize);
            assert_eq!(
                f.c_get_attribute_value.unwrap() as usize,
                *sym_attr as usize
            );
            assert_eq!(f.c_find_objects_init.unwrap() as usize, *sym_find as usize);
            assert_eq!(f.c_sign_init.unwrap() as usize, *sym_sign_init as usize);
            assert_eq!(f.c_sign.unwrap() as usize, *sym_sign as usize);
        }
    }
}
