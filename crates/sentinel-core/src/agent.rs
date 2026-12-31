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
use crate::fips::{sha256_bytes, sha256_hex, sha384_bytes, sha512_bytes};
use crate::platform::{current_euid, is_fips_enabled};
use crate::security::{
    PinBuffer, resolve_system_binary, sanitize_terminal, validate_trusted_system_library,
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
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use x509_parser::prelude::*;
use zeroize::Zeroize;

// OpenSSH agent wire protocol message types.
const SSH_AGENT_FAILURE: u8 = 5;
const SSH_AGENT_SUCCESS: u8 = 6;
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
const SSH_AGENTC_REMOVE_ALL_IDENTITIES: u8 = 19;
const SSH_AGENTC_LOCK: u8 = 22;
const SSH_AGENTC_EXTENSION: u8 = 27;
const SSH_AGENT_EXTENSION_FAILURE: u8 = 28;

const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;
const MAX_AGENT_MSG_LEN: usize = 256 * 1024;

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
const CKM_SHA1_RSA_PKCS: CkMechanismType = 0x0000_0006;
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
    pub target_host: Option<String>,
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

    fn get_valid(&mut self, scope_key: &str, hostkey_fp: Option<&str>) -> Option<PinBuffer> {
        self.prune_expired();

        let entry = self.entries.get_mut(scope_key)?;
        // Fail closed on hostkey binding:
        // - If the cached entry was bound to a hostkey, an unbound request (`None`) or a
        //   different hostkey MUST NOT reuse it.
        // - If a cached entry was unbound (`None`) and a later request supplies a hostkey,
        //   allow binding ONLY on the same host scope (initial SSH login -> remote sudo on
        //   the same target server) and pin that hostkey for all subsequent checks.
        match (entry.hostkey_fp.as_deref(), hostkey_fp) {
            (Some(cached_fp), Some(fp)) => {
                if cached_fp != fp {
                    if let Some(mut stale) = self.entries.remove(scope_key) {
                        stale.pin.scrub();
                    }
                    return None;
                }
            }
            (Some(_), None) => {
                // Unbound caller cannot downgrade/reuse a hostkey-bound cache entry.
                return None;
            }
            (None, Some(fp)) => {
                entry.hostkey_fp = Some(fp.to_string());
            }
            (None, None) => {}
        }
        entry.pin.try_clone().ok()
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
                if is_fips_enabled() {
                    return Err(SentinelError::Security(
                        "refusing legacy SHA-1 ssh-rsa signature in FIPS 140-3 mode".into(),
                    ));
                }
                ("ssh-rsa", CKM_SHA1_RSA_PKCS, None)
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
#[derive(Clone)]
pub struct ZeroTrustAgentHandle {
    pub socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    pin_timeout_secs: Arc<AtomicU64>,
    lock_epoch: Arc<AtomicU64>,
    cached_pins: Arc<Mutex<ScopedPinCache>>,
    join_handle: Arc<Mutex<Option<std::thread::JoinHandle<()>>>>,
    socket_identity: Option<(u64, u64)>,
}

impl ZeroTrustAgentHandle {
    /// Update the live PIN cache timeout (`0` = strict Zero Trust prompt on every SSH and `sudo`).
    pub fn set_pin_timeout_secs(&self, secs: u64) {
        self.pin_timeout_secs.store(secs, Ordering::SeqCst);
        if secs == 0 {
            self.lock_now();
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
    let active_conns = Arc::new(AtomicUsize::new(0));

    let stop_t = Arc::clone(&stop);
    let timeout_t = Arc::clone(&pin_timeout_secs);
    let epoch_t = Arc::clone(&lock_epoch);
    let cache_t = Arc::clone(&cached_pins);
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
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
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
                        let mod_c = Arc::clone(&module);
                        let prompt_c = Arc::clone(&pin_prompt);
                        let ev_c = on_event.clone();
                        let timeout_c = Arc::clone(&timeout_t);
                        let epoch_c = Arc::clone(&epoch_t);
                        let cache_c = Arc::clone(&cache_t);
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
                                    stream, peer_pid, &stop_c, &mod_c, &prompt_c, &ev_c,
                                    &timeout_c, &epoch_c, &cache_c, &audit_c, &sock_c,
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

/// Read one newline-terminated Assuan line directly byte-by-byte without an unzeroized `BufReader`.
fn read_assuan_line_raw<R: Read>(reader: &mut R, out: &mut Vec<u8>) -> Result<usize> {
    out.clear();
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
            Err(e) => return Err(SentinelError::Io(e)),
        }
    }
    byte.zeroize();
    Ok(count)
}

fn zeroize_vec_full(v: &mut Vec<u8>) {
    // SAFETY: Wipe entire allocation including popped bytes and spare capacity.
    let cap = v.capacity();
    if cap > 0 {
        unsafe {
            v.set_len(cap);
        }
        v.zeroize();
    }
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

    let mut raw_line = Vec::with_capacity(256);
    // Consume initial greeting ("OK Pleased to meet you").
    let _ = read_assuan_line_raw(&mut stdout, &mut raw_line)?;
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
    let clean_host = req
        .target_host
        .as_deref()
        .map(|h| truncate_chars(&sanitize_terminal(h), 128));
    let host_phrase = match (&clean_host, req.is_forwarded) {
        (Some(h), true) => format!(" (FORWARDED via {h})"),
        (Some(h), false) => format!(" on {h}"),
        (None, true) => " (FORWARDED remote session)".to_string(),
        (None, false) => String::new(),
    };
    let clean_key = truncate_chars(&sanitize_terminal(&req.key_label), 128);
    let clean_algo = truncate_chars(&sanitize_terminal(&req.algorithm), 48);
    let desc =
        format!("Authorize SSH / sudo{host_phrase} with {clean_key} ({clean_algo}).{warn_suffix}");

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
        let _ = read_assuan_line_raw(&mut stdout, &mut raw_line)?;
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
        let n = read_assuan_line_raw(&mut stdout, &mut raw_line)?;
        if n == 0 {
            zeroize_vec_full(&mut raw_line);
            break;
        }
        if raw_line.starts_with(b"D ") {
            let mut unescaped = assuan_unescape_to_bytes(&raw_line[2..]);
            zeroize_vec_full(&mut raw_line);
            for &b in &unescaped {
                if locked_pin.push_byte(b).is_err() {
                    break;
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
    if let Some(mut c) = child_guard.0.take() {
        let _ = c.wait();
    }
    if got_data && !locked_pin.is_empty() {
        Ok(Some(locked_pin))
    } else {
        locked_pin.scrub();
        Ok(None)
    }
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
        let host_phrase = match (req.target_host.as_deref(), req.is_forwarded) {
            (Some(h), true) => format!(" (FORWARDED via {})", sanitize_terminal(h)),
            (Some(h), false) => format!(" on {}", sanitize_terminal(h)),
            (None, true) => " (FORWARDED)".to_string(),
            (None, false) => String::new(),
        };
        let prompt_text = format!(
            "Sentinel Zero Trust CAC PIN{host_phrase} ({} / {}){warn}: ",
            sanitize_terminal(&req.key_label),
            sanitize_terminal(&req.algorithm)
        );

        if (std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some())
            && let Ok(zenity) = resolve_system_binary(&["/usr/bin/zenity"])
        {
            let title = format!("Sentinel{warn}");
            let body = format!(
                "Enter your DoD CAC PIN to authorize{} {} signing with {}:",
                host_phrase,
                sanitize_terminal(&req.algorithm),
                sanitize_terminal(&req.key_label)
            );
            let mut cmd = Command::new(&zenity);
            cmd.env_clear().env("PATH", "/usr/bin:/bin").args([
                "--entry",
                "--hide-text",
                "--no-markup",
                "--title",
                &title,
                "--text",
                &body,
            ]);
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
            let out = cmd.output()?;
            let mut raw = out.stdout;
            if !out.status.success() {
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
            let pin = PinBuffer::try_from_bytes(&raw)?;
            zeroize_vec_full(&mut raw);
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
    module: &Arc<Mutex<Pkcs11Module>>,
    pin_prompt: &PinPromptFn,
    on_event: &Option<ActivityEventFn>,
    pin_timeout_secs: &Arc<AtomicU64>,
    lock_epoch: &Arc<AtomicU64>,
    cached_pins: &Arc<Mutex<ScopedPinCache>>,
    audit: &AuditSink,
    socket_path: &Path,
) {
    let peer_target = resolve_peer_ssh_target(peer_pid);
    let mut bound_hostkey_fp: Option<String> = None;
    let mut is_forwarded = false;

    while !stop.load(Ordering::SeqCst) {
        let Ok((msg_type, payload)) = read_agent_message(&mut stream) else {
            break;
        };
        let reply = match msg_type {
            SSH_AGENTC_REQUEST_IDENTITIES => {
                let ids = module
                    .lock()
                    .ok()
                    .and_then(|m| m.list_signing_identities().ok())
                    .unwrap_or_default();
                encode_identities_answer(&ids)
            }
            SSH_AGENTC_EXTENSION => {
                if let Some((fp, fwd)) = parse_session_bind_extension(&payload) {
                    // Reject silent mid-connection rebinding to a different hostkey.
                    if bound_hostkey_fp.is_none() {
                        bound_hostkey_fp = Some(fp);
                        is_forwarded = fwd;
                    } else if fwd {
                        is_forwarded = true;
                    }
                }
                vec![SSH_AGENT_EXTENSION_FAILURE]
            }
            SSH_AGENTC_SIGN_REQUEST => handle_sign_request(
                &payload,
                peer_pid,
                peer_target.as_deref(),
                bound_hostkey_fp.as_deref(),
                is_forwarded,
                module,
                pin_prompt,
                on_event,
                pin_timeout_secs,
                lock_epoch,
                cached_pins,
                audit,
                socket_path,
            ),
            SSH_AGENTC_LOCK | SSH_AGENTC_REMOVE_ALL_IDENTITIES => {
                lock_epoch.fetch_add(1, Ordering::SeqCst);
                if let Ok(mut guard) = cached_pins.lock() {
                    guard.clear_all();
                }
                vec![SSH_AGENT_SUCCESS]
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

/// Parse OpenSSH `session-bind@openssh.com` extension payload, returning the full 64-hex
/// SHA-256 digest of the server hostkey blob and whether this channel is forwarded (`is_forwarding`).
fn parse_session_bind_extension(payload: &[u8]) -> Option<(String, bool)> {
    let mut pos = 0usize;
    let ext_name = read_ssh_string(payload, &mut pos).ok()?;
    if ext_name != b"session-bind@openssh.com" {
        return None;
    }
    let hostkey_blob = read_ssh_string(payload, &mut pos).ok()?;
    if hostkey_blob.is_empty() {
        return None;
    }
    // Consume session_identifier and signature strings per PROTOCOL.agent.
    let _session_id = read_ssh_string(payload, &mut pos).ok()?;
    let _signature = read_ssh_string(payload, &mut pos).ok()?;
    let is_forwarding = payload.get(pos).map(|&b| b != 0).unwrap_or(false);
    let digest = sha256_hex(hostkey_blob).ok()?;
    Some((digest, is_forwarding))
}

fn build_pin_cache_scope(
    token_serial: &str,
    peer_target: Option<&str>,
    bound_hostkey_fp: Option<&str>,
    peer_pid: i32,
) -> String {
    let scope = if let Some(h) = peer_target {
        format!("host:{h}")
    } else if let Some(fp) = bound_hostkey_fp {
        format!("hostkey:{fp}")
    } else {
        format!("pid:{peer_pid}")
    };
    format!("{token_serial}::{scope}")
}

#[allow(clippy::too_many_arguments)]
fn handle_sign_request(
    payload: &[u8],
    peer_pid: i32,
    peer_target: Option<&str>,
    bound_hostkey_fp: Option<&str>,
    is_forwarded: bool,
    module: &Arc<Mutex<Pkcs11Module>>,
    pin_prompt: &PinPromptFn,
    on_event: &Option<ActivityEventFn>,
    pin_timeout_secs: &Arc<AtomicU64>,
    lock_epoch: &Arc<AtomicU64>,
    cached_pins: &Arc<Mutex<ScopedPinCache>>,
    audit: &AuditSink,
    socket_path: &Path,
) -> Vec<u8> {
    let Ok((key_blob, data, flags)) = parse_sign_request(payload) else {
        return vec![SSH_AGENT_FAILURE];
    };

    let (identity, locked, final_try, low_try) = {
        let Ok(m) = module.lock() else {
            return vec![SSH_AGENT_FAILURE];
        };
        let Ok(ids) = m.list_signing_identities() else {
            return vec![SSH_AGENT_FAILURE];
        };
        let Some(found) = ids.into_iter().find(|id| id.key_blob == key_blob) else {
            return vec![SSH_AGENT_FAILURE];
        };
        let (locked, final_try, low_try) = m.query_token_pin_flags(found.slot_id);
        (found, locked, final_try, low_try)
    };

    let algo_label = if identity.key_type == "ssh-rsa" {
        if (flags & SSH_AGENT_RSA_SHA2_512) != 0 {
            "rsa-sha2-512"
        } else if (flags & SSH_AGENT_RSA_SHA2_256) != 0 {
            "rsa-sha2-256"
        } else {
            "ssh-rsa"
        }
    } else {
        identity.key_type.as_str()
    };

    let host_label = peer_target
        .map(ToString::to_string)
        .or_else(|| bound_hostkey_fp.map(|fp| format!("hostkey:{}", &fp[..fp.len().min(16)])));
    let scope_key = build_pin_cache_scope(
        &identity.token_serial,
        peer_target,
        bound_hostkey_fp,
        peer_pid,
    );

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
    let mut from_cache = false;
    let pin_opt: Option<PinBuffer> = if timeout_secs > 0 {
        cached_pins
            .lock()
            .ok()
            .and_then(|mut guard| guard.get_valid(&scope_key, bound_hostkey_fp))
            .inspect(|_| {
                from_cache = true;
            })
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
                target_host: host_label.clone(),
                is_forwarded,
                final_try_warning: final_try,
                retries_low_warning: low_try,
                peer_pid,
            };
            match (pin_prompt)(&prompt_req) {
                Ok(Some(p)) => p,
                Ok(None) => {
                    let target_suffix = host_label
                        .as_deref()
                        .map(|h| format!(" ({h})"))
                        .unwrap_or_default();
                    emit_event(
                        on_event,
                        "sign",
                        &identity.comment,
                        algo_label,
                        "DENIED",
                        &format!("User cancelled PIN prompt{target_suffix}"),
                    );
                    audit.record_outcome_safe(
                        "agent.sign",
                        AuditPhase::Denied,
                        &socket_path.to_string_lossy(),
                        &format!(
                            "user denied sign request for {}{target_suffix}",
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

    let sign_res = {
        let Ok(m) = module.lock() else {
            return vec![SSH_AGENT_FAILURE];
        };
        m.sign_with_pin(&identity, &data, flags, &pin)
    };

    match sign_res {
        Ok((algo_name, sig_bytes)) => {
            // Re-check timeout and lock_epoch under the cache lock to prevent post-lock or
            // post-card-removal TOCTOU caching races.
            let current_timeout = pin_timeout_secs.load(Ordering::SeqCst);
            if current_timeout > 0 && !from_cache {
                if let Ok(mut guard) = cached_pins.lock() {
                    if lock_epoch.load(Ordering::SeqCst) == pre_epoch {
                        if let Ok(cloned) = pin.try_clone() {
                            guard.insert(
                                scope_key.clone(),
                                cloned,
                                bound_hostkey_fp.map(ToString::to_string),
                                Instant::now() + Duration::from_secs(current_timeout),
                            );
                        }
                    }
                }
            }
            drop(pin);

            let fwd_tag = if is_forwarded { "[FORWARDED] " } else { "" };
            let target_prefix = host_label
                .as_deref()
                .map(|h| format!("{fwd_tag}{h} - "))
                .unwrap_or_else(|| fwd_tag.to_string());
            let detail = if from_cache {
                format!("{target_prefix}Approved via host timer ({current_timeout}s)")
            } else {
                format!("{target_prefix}Approved via fresh CAC PIN")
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
                    "signed SSH challenge using {} ({algo_name}, target={}, forwarded={is_forwarded}, cached={from_cache})",
                    identity.comment,
                    host_label.as_deref().unwrap_or("unknown")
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

fn read_agent_message<R: Read>(reader: &mut R) -> Result<(u8, Vec<u8>)> {
    let mut len_buf = [0u8; 4];
    reader.read_exact(&mut len_buf)?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > MAX_AGENT_MSG_LEN {
        return Err(SentinelError::Security(format!(
            "invalid SSH agent message length: {len}"
        )));
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    let msg_type = body[0];
    Ok((msg_type, body[1..].to_vec()))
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
        Ok(AgentControlRequest::SetLockOnRemoval { enabled }) => {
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
        let rocky = build_pin_cache_scope("TOK001", Some("192.168.0.217"), None, 100);
        let ubuntu = build_pin_cache_scope("TOK001", Some("192.168.122.74"), None, 101);
        cache.insert(
            rocky.clone(),
            PinBuffer::from_bytes(b"123456".to_vec()),
            Some("fp_rocky".to_string()),
            Instant::now() + Duration::from_secs(60),
        );

        // Same host + same hostkey hits cache; different host MUST miss!
        assert!(cache.get_valid(&rocky, Some("fp_rocky")).is_some());
        assert!(cache.get_valid(&ubuntu, None).is_none());
        // Unbound caller (`None`) MUST NOT downgrade/reuse a hostkey-bound cache entry!
        assert!(cache.get_valid(&rocky, None).is_none());
        // Hostkey mismatch on same host alias invalidates and forces a fresh PIN prompt.
        assert!(cache.get_valid(&rocky, Some("fp_impostor")).is_none());
        assert!(cache.get_valid(&rocky, Some("fp_rocky")).is_none());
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
        let lib_path = "/usr/lib64/opensc-pkcs11.so";
        if !Path::new(lib_path).is_file() {
            return;
        }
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
