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

use crate::audit::{AuditPhase, AuditSink};
use crate::card::read_pin_from_tty;
use crate::error::{Result, SentinelError};
use crate::fips::{sha256_bytes, sha256_hex};
use crate::platform::current_euid;
use crate::security::{
    PinBuffer, resolve_system_binary, sanitize_terminal, validate_trusted_system_library,
};
use crate::ssh::discover_pkcs11_library;
use libloading::{Library, Symbol};
use serde::Serialize;
use sha2::{Digest, Sha384, Sha512};
use std::collections::HashMap;
use std::ffi::c_void;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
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
const CKR_CRYPTOKI_ALREADY_INITIALIZED: CkRv = 0x0000_0191;
const CKR_USER_ALREADY_LOGGED_IN: CkRv = 0x0000_0100;
const CKR_PIN_INCORRECT: CkRv = 0x0000_00A0;
const CKR_PIN_LOCKED: CkRv = 0x0000_00A4;
const CKR_MECHANISM_INVALID: CkRv = 0x0000_0070;

const CKF_SERIAL_SESSION: CkFlags = 0x0000_0004;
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
    pub final_try_warning: bool,
    pub retries_low_warning: bool,
    pub peer_pid: i32,
}

/// Structured live event recorded by the Zero Trust agent for GUI display and diagnostics.
#[derive(Debug, Clone, Serialize)]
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
    fn get_valid(&mut self, scope_key: &str, hostkey_fp: Option<&str>) -> Option<PinBuffer> {
        let now = Instant::now();
        // Scrub and prune any expired entries opportunistically.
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

        let entry = self.entries.get_mut(scope_key)?;
        // If OpenSSH bound a hostkey and it conflicts with the cached hostkey for this alias,
        // fail closed by invalidating and forcing a fresh PIN prompt.
        if let Some(fp) = hostkey_fp {
            if let Some(ref cached_fp) = entry.hostkey_fp {
                if cached_fp != fp {
                    if let Some(mut stale) = self.entries.remove(scope_key) {
                        stale.pin.scrub();
                    }
                    return None;
                }
            } else {
                entry.hostkey_fp = Some(fp.to_string());
            }
        }
        Some(PinBuffer::from_bytes(entry.pin.expose_bytes().to_vec()))
    }

    fn insert(
        &mut self,
        scope_key: String,
        pin: PinBuffer,
        hostkey_fp: Option<String>,
        expires_at: Instant,
    ) {
        if let Some(mut prev) = self.entries.remove(&scope_key) {
            prev.pin.scrub();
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
    _lib: Library,
    funcs: *const CkFunctionList,
}

// SAFETY: Access to `Pkcs11Module` is serialized under a `Mutex` inside `ZeroTrustAgent`.
unsafe impl Send for Pkcs11Module {}

impl Pkcs11Module {
    fn load(path: &str) -> Result<Self> {
        let validated = validate_trusted_system_library(path)?;
        // SAFETY: `validated` is a canonicalized, root-owned, non-writable system shared library.
        let lib = unsafe { Library::new(&validated) }.map_err(|e| {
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
        // SAFETY: Initializing PKCS#11 with NULL default args.
        let init_rv = unsafe { init_fn(std::ptr::null_mut()) };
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

        let mut slot_count: CkUlong = 0;
        // SAFETY: Query present token slots (`tokenPresent = 1`).
        let rv = unsafe { get_slots(1, std::ptr::null_mut(), &mut slot_count) };
        if rv != CKR_OK || slot_count == 0 {
            return Ok(Vec::new());
        }
        let mut slots = vec![0 as CkSlotId; (slot_count as usize).min(32)];
        let mut actual_count = slots.len() as CkUlong;
        let rv = unsafe { get_slots(1, slots.as_mut_ptr(), &mut actual_count) };
        if rv != CKR_OK {
            return Ok(Vec::new());
        }
        slots.truncate(actual_count as usize);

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
                let mut handles = [0 as CkObjectHandle; 32];
                let mut found: CkUlong = 0;
                if unsafe {
                    find_objs(
                        session,
                        handles.as_mut_ptr(),
                        handles.len() as CkUlong,
                        &mut found,
                    )
                } == CKR_OK
                {
                    for &obj in &handles[..(found as usize).min(handles.len())] {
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
                            // Avoid duplicates across duplicate slots.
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
        buf.truncate(attr.ul_value_len as usize);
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
        let lrv = unsafe {
            login(
                session,
                CKU_USER,
                pin_bytes.as_ptr(),
                pin_bytes.len() as CkUlong,
            )
        };
        if lrv == CKR_PIN_INCORRECT {
            return Err(SentinelError::Security("incorrect smart card PIN".into()));
        }
        if lrv == CKR_PIN_LOCKED {
            return Err(SentinelError::Security(
                "smart card PIN is LOCKED (refusing further attempts)".into(),
            ));
        }
        if lrv != CKR_OK && lrv != CKR_USER_ALREADY_LOGGED_IN {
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
                let mut hasher = Sha512::new();
                hasher.update(data);
                let mut di = Vec::with_capacity(DIGEST_INFO_SHA512.len() + 64);
                di.extend_from_slice(DIGEST_INFO_SHA512);
                di.extend_from_slice(&hasher.finalize());
                ("rsa-sha2-512", CKM_SHA512_RSA_PKCS, Some(di))
            } else if (flags & SSH_AGENT_RSA_SHA2_256) != 0 {
                let digest = sha256_bytes(data)?;
                let mut di = Vec::with_capacity(DIGEST_INFO_SHA256.len() + 32);
                di.extend_from_slice(DIGEST_INFO_SHA256);
                di.extend_from_slice(&digest);
                ("rsa-sha2-256", CKM_SHA256_RSA_PKCS, Some(di))
            } else {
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
            if l2 != CKR_OK {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 C_Sign failed for {algo_name} (rv=0x{l2:08x})"
                )));
            }
            sig.truncate(sig_len as usize);
            Ok((algo_name.to_string(), sig))
        } else if identity.key_type == "ecdsa-sha2-nistp256"
            || identity.key_type == "ecdsa-sha2-nistp384"
        {
            let hash: Vec<u8> = if identity.key_type == "ecdsa-sha2-nistp256" {
                sha256_bytes(data)?.to_vec()
            } else {
                let mut h = Sha384::new();
                h.update(data);
                h.finalize().to_vec()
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
            if l2 != CKR_OK {
                return Err(SentinelError::Security(format!(
                    "PKCS#11 ECDSA C_Sign failed (rv=0x{l2:08x})"
                )));
            }
            raw.truncate(sig_len as usize);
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

impl Drop for Pkcs11Module {
    fn drop(&mut self) {
        if let Some(fin) = self.funcs().c_finalize {
            // SAFETY: Finalize PKCS#11 before unloading shared library.
            unsafe {
                let _ = fin(std::ptr::null_mut());
            }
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
pub struct ZeroTrustAgentHandle {
    pub socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    pin_timeout_secs: Arc<AtomicU64>,
    cached_pins: Arc<Mutex<ScopedPinCache>>,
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

    /// Immediately zeroize and discard all cached per-host `PinBuffer` entries.
    pub fn lock_now(&self) {
        if let Ok(mut guard) = self.cached_pins.lock() {
            guard.clear_all();
        }
    }

    /// Signal the listener thread to stop, scrub any cached PIN, and remove the Unix socket.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        self.lock_now();
        // Wake the accept loop cleanly if blocked.
        let _ = UnixStream::connect(&self.socket_path);
        let _ = remove_socket_if_owned(&self.socket_path);
    }
}

/// Start the Zero Trust PKCS#11 SSH agent on a background thread and return its control handle.
pub fn start_zero_trust_agent(
    config: AgentConfig,
    pin_prompt: PinPromptFn,
    on_event: Option<ActivityEventFn>,
    audit: AuditSink,
) -> Result<ZeroTrustAgentHandle> {
    let pkcs11_path = discover_pkcs11_library(config.pkcs11_lib.as_deref())?;
    let module = Arc::new(Mutex::new(Pkcs11Module::load(&pkcs11_path)?));

    prepare_private_socket_dir(&config.socket_path)?;
    remove_socket_if_owned(&config.socket_path)?;

    let listener = UnixListener::bind(&config.socket_path)?;
    fs::set_permissions(&config.socket_path, fs::Permissions::from_mode(0o600))?;
    listener.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let pin_timeout_secs = Arc::new(AtomicU64::new(config.pin_timeout_secs));
    let cached_pins = Arc::new(Mutex::new(ScopedPinCache::default()));

    let handle = ZeroTrustAgentHandle {
        socket_path: config.socket_path.clone(),
        stop: Arc::clone(&stop),
        pin_timeout_secs: Arc::clone(&pin_timeout_secs),
        cached_pins: Arc::clone(&cached_pins),
    };

    let sock_for_thread = config.socket_path.clone();
    std::thread::Builder::new()
        .name("sentinel-zt-agent".to_string())
        .spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stop.load(Ordering::SeqCst) {
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(60)));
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
                        let mod_c = Arc::clone(&module);
                        let prompt_c = Arc::clone(&pin_prompt);
                        let ev_c = on_event.clone();
                        let timeout_c = Arc::clone(&pin_timeout_secs);
                        let cache_c = Arc::clone(&cached_pins);
                        let audit_c = audit.clone();
                        let sock_c = sock_for_thread.clone();
                        std::thread::spawn(move || {
                            handle_agent_connection(
                                stream, peer_pid, &mod_c, &prompt_c, &ev_c, &timeout_c, &cache_c,
                                &audit_c, &sock_c,
                            );
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
            let _ = remove_socket_if_owned(&sock_for_thread);
        })?;

    Ok(handle)
}

/// Check whether a native OS system-modal pinentry helper (`pinentry-gnome3` or `pinentry-qt`)
/// is installed so Wayland/GNOME/KDE can pop the PIN dialog directly over active terminals.
pub fn find_system_pinentry_binary() -> Option<PathBuf> {
    resolve_system_binary(&["/usr/bin/pinentry-gnome3", "/usr/bin/pinentry-qt"]).ok()
}

fn assuan_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        match b {
            b'%' => out.push_str("%25"),
            b'\r' => out.push_str("%0D"),
            b'\n' => out.push_str("%0A"),
            0x00..=0x1F | 0x7F => {}
            _ => out.push(b as char),
        }
    }
    out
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

/// Prompt for the user's DoD CAC PIN via the OS privileged system-modal prompter
/// (`pinentry-gnome3` / `pinentry-qt`) over Assuan stdin/stdout.
///
/// On GNOME Wayland, `pinentry-gnome3` talks directly to `org.gnome.keyring.SystemPrompter`
/// (`gcr-prompter`), guaranteeing immediate foreground focus above terminals and browsers,
/// native password dots, compact layout, and zero PIN exposure in argv or environment.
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

    let mut child = cmd.spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| SentinelError::Io(std::io::Error::other("pinentry missing stdin")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| SentinelError::Io(std::io::Error::other("pinentry missing stdout")))?;
    let mut reader = BufReader::new(stdout);

    let mut line = String::new();
    // Consume initial greeting ("OK Pleased to meet you").
    reader.read_line(&mut line)?;
    if !line.starts_with("OK") {
        let _ = child.kill();
        let _ = child.wait();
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
    let host_phrase = req
        .target_host
        .as_deref()
        .map(|h| format!(" on {}", sanitize_terminal(h)))
        .unwrap_or_default();
    let desc = format!(
        "Authorize SSH / sudo signature{host_phrase} with {} ({}).{warn_suffix}",
        sanitize_terminal(&req.key_label),
        sanitize_terminal(&req.algorithm)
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
        line.clear();
        reader.read_line(&mut line)?;
    }

    writeln!(stdin, "GETPIN")?;
    stdin.flush()?;

    let mut pin_result: Option<PinBuffer> = None;
    let mut raw_line = Vec::new();
    loop {
        raw_line.clear();
        let n = reader.read_until(b'\n', &mut raw_line)?;
        if n == 0 {
            break;
        }
        while matches!(raw_line.last(), Some(b'\n' | b'\r')) {
            raw_line.pop();
        }
        if raw_line.starts_with(b"D ") {
            let mut unescaped = assuan_unescape_to_bytes(&raw_line[2..]);
            raw_line.zeroize();
            if !unescaped.is_empty() {
                pin_result = Some(PinBuffer::from_bytes(unescaped.clone()));
            }
            unescaped.zeroize();
        } else if raw_line.starts_with(b"OK") {
            raw_line.zeroize();
            break;
        } else if raw_line.starts_with(b"ERR") {
            let err_text = String::from_utf8_lossy(&raw_line).to_ascii_lowercase();
            raw_line.zeroize();
            let is_cancel = err_text.contains("83886179") || err_text.contains("cancel");
            if !is_cancel {
                let _ = writeln!(stdin, "BYE");
                let _ = stdin.flush();
                drop(stdin);
                let _ = child.wait();
                return Err(SentinelError::Io(std::io::Error::other(format!(
                    "system pinentry failed: {}",
                    err_text.trim()
                ))));
            }
            pin_result = None;
            break;
        } else {
            raw_line.zeroize();
        }
    }

    let _ = writeln!(stdin, "BYE");
    let _ = stdin.flush();
    drop(stdin);
    let _ = child.wait();
    Ok(pin_result)
}

/// Default CLI PIN prompt: prefers OS system-modal `pinentry-gnome3`/`pinentry-qt` (takes
/// immediate priority over terminals on Wayland), then `zenity`, then raw `/dev/tty`.
pub fn default_cli_pin_prompt() -> PinPromptFn {
    Arc::new(|req: &AgentSignPrompt| {
        let has_gui =
            std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some();
        if has_gui && find_system_pinentry_binary().is_some() {
            return prompt_pin_via_system_pinentry(req);
        }

        let warn = if req.final_try_warning {
            " [FINAL PIN ATTEMPT REMAINING]"
        } else if req.retries_low_warning {
            " [LOW PIN RETRIES]"
        } else {
            ""
        };
        let prompt_text = format!(
            "Sentinel Zero Trust CAC PIN ({} / {}){warn}: ",
            req.key_label, req.algorithm
        );

        if has_gui && Path::new("/usr/bin/zenity").is_file() {
            let title = format!("Sentinel{warn}");
            let body = format!(
                "Enter your DoD CAC PIN to authorize {} signing with {}:",
                req.algorithm, req.key_label
            );
            let out = Command::new("/usr/bin/zenity")
                .args(["--entry", "--hide-text", "--title", &title, "--text", &body])
                .output()?;
            if !out.status.success() {
                return Ok(None);
            }
            let mut raw = out.stdout;
            while matches!(raw.last(), Some(b'\n' | b'\r')) {
                raw.pop();
            }
            if raw.is_empty() {
                return Ok(None);
            }
            return Ok(Some(PinBuffer::from_bytes(raw)));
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
    if !parent.exists() {
        fs::create_dir_all(parent)?;
    }
    let meta = fs::symlink_metadata(parent)?;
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
    fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

fn remove_socket_if_owned(socket_path: &Path) -> Result<()> {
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
    module: &Arc<Mutex<Pkcs11Module>>,
    pin_prompt: &PinPromptFn,
    on_event: &Option<ActivityEventFn>,
    pin_timeout_secs: &Arc<AtomicU64>,
    cached_pins: &Arc<Mutex<ScopedPinCache>>,
    audit: &AuditSink,
    socket_path: &Path,
) {
    let peer_target = resolve_peer_ssh_target(peer_pid);
    let mut bound_hostkey_fp: Option<String> = None;

    while let Ok((msg_type, payload)) = read_agent_message(&mut stream) {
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
                if let Some(fp) = parse_session_bind_hostkey_fp(&payload) {
                    bound_hostkey_fp = Some(fp);
                }
                vec![SSH_AGENT_EXTENSION_FAILURE]
            }
            SSH_AGENTC_SIGN_REQUEST => handle_sign_request(
                &payload,
                peer_pid,
                peer_target.as_deref(),
                bound_hostkey_fp.as_deref(),
                module,
                pin_prompt,
                on_event,
                pin_timeout_secs,
                cached_pins,
                audit,
                socket_path,
            ),
            SSH_AGENTC_LOCK | SSH_AGENTC_REMOVE_ALL_IDENTITIES => {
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
/// so timed PIN caches stay strictly isolated per target server and never bleed across hosts.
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
        for arg in args.iter().skip(1) {
            if arg.starts_with('-') || arg.starts_with('/') || arg.starts_with('.') {
                continue;
            }
            if let Some((left, _)) = arg.split_once(':') {
                let host = normalize_target_host(left);
                if !host.is_empty() {
                    return Some(host);
                }
            }
        }
        return None;
    }

    if bin != "ssh" && bin != "sftp" {
        return None;
    }

    // OpenSSH options that consume a following argument token.
    const OPTS_WITH_ARG: &[char] = &[
        'B', 'b', 'c', 'D', 'E', 'e', 'F', 'I', 'i', 'J', 'L', 'l', 'm', 'O', 'o', 'P', 'p', 'Q',
        'R', 'S', 'W', 'w',
    ];

    let mut i = 1usize;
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
                let flag_chars: Vec<char> = tok[1..].chars().collect();
                if let Some(&first) = flag_chars.first() {
                    if OPTS_WITH_ARG.contains(&first) {
                        // Separate arg only when option is not bundled (e.g., `-p 22` vs `-p22`).
                        if flag_chars.len() == 1 {
                            i += 2;
                        } else {
                            i += 1;
                        }
                        continue;
                    }
                }
                i += 1;
                continue;
            }
        }

        let host = normalize_target_host(tok);
        if !host.is_empty() {
            return Some(host);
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
    let host_part = if let Some(rest) = after_at.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else if after_at.matches(':').count() == 1 {
        after_at.split(':').next().unwrap_or(after_at)
    } else {
        after_at
    };
    sanitize_terminal(host_part.trim()).to_ascii_lowercase()
}

fn parse_session_bind_hostkey_fp(payload: &[u8]) -> Option<String> {
    let mut pos = 0usize;
    let ext_name = read_ssh_string(payload, &mut pos).ok()?;
    if ext_name != b"session-bind@openssh.com" {
        return None;
    }
    let hostkey_blob = read_ssh_string(payload, &mut pos).ok()?;
    if hostkey_blob.is_empty() {
        return None;
    }
    let digest = sha256_hex(hostkey_blob).ok()?;
    Some(digest.chars().take(16).collect())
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
    module: &Arc<Mutex<Pkcs11Module>>,
    pin_prompt: &PinPromptFn,
    on_event: &Option<ActivityEventFn>,
    pin_timeout_secs: &Arc<AtomicU64>,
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
        .or_else(|| bound_hostkey_fp.map(|fp| format!("hostkey:{fp}")));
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
            if timeout_secs > 0 && !from_cache {
                if let Ok(mut guard) = cached_pins.lock() {
                    guard.insert(
                        scope_key.clone(),
                        PinBuffer::from_bytes(pin.expose_bytes().to_vec()),
                        bound_hostkey_fp.map(ToString::to_string),
                        Instant::now() + Duration::from_secs(timeout_secs),
                    );
                }
            }
            drop(pin);

            let target_prefix = host_label
                .as_deref()
                .map(|h| format!("{h} - "))
                .unwrap_or_default();
            let detail = if from_cache {
                format!("{target_prefix}Approved via host timer ({timeout_secs}s)")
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
                    "signed SSH challenge using {} ({algo_name}, target={}, cached={from_cache})",
                    identity.comment,
                    host_label.as_deref().unwrap_or("unknown")
                ),
            );
            encode_sign_response(&algo_name, &sig_bytes)
        }
        Err(e) => {
            // Never retain cached PINs after an authentication failure.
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
        let hh = (secs / 3600) % 24;
        let mm = (secs / 60) % 60;
        let ss = secs % 60;
        cb(AgentActivityEvent {
            timestamp_utc: format!("{hh:02}:{mm:02}:{ss:02} UTC"),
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
    if *pos + 4 > input.len() {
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
    *pos += 4;
    if *pos + len > input.len() {
        return Err(SentinelError::InvalidInput(
            "truncated ssh string body".into(),
        ));
    }
    let slice = &input[*pos..*pos + len];
    *pos += len;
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
            Some("192.168.122.74".to_string())
        );
        assert_eq!(
            parse_ssh_cmdline_target(&s(&["scp", "/tmp/a.pub", "codefxr@192.168.0.217:/tmp/"])),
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
        // Hostkey mismatch on same host alias invalidates and forces a fresh PIN prompt.
        assert!(cache.get_valid(&rocky, Some("fp_impostor")).is_none());
        assert!(cache.get_valid(&rocky, Some("fp_rocky")).is_none());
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
