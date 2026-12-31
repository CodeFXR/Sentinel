//! Multi-reader PC/SC Lite smart card engine, NIST SP 800-73-4 PIV / legacy CAC-II
//! protocol parser, DoD `EDIPI+6` identity decoder, and `PinBuffer` PIN manager.
//!
//! Protocol and security invariants:
//! - Enumerates ALL connected readers without first-card YubiKey shadowing; preserves raw
//!   PC/SC reader names internally for `SCardConnect` while sanitizing display/JSON/audit names.
//! - Uses Linux `pcsc-lite` `MAX_ATR_SIZE = 33` and validates `libpcsclite.so.1` via
//!   `validate_trusted_system_library` (no bare soname / `LD_LIBRARY_PATH` fallback).
//! - Requires exclusive `SCardBeginTransaction` on every multi-APDU sequence (RAII guards);
//!   resets PIV verify state and disconnects with `SCARD_RESET_CARD` after PIN change so
//!   shared PC/SC clients never inherit an unlocked card session.
//! - Handles ISO 7816-3 T=0 Case 4 stripping, `0x6C XX` Case 3 vs Case 4 `Le` retry,
//!   and `0x61 XX` `GET RESPONSE` chaining with hard round and byte limits.
//! - Reads PIV Discovery Object (`0x7E`, tag `0x5F2F`) to pick PIV App PIN (`0x80`) vs
//!   Global PIN (`0x00`), with legacy CAC-II (`0x00`) fallback.
//! - Shared multi-byte BER-TLV tag parser across Discovery, CHUID, Key History, and Cert objects.
//! - Reads CHUID 16-byte GUID from Tag `0x34`, decodes 25-byte FASC-N 5-bit odd-parity BCD
//!   with full LRC checksum and fixed field-separator validation.
//! - Reads standard PIV slots (`9A`, `9C`, `9D`, `9E`) plus retired Key Management slots
//!   (`0x5FC10C` -> `0x5FC10D..0x5FC120`), with bounded 64 KiB GZIP decompression.
//! - Reads PINs byte-by-byte via raw `libc::read` straight into a dedicated page-isolated
//!   `mlock` `PinBuffer` (bypassing `std::io::Stdin`'s `BufReader`), writing prompts to
//!   `/dev/tty` or `stderr` (never `stdout`), with async-signal-safe `SIGINT`/`SIGTERM`
//!   `termios` echo restoration.

use crate::audit::{AuditPhase, AuditSink, format_unix_rfc3339};
use crate::error::{Result, SentinelError};
use crate::fips::{encode_hex_lower, sha256_hex};
use crate::security::{
    PinBuffer, constant_time_eq, ensure_not_symlink, sanitize_terminal,
    validate_trusted_system_library, write_file_atomic,
};
use crate::trust::der_to_canonical_pem;
use flate2::read::GzDecoder;
use libloading::{Library, Symbol};
use serde::Serialize;
use std::collections::HashMap;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::prelude::*;
use zeroize::Zeroize;

const MAX_DECOMPRESSED_CERT_BYTES: usize = 64 * 1024;
const MAX_APDU_RESP_BYTES: usize = 65_536;
const MAX_CHAIN_ROUNDS: usize = 64;
const MAX_ATR_SIZE: usize = 33; // Linux pcsc-lite `#define MAX_ATR_SIZE 33`

// PC/SC Lite constants (Linux x86_64/aarch64 ABI: LONG = c_long, DWORD = c_ulong).
type SCardLong = libc::c_long;
type SCardDword = libc::c_ulong;
type SCardContextHandle = SCardLong;
type SCardHandle = SCardLong;

const SCARD_S_SUCCESS: SCardLong = 0;
const SCARD_SCOPE_USER: SCardDword = 0;
const SCARD_SCOPE_SYSTEM: SCardDword = 2;
const SCARD_SHARE_SHARED: SCardDword = 2;
const SCARD_PROTOCOL_T0: SCardDword = 0x0001;
const SCARD_PROTOCOL_T1: SCardDword = 0x0002;
const SCARD_LEAVE_CARD: SCardDword = 0;
const SCARD_RESET_CARD: SCardDword = 1;
const SCARD_STATE_UNAWARE: SCardDword = 0x0000;
const SCARD_STATE_CHANGED: SCardDword = 0x0002;
const SCARD_STATE_UNKNOWN: SCardDword = 0x0004;
const SCARD_STATE_PRESENT: SCardDword = 0x0020;
const SCARD_E_TIMEOUT_U32: u32 = 0x8010_000A;
const SCARD_E_CANCELLED_U32: u32 = 0x8010_0002;
const MAX_WATCHED_READERS: usize = 15; // pcsc-lite PCSCLITE_MAX_READERS_CONTEXTS=16 minus 1 PnP slot

#[repr(C)]
struct SCardIoRequest {
    dw_protocol: SCardDword,
    cb_pci_length: SCardDword,
}

#[repr(C)]
struct SCardReaderState {
    sz_reader: *const c_char,
    pv_user_data: *mut c_void,
    dw_current_state: SCardDword,
    dw_event_state: SCardDword,
    cb_atr: SCardDword,
    rgb_atr: [u8; MAX_ATR_SIZE],
}

type SCardEstablishContextFn = unsafe extern "C" fn(
    dw_scope: SCardDword,
    pv_reserved1: *const c_void,
    pv_reserved2: *const c_void,
    ph_context: *mut SCardContextHandle,
) -> SCardLong;
type SCardReleaseContextFn = unsafe extern "C" fn(h_context: SCardContextHandle) -> SCardLong;
type SCardListReadersFn = unsafe extern "C" fn(
    h_context: SCardContextHandle,
    msz_groups: *const c_char,
    msz_readers: *mut c_char,
    pcch_readers: *mut SCardDword,
) -> SCardLong;
type SCardGetStatusChangeFn = unsafe extern "C" fn(
    h_context: SCardContextHandle,
    dw_timeout: SCardDword,
    rg_reader_states: *mut SCardReaderState,
    c_readers: SCardDword,
) -> SCardLong;
type SCardCancelFn = unsafe extern "C" fn(h_context: SCardContextHandle) -> SCardLong;
type SCardConnectFn = unsafe extern "C" fn(
    h_context: SCardContextHandle,
    sz_reader: *const c_char,
    dw_share_mode: SCardDword,
    dw_preferred_protocols: SCardDword,
    ph_card: *mut SCardHandle,
    pdw_active_protocol: *mut SCardDword,
) -> SCardLong;
type SCardDisconnectFn =
    unsafe extern "C" fn(h_card: SCardHandle, dw_disposition: SCardDword) -> SCardLong;
type SCardBeginTransactionFn = unsafe extern "C" fn(h_card: SCardHandle) -> SCardLong;
type SCardEndTransactionFn =
    unsafe extern "C" fn(h_card: SCardHandle, dw_disposition: SCardDword) -> SCardLong;
type SCardTransmitFn = unsafe extern "C" fn(
    h_card: SCardHandle,
    pio_send_pci: *const SCardIoRequest,
    pb_send_buffer: *const u8,
    cb_send_length: SCardDword,
    pio_recv_pci: *mut SCardIoRequest,
    pb_recv_buffer: *mut u8,
    pcb_recv_length: *mut SCardDword,
) -> SCardLong;

struct PcscLib {
    _lib: Library,
    establish_context: SCardEstablishContextFn,
    release_context: SCardReleaseContextFn,
    list_readers: SCardListReadersFn,
    get_status_change: SCardGetStatusChangeFn,
    cancel: Option<SCardCancelFn>,
    connect: SCardConnectFn,
    disconnect: SCardDisconnectFn,
    begin_transaction: SCardBeginTransactionFn,
    end_transaction: SCardEndTransactionFn,
    transmit: SCardTransmitFn,
}

impl PcscLib {
    fn load() -> Result<Self> {
        const CANDIDATES: &[&str] = &[
            "/usr/lib64/libpcsclite.so.1",
            "/usr/lib/x86_64-linux-gnu/libpcsclite.so.1",
            "/usr/lib/aarch64-linux-gnu/libpcsclite.so.1",
            "/usr/lib/powerpc64le-linux-gnu/libpcsclite.so.1",
            "/usr/lib/s390x-linux-gnu/libpcsclite.so.1",
            "/lib64/libpcsclite.so.1",
            "/lib/x86_64-linux-gnu/libpcsclite.so.1",
        ];
        let mut last_err = String::from("no trusted root-owned libpcsclite.so.1 found");
        for cand in CANDIDATES {
            let validated = match validate_trusted_system_library(cand) {
                Ok(p) => p,
                Err(e) => {
                    last_err = format!("{cand}: {e}");
                    continue;
                }
            };
            // SAFETY: Root-owned canonical Linux PC/SC Lite shared library load.
            let lib = match unsafe { Library::new(&validated) } {
                Ok(l) => l,
                Err(e) => {
                    last_err = format!("{validated}: {e}");
                    continue;
                }
            };
            // SAFETY: Resolving documented WinSCard / pcsc-lite C ABI symbols.
            let loaded = unsafe {
                (|| -> std::result::Result<Self, libloading::Error> {
                    let establish_context: Symbol<'_, SCardEstablishContextFn> =
                        lib.get(b"SCardEstablishContext\0")?;
                    let release_context: Symbol<'_, SCardReleaseContextFn> =
                        lib.get(b"SCardReleaseContext\0")?;
                    let list_readers: Symbol<'_, SCardListReadersFn> =
                        lib.get(b"SCardListReaders\0")?;
                    let get_status_change: Symbol<'_, SCardGetStatusChangeFn> =
                        lib.get(b"SCardGetStatusChange\0")?;
                    let cancel: Option<SCardCancelFn> =
                        lib.get::<SCardCancelFn>(b"SCardCancel\0").ok().map(|s| *s);
                    let connect: Symbol<'_, SCardConnectFn> = lib.get(b"SCardConnect\0")?;
                    let disconnect: Symbol<'_, SCardDisconnectFn> =
                        lib.get(b"SCardDisconnect\0")?;
                    let begin_transaction: Symbol<'_, SCardBeginTransactionFn> =
                        lib.get(b"SCardBeginTransaction\0")?;
                    let end_transaction: Symbol<'_, SCardEndTransactionFn> =
                        lib.get(b"SCardEndTransaction\0")?;
                    let transmit: Symbol<'_, SCardTransmitFn> = lib.get(b"SCardTransmit\0")?;
                    Ok(Self {
                        establish_context: *establish_context,
                        release_context: *release_context,
                        list_readers: *list_readers,
                        get_status_change: *get_status_change,
                        cancel,
                        connect: *connect,
                        disconnect: *disconnect,
                        begin_transaction: *begin_transaction,
                        end_transaction: *end_transaction,
                        transmit: *transmit,
                        _lib: lib,
                    })
                })()
            };
            match loaded {
                Ok(pcsc) => return Ok(pcsc),
                Err(e) => last_err = format!("{validated}: missing symbol ({e})"),
            }
        }
        Err(SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("PC/SC library unavailable: {last_err}"),
        )))
    }
}

struct PcscContext {
    lib: PcscLib,
    handle: SCardContextHandle,
}

impl PcscContext {
    fn open() -> Result<Self> {
        let lib = PcscLib::load()?;
        let mut handle: SCardContextHandle = 0;
        let rc = unsafe {
            (lib.establish_context)(
                SCARD_SCOPE_SYSTEM,
                std::ptr::null(),
                std::ptr::null(),
                &mut handle,
            )
        };
        if rc == SCARD_S_SUCCESS {
            return Ok(Self { lib, handle });
        }
        let rc_user = unsafe {
            (lib.establish_context)(
                SCARD_SCOPE_USER,
                std::ptr::null(),
                std::ptr::null(),
                &mut handle,
            )
        };
        if rc_user == SCARD_S_SUCCESS {
            Ok(Self { lib, handle })
        } else {
            Err(SentinelError::Io(std::io::Error::other(format!(
                "SCardEstablishContext failed (system=0x{rc:x}, user=0x{rc_user:x}); ensure pcscd is running"
            ))))
        }
    }

    fn reader_names(&self) -> Vec<String> {
        let mut len: SCardDword = 0;
        let rc = unsafe {
            (self.lib.list_readers)(
                self.handle,
                std::ptr::null(),
                std::ptr::null_mut(),
                &mut len,
            )
        };
        if rc != SCARD_S_SUCCESS || len <= 1 || len > 65_536 {
            return Vec::new();
        }
        let mut buf = vec![0u8; len as usize];
        let rc2 = unsafe {
            (self.lib.list_readers)(
                self.handle,
                std::ptr::null(),
                buf.as_mut_ptr().cast::<c_char>(),
                &mut len,
            )
        };
        if rc2 != SCARD_S_SUCCESS {
            return Vec::new();
        }

        let mut names = Vec::new();
        let mut pos = 0usize;
        while pos < buf.len() && buf[pos] != 0 {
            if let Ok(cstr) = CStr::from_bytes_until_nul(&buf[pos..]) {
                let s = cstr.to_string_lossy().to_string();
                pos += cstr.to_bytes_with_nul().len();
                if !s.is_empty() {
                    names.push(s);
                }
            } else {
                break;
            }
        }
        names
    }

    fn list_readers_status(&self) -> Vec<ReaderSummary> {
        let names = self.reader_names();
        if names.is_empty() {
            return Vec::new();
        }
        let cnames: Vec<CString> = names
            .iter()
            .filter_map(|n| CString::new(n.as_str()).ok())
            .collect();
        let mut states: Vec<SCardReaderState> = cnames
            .iter()
            .map(|cn| SCardReaderState {
                sz_reader: cn.as_ptr(),
                pv_user_data: std::ptr::null_mut(),
                dw_current_state: SCARD_STATE_UNAWARE,
                dw_event_state: 0,
                cb_atr: 0,
                rgb_atr: [0u8; MAX_ATR_SIZE],
            })
            .collect();

        let rc = unsafe {
            (self.lib.get_status_change)(
                self.handle,
                0,
                states.as_mut_ptr(),
                states.len() as SCardDword,
            )
        };
        if rc != SCARD_S_SUCCESS {
            return names
                .into_iter()
                .enumerate()
                .map(|(idx, raw_name)| ReaderSummary {
                    index: idx,
                    name: sanitize_terminal(&raw_name),
                    raw_name,
                    card_present: false,
                    atr: None,
                    is_known_cac_or_piv_atr: false,
                })
                .collect();
        }

        states
            .iter()
            .enumerate()
            .map(|(idx, st)| {
                let present = (st.dw_event_state & SCARD_STATE_PRESENT) != 0;
                let atr_len = (st.cb_atr as usize).min(MAX_ATR_SIZE);
                let atr = if present && atr_len > 0 {
                    Some(encode_hex_lower(&st.rgb_atr[..atr_len]))
                } else {
                    None
                };
                let known = atr.as_deref().map(is_known_cac_or_piv_atr).unwrap_or(false);
                let raw_name = names[idx].clone();
                ReaderSummary {
                    index: idx,
                    name: sanitize_terminal(&raw_name),
                    raw_name,
                    card_present: present,
                    atr,
                    is_known_cac_or_piv_atr: known,
                }
            })
            .collect()
    }

    fn connect_exclusive_tx(&self, raw_reader_name: &str) -> Result<PcscTransaction<'_>> {
        let cname = CString::new(raw_reader_name)
            .map_err(|_| SentinelError::InvalidInput("reader name contains NUL byte".into()))?;
        let mut h_card: SCardHandle = 0;
        let mut active_proto: SCardDword = 0;
        let rc = unsafe {
            (self.lib.connect)(
                self.handle,
                cname.as_ptr(),
                SCARD_SHARE_SHARED,
                SCARD_PROTOCOL_T0 | SCARD_PROTOCOL_T1,
                &mut h_card,
                &mut active_proto,
            )
        };
        if rc != SCARD_S_SUCCESS {
            return Err(SentinelError::Io(std::io::Error::other(format!(
                "SCardConnect failed on '{}' (rc=0x{rc:x})",
                sanitize_terminal(raw_reader_name)
            ))));
        }

        let tx_rc = unsafe { (self.lib.begin_transaction)(h_card) };
        if tx_rc != SCARD_S_SUCCESS {
            unsafe {
                (self.lib.disconnect)(h_card, SCARD_LEAVE_CARD);
            }
            return Err(SentinelError::Io(std::io::Error::other(format!(
                "SCardBeginTransaction failed (rc=0x{tx_rc:x}); smart card busy with another process"
            ))));
        }

        Ok(PcscTransaction {
            lib: &self.lib,
            h_card,
            active_proto,
            reset_on_drop: false,
        })
    }
}

impl Drop for PcscContext {
    fn drop(&mut self) {
        unsafe {
            (self.lib.release_context)(self.handle);
        }
    }
}

struct PcscTransaction<'a> {
    lib: &'a PcscLib,
    h_card: SCardHandle,
    active_proto: SCardDword,
    reset_on_drop: bool,
}

/// Build the initial APDU payload honoring ISO 7816-3 T=0 Case 4 rules (strip trailing `Le`
/// on T=0 when both command data and `Le` are present so T=0 returns `61 XX` cleanly).
fn prepare_initial_apdu(apdu: &[u8], has_le: bool, is_t0: bool) -> (Vec<u8>, bool) {
    if is_t0 && has_le && apdu.len() > 5 {
        // Case 4 APDU: [CLA, INS, P1, P2, Lc, <Lc bytes>, Le] -> strip Le for T=0 TPDU.
        (apdu[..apdu.len() - 1].to_vec(), false)
    } else {
        (apdu.to_vec(), has_le)
    }
}

/// Build the `0x6C XX` retry APDU without ever overwriting Case 3 command payload bytes.
fn build_6c_retry_apdu(sent: &[u8], sent_has_le: bool, sw2: u8) -> Vec<u8> {
    let mut retry = sent.to_vec();
    if sent_has_le && !retry.is_empty() {
        if let Some(last) = retry.last_mut() {
            *last = sw2;
        }
    } else {
        retry.push(sw2);
    }
    retry
}

impl PcscTransaction<'_> {
    fn transmit_raw(&self, apdu: &[u8]) -> Result<(Vec<u8>, u8, u8)> {
        let send_pci = SCardIoRequest {
            dw_protocol: self.active_proto,
            cb_pci_length: std::mem::size_of::<SCardIoRequest>() as SCardDword,
        };
        let mut recv_buf = vec![0u8; 4096];
        let mut recv_len: SCardDword = recv_buf.len() as SCardDword;

        let rc = unsafe {
            (self.lib.transmit)(
                self.h_card,
                &send_pci,
                apdu.as_ptr(),
                apdu.len() as SCardDword,
                std::ptr::null_mut(),
                recv_buf.as_mut_ptr(),
                &mut recv_len,
            )
        };
        if rc != SCARD_S_SUCCESS || recv_len < 2 {
            return Err(SentinelError::Io(std::io::Error::other(format!(
                "SCardTransmit failed (rc=0x{rc:x}, len={recv_len})"
            ))));
        }
        let n = (recv_len as usize).min(recv_buf.len());
        let sw1 = recv_buf[n - 2];
        let sw2 = recv_buf[n - 1];
        recv_buf.truncate(n - 2);
        Ok((recv_buf, sw1, sw2))
    }

    /// Transmit an ISO 7816-4 APDU, handling T=0 Case 4 transport, `0x6C XX` (wrong Le)
    /// without corrupting Case 3 payloads, and `0x61 XX` (`GET RESPONSE` chaining) with
    /// explicit byte and round limits.
    fn transmit_chained(&self, apdu: &[u8], has_le: bool) -> Result<(Vec<u8>, u8, u8)> {
        let is_t0 = self.active_proto == SCARD_PROTOCOL_T0;
        let (initial, initial_has_le) = prepare_initial_apdu(apdu, has_le, is_t0);
        let (mut data, mut sw1, mut sw2) = self.transmit_raw(&initial)?;

        if sw1 == 0x6C && !initial.is_empty() {
            let retry = build_6c_retry_apdu(&initial, initial_has_le, sw2);
            let (d, s1, s2) = self.transmit_raw(&retry)?;
            data = d;
            sw1 = s1;
            sw2 = s2;
        }

        let mut rounds = 0usize;
        while sw1 == 0x61 && rounds < MAX_CHAIN_ROUNDS {
            rounds += 1;
            let mut get_resp = [0x00u8, 0xC0, 0x00, 0x00, sw2];
            let (mut chunk, mut s1, mut s2) = self.transmit_raw(&get_resp)?;
            if s1 == 0x6C {
                get_resp[4] = s2;
                let (c2, ns1, ns2) = self.transmit_raw(&get_resp)?;
                chunk = c2;
                s1 = ns1;
                s2 = ns2;
            }
            if data.len().saturating_add(chunk.len()) > MAX_APDU_RESP_BYTES {
                return Err(SentinelError::Security(
                    "APDU chained response exceeded maximum permitted size".to_string(),
                ));
            }
            data.extend_from_slice(&chunk);
            sw1 = s1;
            sw2 = s2;
        }

        if sw1 == 0x61 {
            return Err(SentinelError::Security(
                "APDU chained response exceeded maximum round limit".to_string(),
            ));
        }

        Ok((data, sw1, sw2))
    }
}

impl Drop for PcscTransaction<'_> {
    fn drop(&mut self) {
        let disp = if self.reset_on_drop {
            SCARD_RESET_CARD
        } else {
            SCARD_LEAVE_CARD
        };
        unsafe {
            (self.lib.end_transaction)(self.h_card, disp);
            (self.lib.disconnect)(self.h_card, disp);
        }
    }
}

/// Summary of one connected smart card reader.
#[derive(Debug, Clone, Serialize)]
pub struct ReaderSummary {
    pub index: usize,
    pub name: String,
    #[serde(skip_serializing)]
    pub(crate) raw_name: String,
    pub card_present: bool,
    pub atr: Option<String>,
    pub is_known_cac_or_piv_atr: bool,
}

/// Decoded DoD `EDIPI+6@mil` SAN User Principal Name fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DodUpnInfo {
    pub raw_upn: String,
    pub edipi: String,
    pub federal_agency_flag: char,
    pub agency_code: String,
    pub poa_code: char,
    pub poa_category: String,
}

/// Decoded 25-byte FASC-N from CHUID Tag `0x30` (ISO 7811 5-bit odd-parity BCD).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FascnInfo {
    pub agency_code: String,
    pub system_code: String,
    pub credential_number: String,
    pub person_identifier: String,
    pub poa_code: char,
    pub poa_category: String,
    pub raw_digits: String,
}

/// Decoded CHUID (`0x5FC102`) metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct ChuidInfo {
    pub guid: Option<String>,
    pub fascn: Option<FascnInfo>,
    pub expiration_yyyymmdd: Option<String>,
}

/// Discovered smart card applet and PIN key reference.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AppletProfile {
    PivApplicationPin,
    PivGlobalPin,
    LegacyCacII,
}

impl AppletProfile {
    pub fn pin_reference(self) -> u8 {
        match self {
            Self::PivApplicationPin => 0x80,
            Self::PivGlobalPin | Self::LegacyCacII => 0x00,
        }
    }
}

/// Non-destructive PIN verification status.
#[derive(Debug, Clone, Serialize)]
pub struct PinStatus {
    pub reader: String,
    pub applet: AppletProfile,
    pub pin_reference_hex: String,
    pub locked: bool,
    pub retries_remaining: Option<u8>,
    pub session_verified: bool,
    pub message: String,
}

/// Parsed X.509 certificate read from a PIV/CAC container.
#[derive(Debug, Clone, Serialize)]
pub struct CardCertificate {
    pub slot: String,
    pub container_tag: String,
    pub label: String,
    pub subject: String,
    pub issuer: String,
    pub issuer_cn: String,
    pub holder_name: String,
    pub edipi: Option<String>,
    pub upn: Option<DodUpnInfo>,
    pub serial_hex: String,
    pub not_before_utc: String,
    pub not_after_utc: String,
    pub is_valid_now: bool,
    pub ocsp_urls: Vec<String>,
    pub ca_issuers_urls: Vec<String>,
    #[serde(skip_serializing)]
    pub raw_der: Vec<u8>,
}

/// Full inspection snapshot of a smart card in a selected reader.
#[derive(Debug, Clone, Serialize)]
pub struct CardInfoReport {
    pub readers: Vec<ReaderSummary>,
    pub selected_reader: Option<String>,
    pub card_present: bool,
    pub applet: Option<AppletProfile>,
    pub chuid: Option<ChuidInfo>,
    pub retired_key_count: u8,
    pub pin_status: Option<PinStatus>,
    pub certificates: Vec<CardCertificate>,
}

/// Result of a PIN change operation.
#[derive(Debug, Clone, Serialize)]
pub struct PinChangeResult {
    pub ok: bool,
    pub reader: String,
    pub applet: AppletProfile,
    pub retries_remaining: Option<u8>,
    pub message: String,
}

/// Check known DoD CAC / NIST PIV ATR prefixes (advisory only; AID selection is authoritative).
pub fn is_known_cac_or_piv_atr(atr_hex: &str) -> bool {
    let clean: String = atr_hex
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    const KNOWN_PREFIXES: &[&str] = &[
        "3b7d96", "3bdb96", "3b7b94", "3b7d94", "3bf818", "3bfa18", "3b9f95", "3bd518", "3bf913",
    ];
    KNOWN_PREFIXES.iter().any(|p| clean.starts_with(p))
}

/// List all connected PC/SC readers without stopping at the first token.
pub fn list_readers() -> Result<Vec<ReaderSummary>> {
    let ctx = PcscContext::open()?;
    Ok(ctx.list_readers_status())
}

/// Select a reader by explicit index/substring selector, preferring readers with a card inserted.
pub fn select_reader<'a>(
    readers: &'a [ReaderSummary],
    selector: Option<&str>,
) -> Option<&'a ReaderSummary> {
    if let Some(sel) = selector {
        if let Ok(idx) = sel.parse::<usize>() {
            if let Some(r) = readers.get(idx) {
                return Some(r);
            }
        }
        let sel_low = sel.to_ascii_lowercase();
        if let Some(r) = readers
            .iter()
            .find(|r| r.name.to_ascii_lowercase().contains(&sel_low))
        {
            return Some(r);
        }
        return None;
    }

    readers
        .iter()
        .find(|r| r.card_present && r.is_known_cac_or_piv_atr)
        .or_else(|| readers.iter().find(|r| r.card_present))
        .or_else(|| readers.first())
}

/// Inspect connected readers, card CHUID/FASC-N, PIN status, and all PIV + retired certificates.
pub fn inspect_card(reader_selector: Option<&str>) -> Result<CardInfoReport> {
    let ctx = PcscContext::open()?;
    let readers = ctx.list_readers_status();
    let Some(selected) = select_reader(&readers, reader_selector).cloned() else {
        return Ok(CardInfoReport {
            readers,
            selected_reader: None,
            card_present: false,
            applet: None,
            chuid: None,
            retired_key_count: 0,
            pin_status: None,
            certificates: Vec::new(),
        });
    };

    if !selected.card_present {
        return Ok(CardInfoReport {
            readers,
            selected_reader: Some(selected.name),
            card_present: false,
            applet: None,
            chuid: None,
            retired_key_count: 0,
            pin_status: None,
            certificates: Vec::new(),
        });
    }

    let tx = ctx.connect_exclusive_tx(&selected.raw_name)?;
    let applet = select_applet_and_pin_policy(&tx)?;
    let pin_status = Some(query_pin_status_in_tx(&tx, &selected.name, applet)?);

    let mut chuid = None;
    let mut retired_key_count = 0u8;
    let mut certificates = Vec::new();

    if matches!(
        applet,
        AppletProfile::PivApplicationPin | AppletProfile::PivGlobalPin
    ) {
        if let Ok(chuid_raw) = read_piv_object(&tx, &[0x5F, 0xC1, 0x02]) {
            chuid = Some(parse_chuid_tlv(&chuid_raw));
        }

        // Standard NIST SP 800-73-4 certificate containers ONLY (never 0x5FC102 or 0x5FC103).
        const STANDARD_SLOTS: &[([u8; 3], &str, &str)] = &[
            ([0x5F, 0xC1, 0x05], "9A", "PIV Authentication"),
            ([0x5F, 0xC1, 0x0A], "9C", "Digital Signature"),
            ([0x5F, 0xC1, 0x0B], "9D", "Key Management"),
            ([0x5F, 0xC1, 0x01], "9E", "Card Authentication"),
        ];

        for (tag, slot, label) in STANDARD_SLOTS {
            if let Ok(container) = read_piv_object(&tx, tag) {
                if let Ok(der) = extract_cert_der_from_piv_container(&container) {
                    if let Ok(cert) = parse_card_certificate(
                        slot,
                        &format!("0x{:02X}{:02X}{:02X}", tag[0], tag[1], tag[2]),
                        label,
                        &der,
                    ) {
                        certificates.push(cert);
                    }
                }
            }
        }

        // Key History Object (0x5FC10C) for retired Key Management certificates (slots 82..95).
        if let Ok(kho_raw) = read_piv_object(&tx, &[0x5F, 0xC1, 0x0C]) {
            retired_key_count = parse_key_history_on_card_count(&kho_raw).min(20);
            for i in 0..retired_key_count {
                let tag = [0x5F, 0xC1, 0x0D + i];
                let slot = format!("{:02X}", 0x82 + i);
                let label = format!("Retired Key Management {}", i + 1);
                if let Ok(container) = read_piv_object(&tx, &tag) {
                    if let Ok(der) = extract_cert_der_from_piv_container(&container) {
                        if let Ok(cert) = parse_card_certificate(
                            &slot,
                            &format!("0x{:02X}{:02X}{:02X}", tag[0], tag[1], tag[2]),
                            &label,
                            &der,
                        ) {
                            certificates.push(cert);
                        }
                    }
                }
            }
        }
    }

    Ok(CardInfoReport {
        readers,
        selected_reader: Some(selected.name),
        card_present: true,
        applet: Some(applet),
        chuid,
        retired_key_count,
        pin_status,
        certificates,
    })
}

/// Query PIN status non-destructively inside an exclusive transaction.
pub fn query_pin_status(reader_selector: Option<&str>) -> Result<PinStatus> {
    let ctx = PcscContext::open()?;
    let readers = ctx.list_readers_status();
    let selected = select_reader(&readers, reader_selector).ok_or_else(|| {
        SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no smart card reader found",
        ))
    })?;
    if !selected.card_present {
        return Err(SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no smart card inserted in reader '{}'", selected.name),
        )));
    }
    let tx = ctx.connect_exclusive_tx(&selected.raw_name)?;
    let applet = select_applet_and_pin_policy(&tx)?;
    query_pin_status_in_tx(&tx, &selected.name, applet)
}

/// Change smart card PIN inside an exclusive PC/SC transaction with fail-closed retry guards,
/// post-change PIV verify reset + `SCARD_RESET_CARD` disconnect, and Dread Ledger audit logging.
pub fn change_card_pin(
    old_pin: &PinBuffer,
    new_pin: &PinBuffer,
    reader_selector: Option<&str>,
    confirm_at_two_retries: bool,
    audit: &AuditSink,
) -> Result<PinChangeResult> {
    if constant_time_eq(old_pin.expose_bytes(), new_pin.expose_bytes()) {
        return Err(SentinelError::InvalidInput(
            "new PIN must differ from current PIN".to_string(),
        ));
    }

    let ctx = PcscContext::open()?;
    let readers = ctx.list_readers_status();
    let selected = select_reader(&readers, reader_selector).ok_or_else(|| {
        SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "no smart card reader found",
        ))
    })?;
    if !selected.card_present {
        return Err(SentinelError::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("no smart card inserted in reader '{}'", selected.name),
        )));
    }

    let mut tx = ctx.connect_exclusive_tx(&selected.raw_name)?;
    let applet = select_applet_and_pin_policy(&tx)?;
    let pin_ref = applet.pin_reference();

    let format_ok = match applet {
        AppletProfile::LegacyCacII => {
            old_pin.is_valid_legacy_cac_pin() && new_pin.is_valid_legacy_cac_pin()
        }
        AppletProfile::PivApplicationPin | AppletProfile::PivGlobalPin => {
            old_pin.is_valid_piv_pin() && new_pin.is_valid_piv_pin()
        }
    };
    if !format_ok {
        return Err(SentinelError::InvalidInput(
            "PIN must be 6-8 ASCII numeric digits for PIV (or 4-8 for legacy CAC)".to_string(),
        ));
    }

    // Mandatory fail-closed retry pre-check inside the exclusive transaction.
    let mut pre = query_pin_status_in_tx(&tx, &selected.name, applet)?;
    // If card returned SW=9000 (session already verified), clear verify state on PIV applets
    // and re-query so the exact retry counter cannot be bypassed.
    if pre.session_verified
        && pre.retries_remaining.is_none()
        && matches!(
            applet,
            AppletProfile::PivApplicationPin | AppletProfile::PivGlobalPin
        )
    {
        let _ = tx.transmit_raw(&[0x00, 0x20, 0xFF, pin_ref]);
        if let Ok(recheck) = query_pin_status_in_tx(&tx, &selected.name, applet) {
            pre = recheck;
        }
    }

    if pre.locked || pre.retries_remaining == Some(0) {
        let _ = audit.record(
            "pin.change",
            AuditPhase::Denied,
            &selected.name,
            "blocked: card PIN is locked (0 retries remaining)",
        );
        return Ok(PinChangeResult {
            ok: false,
            reader: selected.name.clone(),
            applet,
            retries_remaining: Some(0),
            message: "PIN is locked (0 retries); RAPIDS/DEERS unblock required".to_string(),
        });
    }
    if pre.retries_remaining == Some(1) {
        let _ = audit.record(
            "pin.change",
            AuditPhase::Denied,
            &selected.name,
            "blocked: only 1 PIN retry remains (fail-closed lockout protection)",
        );
        return Ok(PinChangeResult {
            ok: false,
            reader: selected.name.clone(),
            applet,
            retries_remaining: Some(1),
            message: "refusing PIN change with only 1 retry remaining to prevent card lockout"
                .to_string(),
        });
    }
    if (pre.retries_remaining == Some(2) || pre.retries_remaining.is_none())
        && !confirm_at_two_retries
    {
        let _ = audit.record(
            "pin.change",
            AuditPhase::Denied,
            &selected.name,
            "blocked: retry counter <= 2 or unavailable without explicit confirmation",
        );
        return Ok(PinChangeResult {
            ok: false,
            reader: selected.name.clone(),
            applet,
            retries_remaining: pre.retries_remaining,
            message: "2 retries remaining (or exact retry count hidden by active session); pass --confirm-two-retries to proceed"
                .to_string(),
        });
    }

    audit.record(
        "pin.change",
        AuditPhase::Intent,
        &selected.name,
        &format!(
            "sending CHANGE REFERENCE DATA (pin_ref=0x{pin_ref:02X}, mlock={})",
            old_pin.is_mlocked() && new_pin.is_mlocked()
        ),
    )?;

    // ISO 7816-4 CHANGE REFERENCE DATA: 00 24 00 <pin_ref> 10 <old padded 8B> <new padded 8B>
    let mut apdu = [0xFFu8; 21];
    apdu[0] = 0x00;
    apdu[1] = 0x24;
    apdu[2] = 0x00;
    apdu[3] = pin_ref;
    apdu[4] = 0x10;
    let old_b = old_pin.expose_bytes();
    let new_b = new_pin.expose_bytes();
    apdu[5..5 + old_b.len()].copy_from_slice(old_b);
    apdu[13..13 + new_b.len()].copy_from_slice(new_b);

    let tx_res = tx.transmit_raw(&apdu);
    apdu.zeroize();

    let (_, sw1, sw2) = match tx_res {
        Ok(r) => r,
        Err(e) => {
            let _ = audit.record(
                "pin.change",
                AuditPhase::Failed,
                &selected.name,
                &e.to_string(),
            );
            return Err(e);
        }
    };

    if sw1 == 0x90 && sw2 == 0x00 {
        // Clear verified security status and force SCARD_RESET_CARD on disconnect so no
        // shared local PC/SC process inherits an unlocked smart card session.
        if matches!(
            applet,
            AppletProfile::PivApplicationPin | AppletProfile::PivGlobalPin
        ) {
            let _ = tx.transmit_raw(&[0x00, 0x20, 0xFF, pin_ref]);
        }
        tx.reset_on_drop = true;

        let post_retries = query_pin_status_in_tx(&tx, &selected.name, applet)
            .ok()
            .and_then(|s| s.retries_remaining);
        audit.record(
            "pin.change",
            AuditPhase::Completed,
            &selected.name,
            "smart card PIN changed successfully and session reset",
        )?;
        Ok(PinChangeResult {
            ok: true,
            reader: selected.name.clone(),
            applet,
            retries_remaining: post_retries,
            message: "PIN changed successfully".to_string(),
        })
    } else if sw1 == 0x63 && (sw2 & 0xF0) == 0xC0 {
        let rem = sw2 & 0x0F;
        let _ = audit.record(
            "pin.change",
            AuditPhase::Failed,
            &selected.name,
            &format!("incorrect current PIN ({rem} retries remaining)"),
        );
        Ok(PinChangeResult {
            ok: false,
            reader: selected.name.clone(),
            applet,
            retries_remaining: Some(rem),
            message: format!("incorrect current PIN ({rem} retries remaining)"),
        })
    } else if sw1 == 0x69 && sw2 == 0x83 {
        let _ = audit.record(
            "pin.change",
            AuditPhase::Failed,
            &selected.name,
            "card PIN is now locked (SW=6983)",
        );
        Ok(PinChangeResult {
            ok: false,
            reader: selected.name.clone(),
            applet,
            retries_remaining: Some(0),
            message: "card PIN is locked (SW=6983); RAPIDS/DEERS unblock required".to_string(),
        })
    } else {
        let msg = format!("card rejected PIN change (SW={sw1:02X}{sw2:02X})");
        let _ = audit.record("pin.change", AuditPhase::Failed, &selected.name, &msg);
        Ok(PinChangeResult {
            ok: false,
            reader: selected.name.clone(),
            applet,
            retries_remaining: None,
            message: msg,
        })
    }
}

/// Export all certificates read from the card as genuine DER or canonical PEM.
/// Refuses symlinked output directories, clamps untrusted CNs to 48 chars with a DER SHA-256
/// fingerprint suffix, and refuses to overwrite existing files unless `overwrite` is true.
pub fn export_card_certificates(
    certs: &[CardCertificate],
    out_dir: &Path,
    der_format: bool,
    overwrite: bool,
) -> Result<Vec<String>> {
    ensure_not_symlink(out_dir)?;
    fs::create_dir_all(out_dir)?;
    let mut written = Vec::new();
    for cert in certs {
        if cert.raw_der.is_empty() {
            continue;
        }
        let cleaned: String = cert
            .holder_name
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect();
        let trimmed = cleaned.trim_matches('_');
        let safe_holder = if trimmed.is_empty() {
            "card"
        } else if trimmed.len() > 48 {
            trimmed[..48].trim_end_matches('_')
        } else {
            trimmed
        };
        let clean_slot: String = cert
            .slot
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .collect();
        let slot_part = if clean_slot.is_empty() {
            "slot"
        } else {
            clean_slot.as_str()
        };
        let digest = sha256_hex(&cert.raw_der)?;
        let short_fp = &digest[..8];
        let ext = if der_format { "der" } else { "pem" };
        let fname = format!("{safe_holder}_{slot_part}_{short_fp}.{ext}");
        let dst = out_dir.join(fname);

        if !overwrite && fs::symlink_metadata(&dst).is_ok() {
            return Err(SentinelError::Security(format!(
                "refusing to overwrite existing certificate file {} (pass --force to overwrite)",
                dst.display()
            )));
        }

        if der_format {
            write_file_atomic(&dst, &cert.raw_der, 0o644)?;
        } else {
            let pem = der_to_canonical_pem(&cert.raw_der);
            write_file_atomic(&dst, pem.as_bytes(), 0o644)?;
        }
        written.push(dst.to_string_lossy().to_string());
    }
    Ok(written)
}

// Async-signal-safe TTY restore state for `SIGINT` / `SIGTERM` during no-echo PIN prompts,
// serialized by `TTY_PIN_LOCK` so concurrent threads can never race on `SAVED_TERMIOS`.
static TTY_PIN_LOCK: Mutex<()> = Mutex::new(());
static SAVED_TTY_FD: AtomicI32 = AtomicI32::new(-1);
static SAVED_TERMIOS_READY: AtomicBool = AtomicBool::new(false);
static mut SAVED_TERMIOS: libc::termios = unsafe { std::mem::zeroed() };

extern "C" fn restore_tty_on_signal(sig: c_int) {
    let fd = SAVED_TTY_FD.load(Ordering::Acquire);
    if fd >= 0 && SAVED_TERMIOS_READY.load(Ordering::Acquire) {
        // SAFETY: `tcsetattr` is async-signal-safe per POSIX.1-2008.
        unsafe {
            let orig_ptr = std::ptr::addr_of!(SAVED_TERMIOS);
            let _ = libc::tcsetattr(fd, libc::TCSANOW, orig_ptr);
            let _ = libc::write(fd, b"\n".as_ptr().cast::<c_void>(), 1);
        }
    }
    // Restore default disposition and re-raise so the shell observes signal exit.
    unsafe {
        let mut dfl: libc::sigaction = std::mem::zeroed();
        dfl.sa_sigaction = libc::SIG_DFL;
        let _ = libc::sigaction(sig, &dfl, std::ptr::null_mut());
        let _ = libc::raise(sig);
    }
}

/// Read a PIN interactively with terminal echo disabled straight into a page-isolated,
/// pre-`mlock`'d [`PinBuffer`] via raw `libc::read` (never touching `std::io::Stdin`'s
/// unwiped `BufReader` heap buffer and never writing prompts to `stdout`).
pub fn read_pin_from_tty(prompt: &str) -> Result<PinBuffer> {
    let _tty_guard = TTY_PIN_LOCK
        .lock()
        .map_err(|_| SentinelError::Security("TTY PIN lock poisoned".into()))?;
    if unsafe { libc::isatty(libc::STDIN_FILENO) } != 1 {
        return Err(SentinelError::Security(
            "interactive PIN entry requires a TTY (refusing non-interactive stdin/args)".into(),
        ));
    }

    // Prefer `/dev/tty` for both prompt output and input; fall back to STDIN/STDERR.
    let tty_fd = unsafe {
        libc::open(
            c"/dev/tty".as_ptr(),
            libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC,
        )
    };
    let (read_fd, write_fd, owns_fd) = if tty_fd >= 0 {
        (tty_fd, tty_fd, true)
    } else {
        (libc::STDIN_FILENO, libc::STDERR_FILENO, false)
    };

    struct FdGuard {
        fd: i32,
        owns: bool,
    }
    impl Drop for FdGuard {
        fn drop(&mut self) {
            if self.owns && self.fd >= 0 {
                unsafe {
                    let _ = libc::close(self.fd);
                }
            }
        }
    }
    let _fd_guard = FdGuard {
        fd: tty_fd,
        owns: owns_fd,
    };

    let mut orig_termios: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(read_fd, &mut orig_termios) } != 0 {
        return Err(SentinelError::Io(std::io::Error::last_os_error()));
    }

    // Store original termios for async-signal-safe restore on SIGINT/SIGTERM.
    unsafe {
        std::ptr::addr_of_mut!(SAVED_TERMIOS).write(orig_termios);
    }
    SAVED_TTY_FD.store(read_fd, Ordering::Release);
    SAVED_TERMIOS_READY.store(true, Ordering::Release);

    let mut prev_sigint: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut prev_sigterm: libc::sigaction = unsafe { std::mem::zeroed() };
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = restore_tty_on_signal as *const () as usize;
    let sig_res: std::io::Result<()> = unsafe {
        if libc::sigemptyset(&mut sa.sa_mask) != 0
            || libc::sigaction(libc::SIGINT, &sa, &mut prev_sigint) != 0
        {
            Err(std::io::Error::last_os_error())
        } else if libc::sigaction(libc::SIGTERM, &sa, &mut prev_sigterm) != 0 {
            let err = std::io::Error::last_os_error();
            let _ = libc::sigaction(libc::SIGINT, &prev_sigint, std::ptr::null_mut());
            Err(err)
        } else {
            Ok(())
        }
    };
    if let Err(e) = sig_res {
        SAVED_TERMIOS_READY.store(false, Ordering::Release);
        SAVED_TTY_FD.store(-1, Ordering::Release);
        return Err(SentinelError::Io(e));
    }

    struct EchoGuard {
        fd: i32,
        orig: libc::termios,
        prev_sigint: libc::sigaction,
        prev_sigterm: libc::sigaction,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            unsafe {
                let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.orig);
                let _ = libc::sigaction(libc::SIGINT, &self.prev_sigint, std::ptr::null_mut());
                let _ = libc::sigaction(libc::SIGTERM, &self.prev_sigterm, std::ptr::null_mut());
            }
            SAVED_TERMIOS_READY.store(false, Ordering::Release);
            SAVED_TTY_FD.store(-1, Ordering::Release);
        }
    }

    let mut no_echo = orig_termios;
    no_echo.c_lflag &= !libc::ECHO;
    if unsafe { libc::tcsetattr(read_fd, libc::TCSANOW, &no_echo) } != 0 {
        unsafe {
            let _ = libc::sigaction(libc::SIGINT, &prev_sigint, std::ptr::null_mut());
            let _ = libc::sigaction(libc::SIGTERM, &prev_sigterm, std::ptr::null_mut());
        }
        SAVED_TERMIOS_READY.store(false, Ordering::Release);
        SAVED_TTY_FD.store(-1, Ordering::Release);
        return Err(SentinelError::Io(std::io::Error::last_os_error()));
    }
    let _guard = EchoGuard {
        fd: read_fd,
        orig: orig_termios,
        prev_sigint,
        prev_sigterm,
    };

    // Write prompt strictly to `/dev/tty` or `stderr` (never `stdout`).
    unsafe {
        let _ = libc::write(write_fd, prompt.as_ptr().cast::<c_void>(), prompt.len());
    }

    let mut pin = PinBuffer::new_locked_capacity(32)?;
    let mut saw_newline = false;
    loop {
        let mut byte: u8 = 0;
        let n = unsafe { libc::read(read_fd, (&mut byte as *mut u8).cast::<c_void>(), 1) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            byte.zeroize();
            pin.scrub();
            return Err(SentinelError::Io(err));
        }
        if n == 0 {
            byte.zeroize();
            break;
        }
        if byte == b'\n' {
            byte.zeroize();
            saw_newline = true;
            break;
        }
        let push_res = pin.push_byte(byte);
        byte.zeroize();
        if let Err(e) = push_res {
            pin.scrub();
            return Err(e);
        }
    }

    unsafe {
        let _ = libc::write(write_fd, b"\n".as_ptr().cast::<c_void>(), 1);
    }

    if !saw_newline && pin.is_empty() {
        pin.scrub();
        return Err(SentinelError::InvalidInput(
            "PIN entry aborted (EOF received)".to_string(),
        ));
    }

    pin.trim_trailing_crlf();
    Ok(pin)
}

fn select_applet_and_pin_policy(tx: &PcscTransaction<'_>) -> Result<AppletProfile> {
    const PIV_AID_11: &[u8] = &[
        0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01,
        0x00, 0x00,
    ];
    const PIV_AID_9: &[u8] = &[
        0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x00,
    ];

    let piv_selected = matches!(tx.transmit_chained(PIV_AID_11, true), Ok((_, 0x90, 0x00)))
        || matches!(tx.transmit_chained(PIV_AID_9, true), Ok((_, 0x90, 0x00)));

    if piv_selected {
        if let Ok(disc_raw) = read_piv_object(tx, &[0x7E]) {
            if let Some(profile) = parse_discovery_pin_policy(&disc_raw) {
                return Ok(profile);
            }
        }
        return Ok(AppletProfile::PivApplicationPin);
    }

    // Legacy CAC-II ACA applet (Case 3 APDU: no trailing Le byte).
    const CAC_ACA_AID: &[u8] = &[
        0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x79, 0x01, 0x00,
    ];
    if matches!(tx.transmit_chained(CAC_ACA_AID, false), Ok((_, 0x90, 0x00))) {
        return Ok(AppletProfile::LegacyCacII);
    }

    Err(SentinelError::InvalidInput(
        "inserted smart card does not expose a PIV or legacy CAC-II applet".to_string(),
    ))
}

fn query_pin_status_in_tx(
    tx: &PcscTransaction<'_>,
    reader: &str,
    applet: AppletProfile,
) -> Result<PinStatus> {
    let pin_ref = applet.pin_reference();
    let verify_empty = [0x00u8, 0x20, 0x00, pin_ref];
    let (_, sw1, sw2) = tx.transmit_raw(&verify_empty)?;
    let ref_hex = format!("0x{pin_ref:02X}");

    if sw1 == 0x63 && (sw2 & 0xF0) == 0xC0 {
        let rem = sw2 & 0x0F;
        Ok(PinStatus {
            reader: reader.to_string(),
            applet,
            pin_reference_hex: ref_hex,
            locked: rem == 0,
            retries_remaining: Some(rem),
            session_verified: false,
            message: if rem == 0 {
                "PIN is locked (0 retries remaining)".to_string()
            } else {
                format!("{rem} verification attempt(s) remaining")
            },
        })
    } else if sw1 == 0x90 && sw2 == 0x00 {
        Ok(PinStatus {
            reader: reader.to_string(),
            applet,
            pin_reference_hex: ref_hex,
            locked: false,
            retries_remaining: None,
            session_verified: true,
            message: "PIN verified in active session (exact retry counter not emitted by card)"
                .to_string(),
        })
    } else if sw1 == 0x69 && sw2 == 0x83 {
        Ok(PinStatus {
            reader: reader.to_string(),
            applet,
            pin_reference_hex: ref_hex,
            locked: true,
            retries_remaining: Some(0),
            session_verified: false,
            message: "PIN is locked (SW=6983)".to_string(),
        })
    } else {
        Err(SentinelError::Io(std::io::Error::other(format!(
            "unexpected VERIFY status SW={sw1:02X}{sw2:02X}"
        ))))
    }
}

fn read_piv_object(tx: &PcscTransaction<'_>, tag_bytes: &[u8]) -> Result<Vec<u8>> {
    let mut apdu = Vec::with_capacity(8 + tag_bytes.len());
    apdu.push(0x00);
    apdu.push(0xCB);
    apdu.push(0x3F);
    apdu.push(0xFF);
    apdu.push((2 + tag_bytes.len()) as u8);
    apdu.push(0x5C);
    apdu.push(tag_bytes.len() as u8);
    apdu.extend_from_slice(tag_bytes);
    apdu.push(0x00);

    let (data, sw1, sw2) = tx.transmit_chained(&apdu, true)?;
    if sw1 == 0x90 && sw2 == 0x00 {
        Ok(data)
    } else {
        Err(SentinelError::Io(std::io::Error::other(format!(
            "PIV GET DATA failed (SW={sw1:02X}{sw2:02X})"
        ))))
    }
}

/// Parse a BER-TLV tag (1 to 4 bytes, supporting multi-byte tags where `(b0 & 0x1F) == 0x1F`)
/// starting at `data[pos]`, returning `(tag_u32, next_pos)`.
fn read_tlv_tag(data: &[u8], pos: usize) -> Option<(u32, usize)> {
    let b0 = *data.get(pos)?;
    if (b0 & 0x1F) != 0x1F {
        return Some((b0 as u32, pos + 1));
    }
    let mut tag = b0 as u32;
    let mut idx = pos + 1;
    for _ in 0..3 {
        let next = *data.get(idx)?;
        tag = (tag << 8) | (next as u32);
        idx += 1;
        if (next & 0x80) == 0 {
            return Some((tag, idx));
        }
    }
    None
}

/// Parse BER-TLV length starting at `data[pos]`, returning `(value_len, next_pos)`.
fn parse_ber_len(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    let first = *data.get(pos)?;
    if first < 0x80 {
        Some((first as usize, pos + 1))
    } else if first == 0x81 {
        let len = *data.get(pos + 1)? as usize;
        Some((len, pos + 2))
    } else if first == 0x82 {
        let hi = *data.get(pos + 1)? as usize;
        let lo = *data.get(pos + 2)? as usize;
        Some(((hi << 8) | lo, pos + 3))
    } else {
        None
    }
}

/// Unwrap an outer single-byte TLV container (e.g., `0x53` or `0x7E`) if present.
fn unwrap_tlv(data: &[u8], expected_tag: u8) -> &[u8] {
    if data.first() == Some(&expected_tag) {
        if let Some((len, start)) = parse_ber_len(data, 1) {
            if let Some(end) = start.checked_add(len) {
                if end <= data.len() {
                    return &data[start..end];
                }
            }
        }
    }
    data
}

/// Parse PIV Discovery Object (`0x7E`) PIN Usage Policy tag `0x5F2F`.
pub fn parse_discovery_pin_policy(raw: &[u8]) -> Option<AppletProfile> {
    let inner = unwrap_tlv(raw, 0x7E);
    let mut pos = 0usize;
    while pos < inner.len() {
        let b0 = inner[pos];
        if b0 == 0x00 || b0 == 0xFF {
            pos += 1;
            continue;
        }
        let (tag, len_pos) = read_tlv_tag(inner, pos)?;
        let (len, val_start) = parse_ber_len(inner, len_pos)?;
        let val_end = val_start.checked_add(len)?;
        if val_end > inner.len() {
            break;
        }
        let val = &inner[val_start..val_end];
        if tag == 0x5F2F && val.len() >= 2 {
            let supports_piv = (val[0] & 0x40) != 0;
            let supports_global = (val[0] & 0x20) != 0;
            if val[1] == 0x20 && supports_global {
                return Some(AppletProfile::PivGlobalPin);
            }
            if val[1] == 0x10 && supports_piv {
                return Some(AppletProfile::PivApplicationPin);
            }
            if supports_global && !supports_piv {
                return Some(AppletProfile::PivGlobalPin);
            }
            return Some(AppletProfile::PivApplicationPin);
        }
        pos = val_end;
    }
    None
}

/// Parse NIST SP 800-73-4 CHUID (`0x5FC102`) extracting Tag `0x34` GUID, Tag `0x30` FASC-N BCD,
/// and Tag `0x35` Expiration Date (handling multi-byte BER-TLV tags cleanly).
pub fn parse_chuid_tlv(raw: &[u8]) -> ChuidInfo {
    let inner = unwrap_tlv(raw, 0x53);
    let mut info = ChuidInfo::default();
    let mut pos = 0usize;

    while pos < inner.len() {
        let b0 = inner[pos];
        if b0 == 0x00 || b0 == 0xFF {
            pos += 1;
            continue;
        }
        let Some((tag, len_pos)) = read_tlv_tag(inner, pos) else {
            break;
        };
        let Some((len, val_start)) = parse_ber_len(inner, len_pos) else {
            break;
        };
        let Some(val_end) = val_start.checked_add(len) else {
            break;
        };
        if val_end > inner.len() {
            break;
        }
        let val = &inner[val_start..val_end];
        pos = val_end;

        match tag {
            0x34 if val.len() == 16 => {
                info.guid = Some(format!(
                    "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    val[0],
                    val[1],
                    val[2],
                    val[3],
                    val[4],
                    val[5],
                    val[6],
                    val[7],
                    val[8],
                    val[9],
                    val[10],
                    val[11],
                    val[12],
                    val[13],
                    val[14],
                    val[15]
                ));
            }
            0x30 if val.len() == 25 => {
                info.fascn = decode_fascn_bcd(val);
            }
            0x35 if val.len() == 8 => {
                if let Ok(s) = std::str::from_utf8(val) {
                    if s.bytes().all(|b| b.is_ascii_digit()) {
                        info.expiration_yyyymmdd = Some(s.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    info
}

/// Decode 25-byte FASC-N (ISO 7811 5-bit odd-parity BCD, LSB first) with full odd-parity,
/// Start/End Sentinel, fixed FIPS 201 Field Separator offset, and 4-bit XOR LRC verification.
pub fn decode_fascn_bcd(bytes: &[u8]) -> Option<FascnInfo> {
    if bytes.len() != 25 {
        return None;
    }

    let mut symbols = Vec::with_capacity(40);
    let mut bit_idx = 0usize;
    for _ in 0..40 {
        let mut sym: u8 = 0;
        let mut ones = 0u32;
        for b in 0..5 {
            let byte = bytes[bit_idx / 8];
            let bit = (byte >> (7 - (bit_idx % 8))) & 1;
            bit_idx += 1;
            ones += bit as u32;
            if b < 4 {
                sym |= bit << b;
            }
        }
        if ones % 2 == 0 {
            return None;
        }
        symbols.push(sym);
    }

    // Check Start Sentinel (0x0B) at 0, End Sentinel (0x0F) at 38, and XOR LRC at 39.
    if symbols[0] != 0x0B || symbols[38] != 0x0F {
        return None;
    }
    let expected_lrc = symbols[0..39].iter().fold(0u8, |acc, &x| acc ^ x) & 0x0F;
    if symbols[39] != expected_lrc {
        return None;
    }

    // FIPS 201 fixed Field Separator (0x0D) positions in symbols[1..38].
    const FS_INDICES: &[usize] = &[5, 10, 17, 19, 21];
    let mut digits = String::with_capacity(32);
    for (idx, &sym) in symbols.iter().enumerate().take(38).skip(1) {
        if FS_INDICES.contains(&idx) {
            if sym != 0x0D {
                return None;
            }
        } else if sym <= 9 {
            digits.push((b'0' + sym) as char);
        } else {
            return None;
        }
    }

    if digits.len() != 32 {
        return None;
    }

    let agency_code = digits[0..4].to_string();
    let system_code = digits[4..8].to_string();
    let credential_number = digits[8..14].to_string();
    let person_identifier = digits[16..26].to_string();
    let poa_code = digits.as_bytes()[31] as char;

    Some(FascnInfo {
        agency_code,
        system_code,
        credential_number,
        person_identifier,
        poa_code,
        poa_category: poa_label(poa_code).to_string(),
        raw_digits: digits,
    })
}

/// Extract on-card retired key count (Tag `0xC1`) from PIV Key History Object (`0x5FC10C`).
pub fn parse_key_history_on_card_count(raw: &[u8]) -> u8 {
    let inner = unwrap_tlv(raw, 0x53);
    let mut pos = 0usize;
    while pos < inner.len() {
        let b0 = inner[pos];
        if b0 == 0x00 || b0 == 0xFF {
            pos += 1;
            continue;
        }
        let Some((tag, len_pos)) = read_tlv_tag(inner, pos) else {
            break;
        };
        let Some((len, val_start)) = parse_ber_len(inner, len_pos) else {
            break;
        };
        let Some(val_end) = val_start.checked_add(len) else {
            break;
        };
        if val_end > inner.len() {
            break;
        }
        if tag == 0xC1 && len == 1 {
            return inner[val_start];
        }
        pos = val_end;
    }
    0
}

/// Extract certificate DER bytes from a PIV certificate container (`0x53` wrapper containing
/// Tag `0x70` certificate bytes and optional Tag `0x71` CertInfo compression flag).
pub fn extract_cert_der_from_piv_container(raw: &[u8]) -> Result<Vec<u8>> {
    let inner = unwrap_tlv(raw, 0x53);
    let mut cert_payload: Option<&[u8]> = None;
    let mut is_gzip = false;

    let mut pos = 0usize;
    while pos < inner.len() {
        let b0 = inner[pos];
        if b0 == 0x00 || b0 == 0xFF {
            pos += 1;
            continue;
        }
        let Some((tag, len_pos)) = read_tlv_tag(inner, pos) else {
            break;
        };
        let Some((len, val_start)) = parse_ber_len(inner, len_pos) else {
            break;
        };
        let Some(val_end) = val_start.checked_add(len) else {
            break;
        };
        if val_end > inner.len() {
            break;
        }
        let val = &inner[val_start..val_end];
        pos = val_end;

        match tag {
            0x70 => cert_payload = Some(val),
            0x71 if !val.is_empty() => is_gzip = (val[0] & 0x01) != 0,
            _ => {}
        }
    }

    let payload = cert_payload.ok_or_else(|| {
        SentinelError::InvalidInput("PIV certificate container missing Tag 0x70".to_string())
    })?;

    if is_gzip || payload.starts_with(&[0x1F, 0x8B]) {
        let decoder = GzDecoder::new(payload);
        let mut out = Vec::new();
        decoder
            .take((MAX_DECOMPRESSED_CERT_BYTES + 1) as u64)
            .read_to_end(&mut out)?;
        if out.len() > MAX_DECOMPRESSED_CERT_BYTES {
            return Err(SentinelError::Security(format!(
                "compressed PIV certificate exceeded {MAX_DECOMPRESSED_CERT_BYTES} byte safety cap"
            )));
        }
        Ok(out)
    } else {
        Ok(payload.to_vec())
    }
}

/// Safely extract UTF8String from SAN `otherName` `msUPN` (`1.3.6.1.4.1.311.20.2.3`) bytes.
pub fn extract_upn_from_other_name(data: &[u8]) -> Option<String> {
    let inner = unwrap_tlv(data, 0xA0);
    if inner.first() != Some(&0x0C) {
        return None;
    }
    let (str_len, start) = parse_ber_len(inner, 1)?;
    let end = start.checked_add(str_len)?;
    if end > inner.len() {
        return None;
    }
    let s = std::str::from_utf8(&inner[start..end]).ok()?.trim();
    if s.is_empty() || !s.contains('@') {
        return None;
    }
    Some(sanitize_terminal(s))
}

/// Decode DoD `EDIPI+6@mil` SAN UPN into its 10-digit EDIPI, 4-digit Agency Code, and POA.
pub fn parse_dod_upn(raw_upn: &str) -> DodUpnInfo {
    let clean = sanitize_terminal(raw_upn);
    let prefix = clean.split('@').next().unwrap_or("");
    if prefix.len() == 16 && prefix.bytes().all(|b| b.is_ascii_digit()) {
        let edipi = prefix[0..10].to_string();
        let federal_agency_flag = prefix.as_bytes()[10] as char;
        let agency_code = prefix[11..15].to_string();
        let poa_code = prefix.as_bytes()[15] as char;
        DodUpnInfo {
            raw_upn: clean,
            edipi,
            federal_agency_flag,
            agency_code,
            poa_code,
            poa_category: poa_label(poa_code).to_string(),
        }
    } else {
        let edipi = match prefix.as_bytes().get(..10) {
            Some(first10) if first10.iter().all(u8::is_ascii_digit) => {
                String::from_utf8_lossy(first10).into_owned()
            }
            _ => String::new(),
        };
        DodUpnInfo {
            raw_upn: clean,
            edipi,
            federal_agency_flag: '?',
            agency_code: String::new(),
            poa_code: '?',
            poa_category: "Unknown".to_string(),
        }
    }
}

fn poa_label(code: char) -> &'static str {
    match code {
        '1' => "Employee",
        '2' => "Civil",
        '3' => "Executive Staff",
        '4' => "Uniformed Service",
        '5' => "Contractor",
        '6' => "Organizational Affiliate",
        '7' => "Organizational Beneficiary",
        _ => "Other",
    }
}

/// Normalize DoD Common Name (`LAST.FIRST.M.CTR.1234567890`) into `(holder_name, edipi)`.
pub fn format_dod_cn(cn: &str) -> (String, Option<String>) {
    let clean = sanitize_terminal(cn);
    if !clean.contains('.') {
        return (clean, None);
    }
    let mut parts: Vec<&str> = clean
        .split('.')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() {
        return (clean, None);
    }

    let mut edipi = None;
    if let Some(&last) = parts.last() {
        if last.len() == 10 && last.bytes().all(|b| b.is_ascii_digit()) {
            edipi = Some(last.to_string());
            parts.pop();
        }
    }

    const COMPONENT_TOKENS: &[&str] = &[
        "CTR",
        "CIV",
        "MIL",
        "FN",
        "NAF",
        "VOL",
        "RET",
        "CONTRACTOR",
        "AFFILIATE",
    ];
    const GEN_SUFFIXES: &[&str] = &["JR", "SR", "II", "III", "IV", "V"];

    let mut filtered: Vec<&str> = Vec::new();
    let mut gen_suffix = String::new();
    for p in parts {
        let up = p.to_ascii_uppercase();
        if COMPONENT_TOKENS.contains(&up.as_str()) {
            continue;
        }
        if GEN_SUFFIXES.contains(&up.as_str()) {
            gen_suffix = if up == "JR" || up == "SR" {
                title_case(p)
            } else {
                up
            };
            continue;
        }
        filtered.push(p);
    }

    if filtered.is_empty() {
        return (clean, edipi);
    }

    let mut name = if filtered.len() >= 2 {
        let last = title_case(filtered[0]);
        let rest: Vec<String> = filtered[1..].iter().map(|p| title_case(p)).collect();
        format!("{} {last}", rest.join(" "))
    } else {
        title_case(filtered[0])
    };
    if !gen_suffix.is_empty() {
        name.push(' ');
        name.push_str(&gen_suffix);
    }

    (name, edipi)
}

fn title_case(word: &str) -> String {
    let mut chars = word.chars();
    match chars.next() {
        None => String::new(),
        Some(first) => {
            let mut out = first.to_uppercase().to_string();
            out.push_str(&chars.as_str().to_lowercase());
            out
        }
    }
}

/// Parse DER certificate bytes from a smart card slot into a [`CardCertificate`].
pub fn parse_card_certificate(
    slot: &str,
    container_tag: &str,
    label: &str,
    der: &[u8],
) -> Result<CardCertificate> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| SentinelError::InvalidInput(format!("invalid card X.509 DER: {e}")))?;

    let cn = cert
        .subject()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .unwrap_or("");
    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|a| a.as_str().ok())
        .map(sanitize_terminal)
        .unwrap_or_else(|| sanitize_terminal(&cert.issuer().to_string()));

    let (holder_name, mut edipi) = format_dod_cn(cn);

    let mut upn: Option<DodUpnInfo> = None;
    let mut ocsp_urls = Vec::new();
    let mut ca_issuers_urls = Vec::new();

    for ext in cert.extensions() {
        match ext.parsed_extension() {
            ParsedExtension::SubjectAlternativeName(san) => {
                for name in &san.general_names {
                    if let GeneralName::OtherName(oid, val) = name {
                        if oid.to_id_string() == "1.3.6.1.4.1.311.20.2.3" {
                            if let Some(raw_upn) = extract_upn_from_other_name(val) {
                                let parsed_upn = parse_dod_upn(&raw_upn);
                                if edipi.is_none() && parsed_upn.edipi.len() == 10 {
                                    edipi = Some(parsed_upn.edipi.clone());
                                }
                                upn = Some(parsed_upn);
                            }
                        }
                    }
                }
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                for ad in &aia.accessdescs {
                    if let GeneralName::URI(uri) = ad.access_location {
                        let oid_str = ad.access_method.to_id_string();
                        if oid_str == "1.3.6.1.5.5.7.48.1" {
                            ocsp_urls.push(sanitize_terminal(uri));
                        } else if oid_str == "1.3.6.1.5.5.7.48.2" {
                            ca_issuers_urls.push(sanitize_terminal(uri));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let nb = cert.validity().not_before.timestamp();
    let na = cert.validity().not_after.timestamp();

    Ok(CardCertificate {
        slot: slot.to_string(),
        container_tag: container_tag.to_string(),
        label: label.to_string(),
        subject: sanitize_terminal(&cert.subject().to_string()),
        issuer: sanitize_terminal(&cert.issuer().to_string()),
        issuer_cn,
        holder_name,
        edipi,
        upn,
        serial_hex: cert.raw_serial_as_string(),
        not_before_utc: format_unix_rfc3339(nb.max(0) as u64),
        not_after_utc: format_unix_rfc3339(na.max(0) as u64),
        is_valid_now: now >= nb && now < na,
        ocsp_urls,
        ca_issuers_urls,
        raw_der: der.to_vec(),
    })
}

/// Live smart card hotplug event emitted by [`start_card_watcher`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CardWatchEvent {
    Inserted { reader: String },
    Removed { reader: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReaderPresence {
    present: bool,
    event_count: u16,
    atr: Vec<u8>,
}

/// Handle to stop and join the background PC/SC `SCardGetStatusChange` event watcher cleanly.
pub struct CardWatcherHandle {
    stop: Arc<AtomicBool>,
    cancel_state: Arc<Mutex<Option<(SCardCancelFn, SCardContextHandle)>>>,
    join_handle: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl CardWatcherHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.cancel_state.lock() {
            if let Some((cancel_fn, ctx_handle)) = *guard {
                // SAFETY: `SCardCancel` is thread-safe per WinSCard / pcsc-lite spec to wake
                // a blocking `SCardGetStatusChange` on the same context.
                unsafe {
                    let _ = cancel_fn(ctx_handle);
                }
            }
        }
        if let Ok(mut guard) = self.join_handle.lock() {
            if let Some(jh) = guard.take() {
                let _ = jh.join();
            }
        }
    }
}

impl Drop for CardWatcherHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Start a zero-polling background PC/SC watcher using `SCardGetStatusChange` +
/// `\\?PnP?\Notification`. Tracks EVERY connected reader independently (up to 15 readers so
/// an always-present YubiKey can never mask pulling a DoD CAC, and card swaps emit Removed
/// followed by Inserted), fails closed on `pcscd` errors, and joins cleanly on `stop()`.
pub fn start_card_watcher<F>(on_event: F) -> Result<CardWatcherHandle>
where
    F: Fn(CardWatchEvent) + Send + 'static,
{
    let initial_ctx = PcscContext::open()?;
    let stop = Arc::new(AtomicBool::new(false));
    let stop_c = Arc::clone(&stop);
    let cancel_state: Arc<Mutex<Option<(SCardCancelFn, SCardContextHandle)>>> =
        Arc::new(Mutex::new(None));
    let cancel_c = Arc::clone(&cancel_state);

    let jh = std::thread::Builder::new()
        .name("sentinel-card-watcher".to_string())
        .spawn(move || {
            let mut ctx = initial_ctx;
            let pnp_name = CString::new(r"\\?PnP?\Notification").expect("static pnp name");
            let mut pnp_supported = true;

            let mut tracked: HashMap<String, ReaderPresence> = HashMap::new();
            for r in ctx
                .list_readers_status()
                .into_iter()
                .take(MAX_WATCHED_READERS)
            {
                tracked.insert(
                    r.name.clone(),
                    ReaderPresence {
                        present: r.card_present,
                        event_count: 0,
                        atr: r.atr.unwrap_or_default().into_bytes(),
                    },
                );
            }

            while !stop_c.load(Ordering::SeqCst) {
                if let Ok(mut cg) = cancel_c.lock() {
                    *cg = ctx.lib.cancel.map(|f| (f, ctx.handle));
                }

                let raw_names: Vec<String> = ctx
                    .reader_names()
                    .into_iter()
                    .take(MAX_WATCHED_READERS)
                    .collect();
                let mut cnames: Vec<CString> = Vec::with_capacity(raw_names.len() + 1);
                if pnp_supported {
                    cnames.push(pnp_name.clone());
                }
                let mut display_names: Vec<String> = Vec::with_capacity(raw_names.len());
                for r in &raw_names {
                    if let Ok(cn) = CString::new(r.as_str()) {
                        cnames.push(cn);
                        display_names.push(sanitize_terminal(r));
                    }
                }
                let reader_offset = usize::from(pnp_supported);

                if cnames.is_empty() {
                    // PnP unsupported and no readers connected: fail closed on previously present
                    // readers and wait cleanly before re-scanning.
                    reconcile_reader_states(&mut tracked, &HashMap::new(), &on_event);
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                }

                let mut states: Vec<SCardReaderState> = cnames
                    .iter()
                    .map(|cn| SCardReaderState {
                        sz_reader: cn.as_ptr(),
                        pv_user_data: std::ptr::null_mut(),
                        dw_current_state: SCARD_STATE_UNAWARE,
                        dw_event_state: 0,
                        cb_atr: 0,
                        rgb_atr: [0u8; MAX_ATR_SIZE],
                    })
                    .collect();

                // Prime baseline states immediately (0ms timeout).
                let prime_rc = unsafe {
                    (ctx.lib.get_status_change)(
                        ctx.handle,
                        0,
                        states.as_mut_ptr(),
                        states.len() as SCardDword,
                    )
                };
                if stop_c.load(Ordering::SeqCst) {
                    break;
                }

                if prime_rc != SCARD_S_SUCCESS {
                    // Only tolerate timeout during prime when watching ONLY the PnP pseudo-reader.
                    if (prime_rc as u32) == SCARD_E_TIMEOUT_U32 && display_names.is_empty() {
                        // Fail closed for any reader that vanished while unplugging the last USB reader.
                        reconcile_reader_states(&mut tracked, &HashMap::new(), &on_event);
                    } else {
                        // Fail closed on pcscd error / no readers available before reconnecting.
                        reconcile_reader_states(&mut tracked, &HashMap::new(), &on_event);
                        std::thread::sleep(Duration::from_millis(500));
                        if let Ok(new_ctx) = PcscContext::open() {
                            if let Ok(mut cg) = cancel_c.lock() {
                                *cg = None;
                            }
                            ctx = new_ctx;
                        }
                        continue;
                    }
                } else {
                    if pnp_supported && (states[0].dw_event_state & SCARD_STATE_UNKNOWN) != 0 {
                        pnp_supported = false;
                        std::thread::sleep(Duration::from_millis(150));
                        continue;
                    }
                    let snapshot =
                        snapshot_watched_states(&display_names, &states[reader_offset..]);
                    reconcile_reader_states(&mut tracked, &snapshot, &on_event);
                }

                for st in &mut states {
                    st.dw_current_state = st.dw_event_state & !SCARD_STATE_CHANGED;
                }

                // Block in pcscd waiting for card or USB reader events (1s wake interval).
                while !stop_c.load(Ordering::SeqCst) {
                    let rc = unsafe {
                        (ctx.lib.get_status_change)(
                            ctx.handle,
                            1000,
                            states.as_mut_ptr(),
                            states.len() as SCardDword,
                        )
                    };
                    if stop_c.load(Ordering::SeqCst) || (rc as u32) == SCARD_E_CANCELLED_U32 {
                        break;
                    }
                    if (rc as u32) == SCARD_E_TIMEOUT_U32 {
                        if !pnp_supported {
                            // Periodically re-enumerate reader list when PnP is unavailable.
                            break;
                        }
                        continue;
                    }
                    if rc != SCARD_S_SUCCESS {
                        reconcile_reader_states(&mut tracked, &HashMap::new(), &on_event);
                        std::thread::sleep(Duration::from_millis(500));
                        if let Ok(new_ctx) = PcscContext::open() {
                            if let Ok(mut cg) = cancel_c.lock() {
                                *cg = None;
                            }
                            ctx = new_ctx;
                        }
                        break;
                    }

                    if pnp_supported && (states[0].dw_event_state & SCARD_STATE_UNKNOWN) != 0 {
                        pnp_supported = false;
                        std::thread::sleep(Duration::from_millis(150));
                        break;
                    }

                    if pnp_supported && (states[0].dw_event_state & SCARD_STATE_CHANGED) != 0 {
                        // Reader list changed (plugged/unplugged USB reader): debounce & rebuild.
                        std::thread::sleep(Duration::from_millis(75));
                        break;
                    }

                    let snapshot =
                        snapshot_watched_states(&display_names, &states[reader_offset..]);
                    reconcile_reader_states(&mut tracked, &snapshot, &on_event);

                    for st in &mut states {
                        st.dw_current_state = st.dw_event_state & !SCARD_STATE_CHANGED;
                    }
                }
            }

            if let Ok(mut cg) = cancel_c.lock() {
                *cg = None;
            }
        })?;

    Ok(CardWatcherHandle {
        stop,
        cancel_state,
        join_handle: Mutex::new(Some(jh)),
    })
}

fn snapshot_watched_states(
    display_names: &[String],
    states: &[SCardReaderState],
) -> HashMap<String, ReaderPresence> {
    let mut map = HashMap::with_capacity(display_names.len());
    for (idx, st) in states.iter().enumerate() {
        if let Some(name) = display_names.get(idx) {
            let present = (st.dw_event_state & SCARD_STATE_PRESENT) != 0;
            let event_count = ((st.dw_event_state >> 16) & 0xFFFF) as u16;
            let atr_len = (st.cb_atr as usize).min(MAX_ATR_SIZE);
            let atr = if present && atr_len > 0 {
                st.rgb_atr[..atr_len].to_vec()
            } else {
                Vec::new()
            };
            map.insert(
                name.clone(),
                ReaderPresence {
                    present,
                    event_count,
                    atr,
                },
            );
        }
    }
    map
}

/// Reconcile per-reader card presence maps. Fires `Removed` whenever ANY previously-present
/// reader transitions to empty, vanishes (USB unplug), or swaps to a different card (ATR or
/// PC/SC event counter delta), even when another reader (such as a YubiKey) stays inserted.
fn reconcile_reader_states<F>(
    tracked: &mut HashMap<String, ReaderPresence>,
    current: &HashMap<String, ReaderPresence>,
    on_event: &F,
) where
    F: Fn(CardWatchEvent),
{
    let mut removed_readers = Vec::new();
    let mut inserted_readers = Vec::new();

    // 1. Readers that vanished completely (USB reader unplugged) while holding a card.
    for (name, prev) in tracked.iter() {
        if prev.present && !current.contains_key(name) {
            removed_readers.push(name.clone());
        }
    }

    // 2. Present/absent transitions and card-swap deltas on existing or newly plugged readers.
    for (name, now) in current {
        match tracked.get(name) {
            Some(prev) => match (prev.present, now.present) {
                (true, false) => removed_readers.push(name.clone()),
                (false, true) => inserted_readers.push(name.clone()),
                (true, true) => {
                    let atr_changed =
                        !prev.atr.is_empty() && !now.atr.is_empty() && prev.atr != now.atr;
                    let counter_changed = prev.event_count != 0
                        && now.event_count != 0
                        && prev.event_count != now.event_count;
                    if atr_changed || counter_changed {
                        removed_readers.push(name.clone());
                        inserted_readers.push(name.clone());
                    }
                }
                (false, false) => {}
            },
            None => {
                if now.present {
                    inserted_readers.push(name.clone());
                }
            }
        }
    }

    *tracked = current.clone();

    for r in removed_readers {
        on_event(CardWatchEvent::Removed { reader: r });
    }
    for r in inserted_readers {
        on_event(CardWatchEvent::Inserted { reader: r });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::PrivateTempDir;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn encode_fascn_bcd(digits32: &str) -> [u8; 25] {
        assert_eq!(digits32.len(), 32);
        let d: Vec<u8> = digits32.bytes().map(|b| b - b'0').collect();
        let mut syms: Vec<u8> = Vec::with_capacity(40);
        syms.push(0x0B); // SS
        syms.extend_from_slice(&d[0..4]);
        syms.push(0x0D); // FS (index 5)
        syms.extend_from_slice(&d[4..8]);
        syms.push(0x0D); // FS (index 10)
        syms.extend_from_slice(&d[8..14]);
        syms.push(0x0D); // FS (index 17)
        syms.push(d[14]);
        syms.push(0x0D); // FS (index 19)
        syms.push(d[15]);
        syms.push(0x0D); // FS (index 21)
        syms.extend_from_slice(&d[16..32]);
        syms.push(0x0F); // ES (index 38)
        let lrc = syms.iter().fold(0u8, |acc, &x| acc ^ x) & 0x0F;
        syms.push(lrc);
        assert_eq!(syms.len(), 40);

        let mut out = [0u8; 25];
        let mut bit_idx = 0usize;
        for sym in syms {
            let mut ones = 0u32;
            for b in 0..4 {
                let bit = (sym >> b) & 1;
                ones += bit as u32;
                if bit == 1 {
                    out[bit_idx / 8] |= 1 << (7 - (bit_idx % 8));
                }
                bit_idx += 1;
            }
            let parity = if ones % 2 == 0 { 1 } else { 0 };
            if parity == 1 {
                out[bit_idx / 8] |= 1 << (7 - (bit_idx % 8));
            }
            bit_idx += 1;
        }
        out
    }

    #[test]
    fn parses_chuid_with_multibyte_tags_and_validates_fascn_lrc() {
        let fascn = encode_fascn_bcd("97001234567890111234567890197005");
        let guid = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE,
            0xFF, 0x00,
        ];
        let mut inner = Vec::new();
        // Multi-byte proprietary tag 0xDF 0x01 BEFORE standard tags must be skipped cleanly.
        inner.extend_from_slice(&[0xDF, 0x01, 0x02, 0xAB, 0xCD]);
        // Tag 0xEE MUST NOT be mistaken for GUID.
        inner.extend_from_slice(&[0xEE, 0x02, 0x01, 0x00]);
        inner.push(0x30);
        inner.push(25);
        inner.extend_from_slice(&fascn);
        inner.push(0x34);
        inner.push(16);
        inner.extend_from_slice(&guid);
        inner.push(0x35);
        inner.push(8);
        inner.extend_from_slice(b"20291231");

        let mut tlv = vec![0x53, inner.len() as u8];
        tlv.extend_from_slice(&inner);

        let info = parse_chuid_tlv(&tlv);
        assert_eq!(
            info.guid.as_deref(),
            Some("11223344-5566-7788-99aa-bbccddeeff00")
        );
        assert_eq!(info.expiration_yyyymmdd.as_deref(), Some("20291231"));
        let decoded = info.fascn.expect("FASC-N should decode");
        assert_eq!(decoded.agency_code, "9700");
        assert_eq!(decoded.person_identifier, "1234567890");
        assert_eq!(decoded.poa_code, '5');
        assert_eq!(decoded.poa_category, "Contractor");

        // Corrupting LRC symbol (flipping two bits so parity stays odd but LRC mismatches) must fail.
        let mut bad_fascn = fascn;
        bad_fascn[24] ^= 0b0001_1000;
        assert!(decode_fascn_bcd(&bad_fascn).is_none());
    }

    #[test]
    fn apdu_t0_and_6c_helpers_preserve_case3_payloads() {
        // Case 3 CAC ACA AID has NO Le; 6C XX must APPEND sw2 rather than corrupting final 0x00!
        let cac_aid = [
            0x00, 0xA4, 0x04, 0x00, 0x07, 0xA0, 0x00, 0x00, 0x00, 0x79, 0x01, 0x00,
        ];
        let retry = build_6c_retry_apdu(&cac_aid, false, 0x1A);
        assert_eq!(retry.len(), cac_aid.len() + 1);
        assert_eq!(&retry[..cac_aid.len()], &cac_aid);
        assert_eq!(*retry.last().unwrap(), 0x1A);

        // Case 4 on T=0 strips trailing Le on initial send.
        let piv_select = [
            0x00, 0xA4, 0x04, 0x00, 0x09, 0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00,
            0x00,
        ];
        let (t0_apdu, t0_has_le) = prepare_initial_apdu(&piv_select, true, true);
        assert_eq!(t0_apdu.len(), piv_select.len() - 1);
        assert!(!t0_has_le);
    }

    #[test]
    fn parses_discovery_object_global_vs_piv_app_pin() {
        let global_disc = [0x7E, 0x05, 0x5F, 0x2F, 0x02, 0x60, 0x20];
        assert_eq!(
            parse_discovery_pin_policy(&global_disc),
            Some(AppletProfile::PivGlobalPin)
        );

        let piv_disc = [0x7E, 0x05, 0x5F, 0x2F, 0x02, 0x40, 0x10];
        assert_eq!(
            parse_discovery_pin_policy(&piv_disc),
            Some(AppletProfile::PivApplicationPin)
        );
    }

    #[test]
    fn extract_upn_rejects_crafted_overflow_without_panicking() {
        let malicious = [0xA0, 0x81, 0xFF, 0x0C, 0x05, b'a', b'@', b'b'];
        assert_eq!(extract_upn_from_other_name(&malicious), None);

        let upn = b"1234567890197005@mil";
        let mut valid = vec![0xA0, (2 + upn.len()) as u8, 0x0C, upn.len() as u8];
        valid.extend_from_slice(upn);
        let extracted = extract_upn_from_other_name(&valid).unwrap();
        assert_eq!(extracted, "1234567890197005@mil");

        let parsed = parse_dod_upn(&extracted);
        assert_eq!(parsed.edipi, "1234567890");
        assert_eq!(parsed.agency_code, "9700");
        assert_eq!(parsed.poa_code, '5');
        assert_eq!(parsed.poa_category, "Contractor");
    }

    #[test]
    fn piv_container_rejects_gzip_decompression_bomb() {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        enc.write_all(&vec![b'A'; MAX_DECOMPRESSED_CERT_BYTES + 1024])
            .unwrap();
        let gz = enc.finish().unwrap();

        let mut inner = vec![0x70, 0x82, (gz.len() >> 8) as u8, (gz.len() & 0xFF) as u8];
        inner.extend_from_slice(&gz);
        inner.extend_from_slice(&[0x71, 0x01, 0x01]);

        let mut container = vec![
            0x53,
            0x82,
            (inner.len() >> 8) as u8,
            (inner.len() & 0xFF) as u8,
        ];
        container.extend_from_slice(&inner);

        let err = extract_cert_der_from_piv_container(&container).unwrap_err();
        assert!(matches!(err, SentinelError::Security(_)));
    }

    #[test]
    fn export_card_certificates_bounds_names_and_refuses_clobber_without_force() {
        let tmp = PrivateTempDir::new("sentinel-export-test").unwrap();
        let cert = CardCertificate {
            slot: "9A".to_string(),
            container_tag: "0x5FC105".to_string(),
            label: "PIV Authentication".to_string(),
            subject: "CN=test".to_string(),
            issuer: "CN=ca".to_string(),
            issuer_cn: "ca".to_string(),
            holder_name: "!!!".to_string(),
            edipi: None,
            upn: None,
            serial_hex: "01".to_string(),
            not_before_utc: "2025-01-01T00:00:00Z".to_string(),
            not_after_utc: "2029-01-01T00:00:00Z".to_string(),
            is_valid_now: true,
            ocsp_urls: Vec::new(),
            ca_issuers_urls: Vec::new(),
            raw_der: vec![0x30, 0x82, 0x00, 0x04, 0x01, 0x02, 0x03, 0x04],
        };

        let first =
            export_card_certificates(std::slice::from_ref(&cert), tmp.path(), true, false).unwrap();
        assert_eq!(first.len(), 1);
        assert!(first[0].contains("card_9A_"));

        // Second export without overwrite must fail closed.
        let dup = export_card_certificates(std::slice::from_ref(&cert), tmp.path(), true, false);
        assert!(matches!(dup, Err(SentinelError::Security(_))));

        // With overwrite=true it succeeds.
        assert!(export_card_certificates(&[cert], tmp.path(), true, true).is_ok());
    }

    #[test]
    fn formats_dod_common_names_accurately() {
        assert_eq!(
            format_dod_cn("DOE.JOHN.R.CTR.1234567890"),
            ("John R Doe".to_string(), Some("1234567890".to_string()))
        );
        assert_eq!(
            format_dod_cn("WILLIAMS.JAMES.T.JR.CIV.9876543210"),
            (
                "James T Williams Jr".to_string(),
                Some("9876543210".to_string())
            )
        );
    }

    #[test]
    fn multi_reader_selection_prefers_cac_over_empty_or_non_cac() {
        let readers = vec![
            ReaderSummary {
                index: 0,
                name: "Yubico YubiKey OTP+FIDO+CCID".to_string(),
                raw_name: "Yubico YubiKey OTP+FIDO+CCID".to_string(),
                card_present: true,
                atr: Some("3bf81300008131fe15597562696b6579".to_string()),
                is_known_cac_or_piv_atr: false,
            },
            ReaderSummary {
                index: 1,
                name: "Identiv SCR3310 Smart Card Reader".to_string(),
                raw_name: "Identiv SCR3310 Smart Card Reader".to_string(),
                card_present: true,
                atr: Some("3b7d96000080318065b07549170f83009000".to_string()),
                is_known_cac_or_piv_atr: true,
            },
        ];
        let picked = select_reader(&readers, None).unwrap();
        assert_eq!(picked.index, 1);

        let explicit = select_reader(&readers, Some("yubikey")).unwrap();
        assert_eq!(explicit.index, 0);
    }

    #[test]
    fn card_watcher_reconciler_catches_multireader_yubikey_cac_pull_and_card_swap() {
        let mut tracked = HashMap::new();
        tracked.insert(
            "Yubico YubiKey".to_string(),
            ReaderPresence {
                present: true,
                event_count: 1,
                atr: vec![0x3B, 0xF8],
            },
        );
        tracked.insert(
            "SCR3310 CAC Reader".to_string(),
            ReaderPresence {
                present: true,
                event_count: 2,
                atr: vec![0x3B, 0xDB],
            },
        );

        let mut after_pull = tracked.clone();
        after_pull.get_mut("SCR3310 CAC Reader").unwrap().present = false;
        after_pull
            .get_mut("SCR3310 CAC Reader")
            .unwrap()
            .atr
            .clear();
        let events = Mutex::new(Vec::new());
        reconcile_reader_states(&mut tracked, &after_pull, &|ev| {
            events.lock().unwrap().push(ev);
        });
        assert_eq!(
            *events.lock().unwrap(),
            vec![CardWatchEvent::Removed {
                reader: "SCR3310 CAC Reader".to_string()
            }]
        );

        let mut swapped = tracked.clone();
        swapped.get_mut("Yubico YubiKey").unwrap().atr = vec![0x3B, 0x99];
        swapped.get_mut("Yubico YubiKey").unwrap().event_count = 3;
        events.lock().unwrap().clear();
        reconcile_reader_states(&mut tracked, &swapped, &|ev| {
            events.lock().unwrap().push(ev);
        });
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                CardWatchEvent::Removed {
                    reader: "Yubico YubiKey".to_string()
                },
                CardWatchEvent::Inserted {
                    reader: "Yubico YubiKey".to_string()
                }
            ]
        );
    }

    #[test]
    fn parse_dod_upn_handles_multibyte_utf8_at_offset_10_without_panicking() {
        // Multibyte UTF-8 right across byte index 10 previously panicked on `&prefix[..10]`.
        let u1 = parse_dod_upn("123456789é@mil");
        assert!(u1.edipi.is_empty());
        let u2 = parse_dod_upn("é1234567890@mil");
        assert!(u2.edipi.is_empty());
        let u3 = parse_dod_upn("1234567890é@mil");
        assert_eq!(u3.edipi, "1234567890");
        let u4 = parse_dod_upn("123456789012345é@mil");
        assert_eq!(u4.edipi, "1234567890");
    }
}
