//! FIPS 140-3 aware SHA-256 hashing engine.
//!
//! When Linux kernel FIPS mode (`/proc/sys/crypto/fips_enabled == 1`) is active,
//! digests are routed through the OS-validated OpenSSL 3 library (`libcrypto.so.3`)
//! via dynamic `dlopen` (`EVP_Digest` + `EVP_sha256`). If FIPS mode is enabled and
//! `libcrypto.so.3` cannot be loaded, Sentinel fails closed instead of silently
//! falling back to an unvalidated pure-Rust implementation.

use crate::error::{Result, SentinelError};
use crate::platform::is_fips_enabled;
use libloading::{Library, Symbol};
use sha2::{Digest, Sha256};
use std::ffi::{c_int, c_void};

const LIBCRYPTO_CANDIDATES: &[&str] = &[
    "/usr/lib64/libcrypto.so.3",
    "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
    "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
    "/lib64/libcrypto.so.3",
    "/lib/x86_64-linux-gnu/libcrypto.so.3",
    "libcrypto.so.3",
];

type EvpSha256Fn = unsafe extern "C" fn() -> *const c_void;
type EvpDigestFn = unsafe extern "C" fn(
    data: *const c_void,
    count: usize,
    md: *mut u8,
    size: *mut u32,
    md_type: *const c_void,
    impl_engine: *mut c_void,
) -> c_int;

/// Compute a 32-byte SHA-256 digest honoring the host's FIPS mode.
pub fn sha256_bytes(data: &[u8]) -> Result<[u8; 32]> {
    sha256_bytes_with_mode(data, is_fips_enabled())
}

/// Compute a lowercase 64-character hexadecimal SHA-256 digest honoring host FIPS mode.
pub fn sha256_hex(data: &[u8]) -> Result<String> {
    let digest = sha256_bytes(data)?;
    Ok(encode_hex_lower(&digest))
}

/// Compute SHA-256 with an explicit FIPS mode flag (for deterministic testing).
pub fn sha256_bytes_with_mode(data: &[u8], fips_required: bool) -> Result<[u8; 32]> {
    if fips_required {
        sha256_openssl_evp(data)
    } else {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let out: [u8; 32] = hasher.finalize().into();
        Ok(out)
    }
}

/// Compute SHA-256 directly through the OS OpenSSL 3 `libcrypto.so.3` EVP API.
pub fn sha256_openssl_evp(data: &[u8]) -> Result<[u8; 32]> {
    let mut last_err = String::from("no libcrypto.so.3 candidate found");
    for candidate in LIBCRYPTO_CANDIDATES {
        // SAFETY: Loading the system OpenSSL 3 shared library and calling standard
        // `EVP_sha256` and `EVP_Digest` C ABI entry points with valid buffers.
        let lib = match unsafe { Library::new(candidate) } {
            Ok(l) => l,
            Err(e) => {
                last_err = format!("{candidate}: {e}");
                continue;
            }
        };

        let evp_sha256: Symbol<'_, EvpSha256Fn> = match unsafe { lib.get(b"EVP_sha256\0") } {
            Ok(sym) => sym,
            Err(e) => {
                last_err = format!("{candidate} missing EVP_sha256: {e}");
                continue;
            }
        };
        let evp_digest: Symbol<'_, EvpDigestFn> = match unsafe { lib.get(b"EVP_Digest\0") } {
            Ok(sym) => sym,
            Err(e) => {
                last_err = format!("{candidate} missing EVP_Digest: {e}");
                continue;
            }
        };

        let md_type = unsafe { evp_sha256() };
        if md_type.is_null() {
            return Err(SentinelError::FipsUnavailable(
                "EVP_sha256 returned null".to_string(),
            ));
        }

        let mut out = [0u8; 32];
        let mut out_len: u32 = 0;
        let rc = unsafe {
            evp_digest(
                data.as_ptr().cast::<c_void>(),
                data.len(),
                out.as_mut_ptr(),
                &mut out_len,
                md_type,
                std::ptr::null_mut(),
            )
        };
        if rc != 1 || out_len != 32 {
            return Err(SentinelError::FipsUnavailable(format!(
                "OpenSSL EVP_Digest failed (rc={rc}, len={out_len})"
            )));
        }
        return Ok(out);
    }

    Err(SentinelError::FipsUnavailable(format!(
        "kernel FIPS mode is active, but OS libcrypto.so.3 could not be loaded: {last_err}"
    )))
}

/// Encode raw bytes into lowercase hexadecimal ASCII.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const NIST_ABC_SHA256: &str =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn non_fips_sha256_matches_nist_vector() {
        let digest = sha256_bytes_with_mode(b"abc", false).unwrap();
        assert_eq!(encode_hex_lower(&digest), NIST_ABC_SHA256);
    }

    #[test]
    fn openssl_evp_sha256_matches_nist_vector_when_present() {
        let has_libcrypto = LIBCRYPTO_CANDIDATES
            .iter()
            .any(|p| p.starts_with('/') && std::path::Path::new(p).is_file());
        if has_libcrypto {
            let digest = sha256_bytes_with_mode(b"abc", true).unwrap();
            assert_eq!(encode_hex_lower(&digest), NIST_ABC_SHA256);
        }
    }
}
