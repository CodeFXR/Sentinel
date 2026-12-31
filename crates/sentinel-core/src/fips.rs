//! FIPS 140-3 aware SHA-256 hashing engine.
//!
//! When Linux kernel FIPS mode (`/proc/sys/crypto/fips_enabled == 1`) is active,
//! digests are routed through a process-cached OS OpenSSL 3 library (`libcrypto.so.3`)
//! validated via `validate_trusted_system_library`, verifying that the OpenSSL 3 FIPS
//! provider is actually active (`EVP_default_properties_is_fips_enabled` /
//! `OSSL_PROVIDER_available(..., "fips")`). If FIPS mode is active and a validated
//! FIPS-enabled OpenSSL 3 library cannot be loaded, Sentinel fails closed.

use crate::error::{Result, SentinelError};
use crate::platform::is_fips_enabled_checked;
use crate::security::validate_trusted_system_library;
use libloading::Library;
use sha2::{Digest, Sha256, Sha384, Sha512};
use std::ffi::{CStr, c_char, c_int, c_void};
use std::sync::OnceLock;

const LIBCRYPTO_CANDIDATES: &[&str] = &[
    "/usr/lib64/libcrypto.so.3",
    "/usr/lib/x86_64-linux-gnu/libcrypto.so.3",
    "/usr/lib/aarch64-linux-gnu/libcrypto.so.3",
    "/usr/lib/powerpc64le-linux-gnu/libcrypto.so.3",
    "/usr/lib/s390x-linux-gnu/libcrypto.so.3",
    "/lib64/libcrypto.so.3",
    "/lib/x86_64-linux-gnu/libcrypto.so.3",
];

type EvpMdFetchFn = unsafe extern "C" fn(
    libctx: *mut c_void,
    algorithm: *const c_char,
    properties: *const c_char,
) -> *mut c_void;
type EvpMdFreeFn = unsafe extern "C" fn(md: *mut c_void);
type EvpDigestFn = unsafe extern "C" fn(
    data: *const c_void,
    count: usize,
    md: *mut u8,
    size: *mut u32,
    md_type: *const c_void,
    impl_engine: *mut c_void,
) -> c_int;
type EvpDefaultFipsFn = unsafe extern "C" fn(libctx: *mut c_void) -> c_int;

struct CachedOpenSslEvp {
    // Kept resident for process lifetime to avoid OpenSSL 3 `dlclose` teardown hazards.
    _lib: Library,
    evp_md_fetch: EvpMdFetchFn,
    evp_md_free: EvpMdFreeFn,
    evp_digest: EvpDigestFn,
    evp_default_fips: Option<EvpDefaultFipsFn>,
}

// SAFETY: OpenSSL 3 EVP functions resolved from resident `libcrypto.so.3` are thread-safe.
unsafe impl Send for CachedOpenSslEvp {}
unsafe impl Sync for CachedOpenSslEvp {}

static CACHED_OPENSSL: OnceLock<std::result::Result<CachedOpenSslEvp, String>> = OnceLock::new();

fn load_cached_openssl() -> Result<&'static CachedOpenSslEvp> {
    let cached = CACHED_OPENSSL.get_or_init(|| {
        let mut last_err = String::from("no trusted root-owned libcrypto.so.3 found");
        for candidate in LIBCRYPTO_CANDIDATES {
            let validated = match validate_trusted_system_library(candidate) {
                Ok(p) => p,
                Err(e) => {
                    last_err = format!("{candidate}: {e}");
                    continue;
                }
            };
            // SAFETY: Loading root-owned canonical system OpenSSL 3 shared library once.
            let lib = match unsafe { Library::new(&validated) } {
                Ok(l) => l,
                Err(e) => {
                    last_err = format!("{validated}: {e}");
                    continue;
                }
            };

            let evp_md_fetch = match unsafe { lib.get::<EvpMdFetchFn>(b"EVP_MD_fetch\0") } {
                Ok(sym) => *sym,
                Err(e) => {
                    last_err = format!("{validated} missing EVP_MD_fetch: {e}");
                    continue;
                }
            };
            let evp_md_free = match unsafe { lib.get::<EvpMdFreeFn>(b"EVP_MD_free\0") } {
                Ok(sym) => *sym,
                Err(e) => {
                    last_err = format!("{validated} missing EVP_MD_free: {e}");
                    continue;
                }
            };
            let evp_digest = match unsafe { lib.get::<EvpDigestFn>(b"EVP_Digest\0") } {
                Ok(sym) => *sym,
                Err(e) => {
                    last_err = format!("{validated} missing EVP_Digest: {e}");
                    continue;
                }
            };
            let evp_default_fips = unsafe {
                lib.get::<EvpDefaultFipsFn>(b"EVP_default_properties_is_fips_enabled\0")
                    .ok()
                    .map(|s| *s)
            };

            return Ok(CachedOpenSslEvp {
                _lib: lib,
                evp_md_fetch,
                evp_md_free,
                evp_digest,
                evp_default_fips,
            });
        }
        Err(last_err)
    });

    match cached {
        Ok(handle) => Ok(handle),
        Err(msg) => Err(SentinelError::FipsUnavailable(format!(
            "OS libcrypto.so.3 unavailable: {msg}"
        ))),
    }
}

/// Return true if OpenSSL 3 default FIPS properties are active AND `EVP_MD_fetch(..., "fips=yes")`
/// actually resolves a FIPS-validated SHA2-256 implementation.
pub fn is_openssl_fips_digest_active() -> bool {
    let Ok(evp) = load_cached_openssl() else {
        return false;
    };
    let default_fips_on = evp
        .evp_default_fips
        .map(|f| unsafe { f(std::ptr::null_mut()) == 1 })
        .unwrap_or(false);
    if !default_fips_on {
        return false;
    }
    let md = unsafe {
        (evp.evp_md_fetch)(
            std::ptr::null_mut(),
            c"SHA2-256".as_ptr(),
            c"fips=yes".as_ptr(),
        )
    };
    if md.is_null() {
        return false;
    }
    unsafe {
        (evp.evp_md_free)(md);
    }
    true
}

/// Compute a 32-byte SHA-256 digest honoring the host's FIPS mode (failing closed if the
/// kernel FIPS marker is unreadable).
pub fn sha256_bytes(data: &[u8]) -> Result<[u8; 32]> {
    sha256_bytes_with_mode(data, is_fips_enabled_checked()?)
}

/// Compute a 48-byte SHA-384 digest honoring the host's FIPS mode (routes through OpenSSL 3
/// `EVP_MD_fetch("SHA2-384", "fips=yes")` when kernel FIPS mode is active).
pub fn sha384_bytes(data: &[u8]) -> Result<[u8; 48]> {
    if is_fips_enabled_checked()? {
        let mut out = [0u8; 48];
        evp_digest_checked(data, c"SHA2-384", &mut out, true)?;
        Ok(out)
    } else {
        let mut hasher = Sha384::new();
        hasher.update(data);
        Ok(hasher.finalize().into())
    }
}

/// Compute a 64-byte SHA-512 digest honoring the host's FIPS mode (routes through OpenSSL 3
/// `EVP_MD_fetch("SHA2-512", "fips=yes")` when kernel FIPS mode is active).
pub fn sha512_bytes(data: &[u8]) -> Result<[u8; 64]> {
    if is_fips_enabled_checked()? {
        let mut out = [0u8; 64];
        evp_digest_checked(data, c"SHA2-512", &mut out, true)?;
        Ok(out)
    } else {
        let mut hasher = Sha512::new();
        hasher.update(data);
        Ok(hasher.finalize().into())
    }
}

/// Compute a lowercase 64-character hexadecimal SHA-256 digest honoring host FIPS mode.
pub fn sha256_hex(data: &[u8]) -> Result<String> {
    let digest = sha256_bytes(data)?;
    Ok(encode_hex_lower(&digest))
}

/// Compute SHA-256 with an explicit FIPS mode flag (for deterministic testing).
pub fn sha256_bytes_with_mode(data: &[u8], fips_required: bool) -> Result<[u8; 32]> {
    if fips_required {
        let mut out = [0u8; 32];
        evp_digest_checked(data, c"SHA2-256", &mut out, true)?;
        Ok(out)
    } else {
        let mut hasher = Sha256::new();
        hasher.update(data);
        let out: [u8; 32] = hasher.finalize().into();
        Ok(out)
    }
}

/// Compute SHA-256 directly through the OS OpenSSL 3 `libcrypto.so.3` EVP API.
/// When kernel FIPS mode is active, fails closed unless `EVP_MD_fetch(..., "fips=yes")` succeeds.
pub fn sha256_openssl_evp(data: &[u8]) -> Result<[u8; 32]> {
    let mut out = [0u8; 32];
    evp_digest_checked(data, c"SHA2-256", &mut out, is_fips_enabled_checked()?)?;
    Ok(out)
}

fn evp_digest_checked(
    data: &[u8],
    algorithm: &CStr,
    out: &mut [u8],
    require_fips_provider: bool,
) -> Result<()> {
    let evp = load_cached_openssl()?;

    if require_fips_provider {
        let default_fips_on = evp
            .evp_default_fips
            .map(|f| unsafe { f(std::ptr::null_mut()) == 1 })
            .unwrap_or(false);
        if !default_fips_on {
            return Err(SentinelError::FipsUnavailable(
                "kernel FIPS mode is active, but OpenSSL 3 default FIPS properties are not enabled (check OPENSSL_CONF / crypto-policies)"
                    .to_string(),
            ));
        }
    }

    let props = if require_fips_provider {
        c"fips=yes".as_ptr()
    } else {
        std::ptr::null()
    };
    let md_type = unsafe { (evp.evp_md_fetch)(std::ptr::null_mut(), algorithm.as_ptr(), props) };
    if md_type.is_null() {
        return Err(SentinelError::FipsUnavailable(format!(
            "OpenSSL EVP_MD_fetch({}, fips={require_fips_provider}) returned null; validated FIPS digest provider unavailable",
            algorithm.to_string_lossy()
        )));
    }

    struct MdGuard {
        free_fn: EvpMdFreeFn,
        md: *mut c_void,
    }
    impl Drop for MdGuard {
        fn drop(&mut self) {
            // SAFETY: Non-null `EVP_MD*` returned by `EVP_MD_fetch`.
            unsafe {
                (self.free_fn)(self.md);
            }
        }
    }
    let _md_guard = MdGuard {
        free_fn: evp.evp_md_free,
        md: md_type,
    };

    let mut out_len: u32 = 0;
    let rc = unsafe {
        (evp.evp_digest)(
            data.as_ptr().cast::<c_void>(),
            data.len(),
            out.as_mut_ptr(),
            &mut out_len,
            md_type.cast_const(),
            std::ptr::null_mut(),
        )
    };
    if rc != 1 || out_len as usize != out.len() {
        return Err(SentinelError::FipsUnavailable(format!(
            "OpenSSL EVP_Digest failed (rc={rc}, len={out_len}, expected={})",
            out.len()
        )));
    }
    Ok(())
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
    const NIST_ABC_SHA384: &str = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
    const NIST_ABC_SHA512: &str = "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f";

    #[test]
    fn non_fips_sha256_matches_nist_vector() {
        let digest = sha256_bytes_with_mode(b"abc", false).unwrap();
        assert_eq!(encode_hex_lower(&digest), NIST_ABC_SHA256);
    }

    #[test]
    fn openssl_evp_digests_match_nist_vectors_when_root_owned_present() {
        let has_trusted_libcrypto = LIBCRYPTO_CANDIDATES
            .iter()
            .any(|p| validate_trusted_system_library(p).is_ok());
        if has_trusted_libcrypto {
            let mut d256 = [0u8; 32];
            evp_digest_checked(b"abc", c"SHA2-256", &mut d256, false).unwrap();
            assert_eq!(encode_hex_lower(&d256), NIST_ABC_SHA256);

            let mut d384 = [0u8; 48];
            evp_digest_checked(b"abc", c"SHA2-384", &mut d384, false).unwrap();
            assert_eq!(encode_hex_lower(&d384), NIST_ABC_SHA384);

            let mut d512 = [0u8; 64];
            evp_digest_checked(b"abc", c"SHA2-512", &mut d512, false).unwrap();
            assert_eq!(encode_hex_lower(&d512), NIST_ABC_SHA512);
        }
    }

    #[test]
    fn fips_marker_unreadable_fails_closed_and_fips_mode_requires_default_properties() {
        use crate::platform::is_fips_enabled_from_path_checked;
        use crate::security::PrivateTempDir;
        use std::os::unix::fs::PermissionsExt;

        let tmp = PrivateTempDir::new("sentinel-fips-marker-test").unwrap();
        let missing = tmp.path().join("missing_fips");
        assert!(!is_fips_enabled_from_path_checked(&missing).unwrap());

        let malformed = tmp.path().join("bad_fips");
        std::fs::write(&malformed, "maybe\n").unwrap();
        assert!(is_fips_enabled_from_path_checked(&malformed).is_err());

        let unreadable = tmp.path().join("unreadable_fips");
        std::fs::write(&unreadable, "1\n").unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        if crate::platform::current_euid() != 0 {
            assert!(is_fips_enabled_from_path_checked(&unreadable).is_err());
        }
        let _ = std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o600));

        // On non-FIPS hosts, forcing `fips_required = true` MUST fail closed via default-properties
        // / `EVP_MD_fetch(..., "fips=yes")` check rather than silently succeeding on non-FIPS EVP.
        if !is_openssl_fips_digest_active() {
            assert!(sha256_bytes_with_mode(b"abc", true).is_err());
        }
    }
}
