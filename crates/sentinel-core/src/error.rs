//! Typed errors for `sentinel-core`.

use std::fmt;
use std::io;

/// Core error type returned across `sentinel-core` operations.
#[derive(Debug)]
pub enum SentinelError {
    /// Underlying filesystem or OS I/O error.
    Io(io::Error),
    /// Invalid input, configuration, or policy violation.
    InvalidInput(String),
    /// Security boundary or integrity check failure (symlink, permissions, secret leak, tamper).
    Security(String),
    /// Kernel FIPS mode is enabled but the OS FIPS crypto provider (`libcrypto.so.3`) is unavailable.
    FipsUnavailable(String),
    /// Audit log verification or durability failure.
    Audit(String),
}

impl fmt::Display for SentinelError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::InvalidInput(msg) => write!(f, "invalid input: {msg}"),
            Self::Security(msg) => write!(f, "security check failed: {msg}"),
            Self::FipsUnavailable(msg) => write!(f, "FIPS crypto provider unavailable: {msg}"),
            Self::Audit(msg) => write!(f, "audit error: {msg}"),
        }
    }
}

impl std::error::Error for SentinelError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(err) => Some(err),
            _ => None,
        }
    }
}

impl From<io::Error> for SentinelError {
    fn from(err: io::Error) -> Self {
        Self::Io(err)
    }
}

/// Convenience result alias for `sentinel-core`.
pub type Result<T> = std::result::Result<T, SentinelError>;
