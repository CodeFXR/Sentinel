//! Sentinel Core Library (`sentinel-core`).
//!
//! Shared headless engine for DoD CAC and federal PIV authentication, trust
//! management, diagnostics, card/PIN management, SSH/remote-sudo integration,
//! SSSD/PAM orchestration, and hash-chained security auditing on Linux servers
//! and workstations.
//!
//! Architectural boundary: this crate must never depend on any GUI toolkit
//! (Slint, GTK, Qt, X11, Wayland, WebKit) or desktop-only daemon so headless
//! Linux servers can run `sentinel-core` with a minimal libc-only footprint.

pub mod agent;
pub mod audit;
pub mod card;
pub mod desktop;
pub mod doctor;
pub mod error;
pub mod fips;
pub mod host;
pub mod platform;
pub mod security;
pub mod ssh;
pub mod trust;

/// Semantic version of the `sentinel-core` crate.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
