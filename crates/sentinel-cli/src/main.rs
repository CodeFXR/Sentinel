//! Headless `sentinel` CLI binary (packaged in `sentinel-core`).
//!
//! Zero GUI dependencies. Designed for both headless Linux servers (RHEL 9/10,
//! Rocky/Alma 9, Ubuntu 22.04/24.04, Debian 12+) and workstations.

use sentinel_core::VERSION;
use sentinel_core::audit::{AuditSink, AuditVerifyReport};
use sentinel_core::platform::{PathLayout, PlatformInfo, detect_platform};
use serde::Serialize;
use std::process::ExitCode;

#[derive(Debug, Serialize)]
struct StatusReport {
    version: String,
    platform: PlatformInfo,
    paths: PathLayout,
    pki_bundle_present: bool,
    audit_valid: bool,
    audit_records: u64,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() || args.iter().any(|a| a == "-h" || a == "--help") {
        print_help();
        return ExitCode::SUCCESS;
    }

    if args.iter().any(|a| a == "-V" || a == "--version") {
        println!("sentinel {VERSION}");
        return ExitCode::SUCCESS;
    }

    let json_output = args.iter().any(|a| a == "--json");
    let positional: Vec<&str> = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();

    match positional.as_slice() {
        ["status"] => cmd_status(json_output),
        ["audit", "status"] | ["audit", "verify"] => cmd_audit_verify(json_output),
        ["doctor" | "trust" | "card" | "ssh" | "host" | "desktop", ..] => {
            let sub = positional[0];
            if json_output {
                let msg = serde_json::json!({
                    "ok": false,
                    "command": sub,
                    "status": "not_implemented_in_phase0",
                    "message": format!("subcommand '{sub}' is scheduled for Phase 1-3")
                });
                println!("{msg}");
            } else {
                eprintln!(
                    "sentinel: subcommand '{sub}' is reserved in the CLI contract and scheduled for Phase 1-3."
                );
            }
            ExitCode::from(2)
        }
        _ => {
            eprintln!("sentinel: unrecognized command. Run 'sentinel --help' for usage.");
            ExitCode::from(2)
        }
    }
}

fn cmd_status(json_output: bool) -> ExitCode {
    let platform = detect_platform();
    let paths = PathLayout::resolve_default();
    let pki_bundle_present = paths.pki_dir.join("dod").join("roots").is_dir();

    let sink = AuditSink::new(paths.audit_log.clone());
    let (audit_valid, audit_records) = match sink.verify_chain() {
        Ok(rep) => (rep.valid, rep.record_count),
        Err(_) => (false, 0),
    };

    let report = StatusReport {
        version: VERSION.to_string(),
        platform,
        paths,
        pki_bundle_present,
        audit_valid,
        audit_records,
    };

    if json_output {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("sentinel: serialization error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("Sentinel v{}", report.version);
        println!("  OS:               {}", report.platform.pretty_name);
        println!("  Family:           {:?}", report.platform.family);
        println!("  Support Tier:     {:?}", report.platform.support_tier);
        println!(
            "  Kernel FIPS Mode: {}",
            if report.platform.fips_enabled {
                "ENABLED"
            } else {
                "disabled"
            }
        );
        println!("  SSSD Local Mode:  {:?}", report.platform.sssd_local_mode);
        println!(
            "  PKI Directory:    {} ({})",
            report.paths.pki_dir.display(),
            if report.pki_bundle_present {
                "present"
            } else {
                "missing"
            }
        );
        println!(
            "  Audit Log:        {} ({}, {} record(s))",
            report.paths.audit_log.display(),
            if report.audit_valid {
                "valid"
            } else {
                "INVALID"
            },
            report.audit_records
        );
    }

    if report.audit_valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_audit_verify(json_output: bool) -> ExitCode {
    let paths = PathLayout::resolve_default();
    let sink = AuditSink::new(paths.audit_log);
    let report: AuditVerifyReport = match sink.verify_chain() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("sentinel: audit verification failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    if json_output {
        match serde_json::to_string_pretty(&report) {
            Ok(s) => println!("{s}"),
            Err(e) => {
                eprintln!("sentinel: serialization error: {e}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        println!("Audit Path:    {}", report.path);
        println!(
            "Status:        {}",
            if report.valid { "VALID" } else { "FAILED" }
        );
        println!(
            "Records:       {} (last seq: {})",
            report.record_count, report.last_seq
        );
        println!("Head Hash:     {}", report.head_hash);
        if report.rotated_backup_present {
            println!("Rotated (.1):  {} record(s)", report.rotated_backup_records);
        }
        for err in &report.errors {
            eprintln!("  ERROR: {err}");
        }
    }

    if report.valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn print_help() {
    println!(
        "Sentinel {VERSION} (AGPL-3.0) - DoD CAC/PIV Enterprise Tooling for Linux\n\
         \n\
         USAGE:\n\
           sentinel <COMMAND> [OPTIONS]\n\
         \n\
         COMMANDS:\n\
           status            Show detected platform, FIPS posture, FHS paths, and audit health\n\
           audit status      Show security audit log status and verify hash chain\n\
           audit verify      Verify hash-chained security audit integrity\n\
         \n\
         RESERVED COMMANDS (Phase 1-3):\n\
           doctor            Hardware, pcscd, Polkit, OpenSC CVE, and SSSD p11_child diagnostics\n\
           trust             DoD PKI root-anchored trust store install, import (.p7b), and verify\n\
           card              Multi-reader PKCS#11 inspection, cert export, and safe PIN change\n\
           ssh               Workstation PKCS#11 SSH and server sss_ssh_authorizedkeys / remote sudo\n\
           host              AD/IdM/local SSSD and PAM smart card logon with lockout-proof rollback\n\
           desktop           Workstation browser, Horizon Client, and lock-on-removal integration\n\
         \n\
         OPTIONS:\n\
           --json            Emit machine-readable JSON output\n\
           -V, --version     Print version\n\
           -h, --help        Print help"
    );
}
