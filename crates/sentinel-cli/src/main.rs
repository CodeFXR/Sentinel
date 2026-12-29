//! Headless `sentinel` CLI binary (packaged in `sentinel-core`).
//!
//! Zero GUI dependencies. Designed for headless Linux servers (RHEL 9/10,
//! Rocky/Alma 9, Ubuntu 22.04/24.04, Debian 12+) and workstations.

use sentinel_core::VERSION;
use sentinel_core::audit::{AuditSink, AuditVerifyReport};
use sentinel_core::card::{
    change_card_pin, export_card_certificates, inspect_card, list_readers, query_pin_status,
    read_pin_from_tty,
};
use sentinel_core::doctor::{CheckStatus, run_doctor};
use sentinel_core::platform::{PathLayout, PlatformInfo, detect_platform};
use sentinel_core::security::constant_time_eq;
use sentinel_core::ssh::{
    SshKeyMode, disable_remote_sudo, enable_remote_sudo, export_ssh_public_keys, init_ssh_client,
    init_ssh_server,
};
use sentinel_core::trust::{
    import_pkcs7_bundle, inspect_pki_bundle, install_system_trust, rollback_system_trust,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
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

#[derive(Debug, Default)]
struct ParsedArgs {
    flags: HashSet<String>,
    values: HashMap<String, String>,
    positionals: Vec<String>,
}

impl ParsedArgs {
    fn has(&self, flag: &str) -> bool {
        self.flags.contains(flag)
    }

    fn val(&self, flag: &str) -> Option<&str> {
        self.values.get(flag).map(String::as_str)
    }
}

/// Strictly parse arguments for a subcommand against its allowed boolean and value flags.
/// Rejects unknown flags, missing flag values, dash-prefixed values mistaken for flags,
/// and excessive positional arguments.
fn parse_args(
    tokens: &[String],
    bool_flags: &[&str],
    value_flags: &[&str],
    max_positionals: usize,
) -> std::result::Result<ParsedArgs, String> {
    let mut parsed = ParsedArgs::default();
    let mut idx = 0usize;
    let mut after_double_dash = false;

    while idx < tokens.len() {
        let tok = &tokens[idx];
        if !after_double_dash && tok == "--" {
            after_double_dash = true;
            idx += 1;
            continue;
        }
        if !after_double_dash && tok.starts_with('-') {
            if let Some((flag_name, inline_val)) = tok.split_once('=') {
                if value_flags.contains(&flag_name) {
                    if inline_val.is_empty() {
                        return Err(format!("flag '{flag_name}' requires a non-empty value"));
                    }
                    parsed
                        .values
                        .insert(flag_name.to_string(), inline_val.to_string());
                    idx += 1;
                    continue;
                }
                return Err(format!("unknown or invalid option '{tok}'"));
            }

            if bool_flags.contains(&tok.as_str()) {
                parsed.flags.insert(tok.clone());
                idx += 1;
                continue;
            }
            if value_flags.contains(&tok.as_str()) {
                let Some(next) = tokens.get(idx + 1) else {
                    return Err(format!("flag '{tok}' requires a value"));
                };
                if next.starts_with('-') {
                    return Err(format!(
                        "flag '{tok}' requires a value (got option '{next}'; use '{tok}=<val>' or '--' if intentional)"
                    ));
                }
                parsed.values.insert(tok.clone(), next.clone());
                idx += 2;
                continue;
            }
            return Err(format!(
                "unknown or unsupported option '{tok}' for this command"
            ));
        }

        parsed.positionals.push(tok.clone());
        idx += 1;
    }

    if parsed.positionals.len() > max_positionals {
        return Err(format!(
            "unexpected extra argument '{}'",
            parsed.positionals[max_positionals]
        ));
    }

    Ok(parsed)
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }

    // Detect `--json` anywhere on the command line so even usage errors honor JSON output.
    let json_output = raw_args.iter().any(|a| a == "--json");

    // Extract top-level command even if global options (`--json`, `--pki-dir`, `--audit-path`) precede it.
    let mut cmd_idx: Option<usize> = None;
    let mut i = 0usize;
    while i < raw_args.len() {
        let a = &raw_args[i];
        if matches!(a.as_str(), "-h" | "--help") && cmd_idx.is_none() {
            print_help();
            return ExitCode::SUCCESS;
        }
        if matches!(a.as_str(), "-V" | "--version") && cmd_idx.is_none() {
            if json_output {
                return print_json(&serde_json::json!({ "version": VERSION }));
            }
            println!("sentinel {VERSION}");
            return ExitCode::SUCCESS;
        }
        if a == "--json" {
            i += 1;
            continue;
        }
        if a == "--pki-dir" || a == "--audit-path" {
            i += 2;
            continue;
        }
        if a.starts_with("--pki-dir=") || a.starts_with("--audit-path=") {
            i += 1;
            continue;
        }
        if !a.starts_with('-') {
            cmd_idx = Some(i);
            break;
        }
        return print_usage_error(json_output, &format!("unknown global option '{a}'"));
    }

    let Some(ci) = cmd_idx else {
        print_help();
        return ExitCode::SUCCESS;
    };

    let cmd = raw_args[ci].clone();
    // Preserve any global flags placed before `cmd` together with args after `cmd`.
    let mut rest = Vec::with_capacity(raw_args.len() - 1);
    rest.extend_from_slice(&raw_args[..ci]);
    rest.extend_from_slice(&raw_args[ci + 1..]);

    match cmd.as_str() {
        "status" => cmd_status(&rest, json_output),
        "doctor" => cmd_doctor(&rest, json_output),
        "audit" => cmd_audit(&rest, json_output),
        "trust" => cmd_trust(&rest, json_output),
        "card" => cmd_card(&rest, json_output),
        "ssh" => cmd_ssh(&rest, json_output),
        "host" | "desktop" => {
            if json_output {
                println!(
                    "{}",
                    serde_json::json!({
                        "ok": false,
                        "command": cmd,
                        "status": "scheduled_phase_2_3",
                        "message": format!("subcommand '{cmd}' is scheduled for Phase 2-3")
                    })
                );
            } else {
                eprintln!("sentinel: subcommand '{cmd}' is scheduled for Phase 2-3.");
            }
            ExitCode::from(2)
        }
        other => print_usage_error(
            json_output,
            &format!("unknown command '{other}'. Run 'sentinel --help' for usage."),
        ),
    }
}

fn resolve_paths(parsed: &ParsedArgs) -> PathLayout {
    let mut paths = PathLayout::resolve_default();
    if let Some(pki) = parsed.val("--pki-dir") {
        paths.pki_dir = PathBuf::from(pki);
    }
    if let Some(audit) = parsed.val("--audit-path") {
        paths.audit_log = PathBuf::from(audit);
    }
    paths
}

fn print_json<T: Serialize>(value: &T) -> ExitCode {
    match serde_json::to_string_pretty(value) {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sentinel: JSON serialization failed: {e}");
            ExitCode::FAILURE
        }
    }
}

fn print_error(json_output: bool, err: &dyn std::fmt::Display) -> ExitCode {
    if json_output {
        println!(
            "{}",
            serde_json::json!({ "ok": false, "error": err.to_string() })
        );
    } else {
        eprintln!("sentinel: error: {err}");
    }
    ExitCode::FAILURE
}

fn print_usage_error(json_output: bool, msg: &str) -> ExitCode {
    if json_output {
        println!("{}", serde_json::json!({ "ok": false, "error": msg }));
    } else {
        eprintln!("sentinel: {msg}");
    }
    ExitCode::from(2)
}

fn cmd_status(args: &[String], json_output: bool) -> ExitCode {
    let parsed = match parse_args(args, &["--json"], &["--pki-dir", "--audit-path"], 0) {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };
    let platform = detect_platform();
    let paths = resolve_paths(&parsed);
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
        let rc = print_json(&report);
        return if report.audit_valid {
            rc
        } else {
            ExitCode::FAILURE
        };
    }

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

    if report.audit_valid {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_doctor(args: &[String], json_output: bool) -> ExitCode {
    let parsed = match parse_args(args, &["--json"], &["--pki-dir", "--audit-path"], 0) {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };
    let paths = resolve_paths(&parsed);
    let report = run_doctor(&paths);

    if json_output {
        let _ = print_json(&report);
        return if report.healthy {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    println!(
        "Sentinel Doctor ({}) - pass: {}, warn: {}, fail: {}, info: {}",
        report.platform.pretty_name,
        report.pass_count,
        report.warn_count,
        report.fail_count,
        report.info_count
    );
    println!("{}", "-".repeat(72));
    for c in &report.checks {
        let tag = match c.status {
            CheckStatus::Pass => "[PASS]",
            CheckStatus::Warn => "[WARN]",
            CheckStatus::Fail => "[FAIL]",
            CheckStatus::Info => "[INFO]",
        };
        println!("{tag} {:22} {}", c.id, c.summary);
        if let Some(rem) = &c.remediation {
            println!("       -> {rem}");
        }
    }

    if report.healthy {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_audit(args: &[String], json_output: bool) -> ExitCode {
    let parsed = match parse_args(args, &["--json"], &["--pki-dir", "--audit-path"], 1) {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };
    let sub = parsed
        .positionals
        .first()
        .map(String::as_str)
        .unwrap_or("verify");
    if !matches!(sub, "status" | "verify") {
        return print_usage_error(json_output, "audit: expected 'status' or 'verify'");
    }
    let paths = resolve_paths(&parsed);
    let sink = AuditSink::new(paths.audit_log);
    let report: AuditVerifyReport = match sink.verify_chain() {
        Ok(r) => r,
        Err(e) => return print_error(json_output, &e),
    };

    if json_output {
        let _ = print_json(&report);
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

fn extract_subcommand(args: &[String]) -> Option<(String, Vec<String>)> {
    let mut i = 0usize;
    while i < args.len() {
        let a = &args[i];
        if a == "--" {
            break;
        }
        if a.starts_with('-') {
            if matches!(
                a.as_str(),
                "--pki-dir"
                    | "--audit-path"
                    | "--profile"
                    | "--reader"
                    | "--format"
                    | "--mode"
                    | "--host"
                    | "--user"
                    | "--pkcs11-lib"
            ) {
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        let sub = a.clone();
        let mut rest = Vec::with_capacity(args.len() - 1);
        rest.extend_from_slice(&args[..i]);
        rest.extend_from_slice(&args[i + 1..]);
        return Some((sub, rest));
    }
    None
}

fn cmd_trust(args: &[String], json_output: bool) -> ExitCode {
    let Some((sub, rest)) = extract_subcommand(args) else {
        return print_usage_error(
            json_output,
            "trust: expected 'status', 'verify', 'install', 'rollback', or 'import'",
        );
    };

    let parsed = match sub.as_str() {
        "status" | "verify" => parse_args(
            &rest,
            &["--json"],
            &["--pki-dir", "--audit-path", "--profile"],
            0,
        ),
        "install" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--sssd-ca-db"],
            &["--pki-dir", "--audit-path", "--profile"],
            0,
        ),
        "rollback" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        "import" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &["--pki-dir", "--audit-path", "--profile"],
            1,
        ),
        other => {
            return print_usage_error(json_output, &format!("trust: unknown action '{other}'"));
        }
    };
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };

    let dry_run = parsed.has("--dry-run") || parsed.has("--plan");
    let paths = resolve_paths(&parsed);
    let profile = parsed.val("--profile").unwrap_or("dod");
    if profile.is_empty()
        || !profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        || profile.starts_with('-')
    {
        return print_usage_error(
            json_output,
            &format!(
                "invalid PKI profile name '{profile}' (must start with alphanumeric and contain only [A-Za-z0-9_-])"
            ),
        );
    }
    let profile_dir = paths.pki_dir.join(profile);
    let platform = detect_platform();
    let audit = AuditSink::new(paths.audit_log.clone());

    match sub.as_str() {
        "status" | "verify" => {
            let (rep, _, _) =
                match inspect_pki_bundle(&profile_dir, &platform, &paths.sssd_ca_db, 180) {
                    Ok(v) => v,
                    Err(e) => return print_error(json_output, &e),
                };
            if json_output {
                let _ = print_json(&rep);
            } else {
                println!(
                    "DoD PKI Profile '{}' (bundle {}):",
                    rep.profile, rep.bundle_version
                );
                println!(
                    "  Valid Roots:         {}/{}",
                    rep.valid_roots, rep.total_roots
                );
                println!(
                    "  Valid Intermediates: {}/{}",
                    rep.valid_intermediates, rep.total_intermediates
                );
                println!(
                    "  OS System Trust:     {}",
                    if rep.system_trust_installed {
                        "INSTALLED"
                    } else {
                        "NOT INSTALLED"
                    }
                );
                println!(
                    "  SSSD CA DB:          {}",
                    if rep.sssd_ca_db_installed {
                        "INSTALLED"
                    } else {
                        "NOT INSTALLED"
                    }
                );
                if !rep.expiring_soon.is_empty() {
                    println!("  Expiring <= 180d:    {}", rep.expiring_soon.len());
                    for c in &rep.expiring_soon {
                        println!("    - {} ({})", c.filename, c.not_after_utc);
                    }
                }
                if !rep.expired.is_empty() {
                    println!("  Expired:             {}", rep.expired.len());
                }
                for rej in &rep.rejected {
                    eprintln!("  REJECTED: {rej}");
                }
            }
            if rep.valid_roots > 0 && rep.rejected.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        "install" => {
            let sssd_db = if parsed.has("--sssd-ca-db") {
                Some(paths.sssd_ca_db.as_path())
            } else {
                None
            };
            match install_system_trust(&profile_dir, &platform, sssd_db, &audit, dry_run) {
                Ok(res) => {
                    if json_output {
                        print_json(&res)
                    } else {
                        println!("{}", res.message);
                        for w in &res.warnings {
                            eprintln!("  WARNING: {w}");
                        }
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => print_error(json_output, &e),
            }
        }
        "rollback" => match rollback_system_trust(&platform, &audit, dry_run) {
            Ok(res) => {
                if json_output {
                    print_json(&res)
                } else {
                    println!("{}", res.message);
                    ExitCode::SUCCESS
                }
            }
            Err(e) => print_error(json_output, &e),
        },
        "import" => {
            let Some(bundle_arg) = parsed.positionals.first() else {
                return print_usage_error(
                    json_output,
                    "trust import: missing path to .p7b or .pem bundle",
                );
            };
            match import_pkcs7_bundle(
                Path::new(bundle_arg),
                &profile_dir,
                profile,
                &audit,
                dry_run,
            ) {
                Ok(res) => {
                    if json_output {
                        print_json(&res)
                    } else {
                        println!("{}", res.message);
                        for w in &res.warnings {
                            eprintln!("  WARNING: {w}");
                        }
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => print_error(json_output, &e),
            }
        }
        _ => ExitCode::from(2),
    }
}

fn cmd_card(args: &[String], json_output: bool) -> ExitCode {
    let Some((sub, rest)) = extract_subcommand(args) else {
        return print_usage_error(
            json_output,
            "card: expected 'readers', 'info', 'export', 'pin-status', or 'pin-change'",
        );
    };

    let parsed = match sub.as_str() {
        "readers" => parse_args(&rest, &["--json"], &["--pki-dir", "--audit-path"], 0),
        "info" | "pin-status" => parse_args(
            &rest,
            &["--json"],
            &["--pki-dir", "--audit-path", "--reader"],
            0,
        ),
        "export" => parse_args(
            &rest,
            &["--json", "--force"],
            &["--pki-dir", "--audit-path", "--reader", "--format"],
            1,
        ),
        "pin-change" => parse_args(
            &rest,
            &["--json", "--confirm-two-retries"],
            &["--pki-dir", "--audit-path", "--reader"],
            0,
        ),
        other => {
            return print_usage_error(json_output, &format!("card: unknown action '{other}'"));
        }
    };
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };

    let reader = parsed.val("--reader");
    let paths = resolve_paths(&parsed);
    let audit = AuditSink::new(paths.audit_log);

    match sub.as_str() {
        "readers" => match list_readers() {
            Ok(readers) => {
                if json_output {
                    print_json(&readers)
                } else if readers.is_empty() {
                    println!("No smart card readers detected.");
                    ExitCode::SUCCESS
                } else {
                    for r in &readers {
                        println!(
                            "[{}] {} | card={} | atr={}",
                            r.index,
                            r.name,
                            if r.card_present { "YES" } else { "NO" },
                            r.atr.as_deref().unwrap_or("-")
                        );
                    }
                    ExitCode::SUCCESS
                }
            }
            Err(e) => print_error(json_output, &e),
        },
        "info" => match inspect_card(reader) {
            Ok(info) => {
                if json_output {
                    print_json(&info)
                } else {
                    println!(
                        "Selected Reader: {}",
                        info.selected_reader.as_deref().unwrap_or("None")
                    );
                    println!(
                        "Card Present:    {}",
                        if info.card_present { "YES" } else { "NO" }
                    );
                    if let Some(app) = info.applet {
                        println!("Applet Profile:  {app:?}");
                    }
                    if let Some(ch) = &info.chuid {
                        if let Some(g) = &ch.guid {
                            println!("CHUID GUID:      {g}");
                        }
                        if let Some(f) = &ch.fascn {
                            println!(
                                "FASC-N:          EDIPI={} Agency={} POA={} ({})",
                                f.person_identifier, f.agency_code, f.poa_code, f.poa_category
                            );
                        }
                    }
                    if let Some(ps) = &info.pin_status {
                        println!(
                            "PIN Status:      {} (ref {})",
                            ps.message, ps.pin_reference_hex
                        );
                    }
                    println!(
                        "Certificates:    {} (retired on-card: {})",
                        info.certificates.len(),
                        info.retired_key_count
                    );
                    for c in &info.certificates {
                        println!(
                            "  - [{}] {} | Holder: {} | EDIPI: {} | Issuer: {} | Expires: {}",
                            c.slot,
                            c.label,
                            c.holder_name,
                            c.edipi.as_deref().unwrap_or("-"),
                            c.issuer_cn,
                            c.not_after_utc
                        );
                        if let Some(upn) = &c.upn {
                            println!(
                                "      UPN: {} (Agency={}, POA={})",
                                upn.raw_upn, upn.agency_code, upn.poa_category
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
            }
            Err(e) => print_error(json_output, &e),
        },
        "export" => {
            let out_dir = parsed
                .positionals
                .first()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("."));
            let der_fmt = match parsed
                .val("--format")
                .unwrap_or("pem")
                .to_ascii_lowercase()
                .as_str()
            {
                "pem" => false,
                "der" => true,
                bad => {
                    return print_usage_error(
                        json_output,
                        &format!("card export: invalid --format '{bad}' (expected 'pem' or 'der')"),
                    );
                }
            };
            let overwrite = parsed.has("--force");
            let info = match inspect_card(reader) {
                Ok(i) => i,
                Err(e) => return print_error(json_output, &e),
            };
            if !info.card_present || info.certificates.is_empty() {
                return print_error(json_output, &"no smart card certificates found to export");
            }
            match export_card_certificates(&info.certificates, &out_dir, der_fmt, overwrite) {
                Ok(files) => {
                    if json_output {
                        print_json(&serde_json::json!({ "ok": true, "exported": files }))
                    } else {
                        for f in &files {
                            println!("Exported: {f}");
                        }
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => print_error(json_output, &e),
            }
        }
        "pin-status" => match query_pin_status(reader) {
            Ok(ps) => {
                if json_output {
                    let _ = print_json(&ps);
                } else {
                    println!(
                        "Reader: {} | Applet: {:?} (ref {}) | {}",
                        ps.reader, ps.applet, ps.pin_reference_hex, ps.message
                    );
                }
                if ps.locked {
                    ExitCode::from(2)
                } else {
                    ExitCode::SUCCESS
                }
            }
            Err(e) => print_error(json_output, &e),
        },
        "pin-change" => {
            let confirm_two = parsed.has("--confirm-two-retries");
            let old_pin = match read_pin_from_tty("Enter current smart card PIN: ") {
                Ok(p) => p,
                Err(e) => return print_error(json_output, &e),
            };
            let new_pin = match read_pin_from_tty("Enter new smart card PIN (6-8 digits): ") {
                Ok(p) => p,
                Err(e) => return print_error(json_output, &e),
            };
            let confirm_pin = match read_pin_from_tty("Confirm new smart card PIN: ") {
                Ok(p) => p,
                Err(e) => return print_error(json_output, &e),
            };
            if !constant_time_eq(new_pin.expose_bytes(), confirm_pin.expose_bytes()) {
                return print_error(json_output, &"confirmation PIN does not match");
            }
            drop(confirm_pin);
            match change_card_pin(&old_pin, &new_pin, reader, confirm_two, &audit) {
                Ok(res) => {
                    if json_output {
                        let _ = print_json(&res);
                    } else {
                        println!("{}", res.message);
                    }
                    if res.ok {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(e) => print_error(json_output, &e),
            }
        }
        _ => ExitCode::from(2),
    }
}

fn cmd_ssh(args: &[String], json_output: bool) -> ExitCode {
    let Some((sub, rest)) = extract_subcommand(args) else {
        return print_usage_error(
            json_output,
            "ssh: expected 'export-key', 'init-client', 'init-server', 'enable-remote-sudo', or 'disable-remote-sudo'",
        );
    };

    let parsed = match sub.as_str() {
        "export-key" => parse_args(
            &rest,
            &["--json"],
            &["--pki-dir", "--audit-path", "--pkcs11-lib"],
            0,
        ),
        "init-client" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--remote-sudo"],
            &[
                "--pki-dir",
                "--audit-path",
                "--host",
                "--user",
                "--pkcs11-lib",
            ],
            0,
        ),
        "init-server" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--disable-passwords"],
            &["--pki-dir", "--audit-path", "--mode"],
            0,
        ),
        "enable-remote-sudo" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &["--pki-dir", "--audit-path", "--mode"],
            0,
        ),
        "disable-remote-sudo" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        other => {
            return print_usage_error(json_output, &format!("ssh: unknown action '{other}'"));
        }
    };
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };

    let dry_run = parsed.has("--dry-run") || parsed.has("--plan");
    let paths = resolve_paths(&parsed);
    let audit = AuditSink::new(paths.audit_log);
    let mode = match parsed.val("--mode").unwrap_or("sssd") {
        "sssd" => SshKeyMode::Sssd,
        "local-keys" => SshKeyMode::LocalKeys,
        bad => {
            return print_usage_error(
                json_output,
                &format!("ssh: invalid --mode '{bad}' (expected 'sssd' or 'local-keys')"),
            );
        }
    };

    match sub.as_str() {
        "export-key" => {
            let pkcs11 = parsed.val("--pkcs11-lib");
            match export_ssh_public_keys(pkcs11) {
                Ok(res) => {
                    if json_output {
                        print_json(&res)
                    } else {
                        for k in &res.public_keys {
                            println!("{k}");
                        }
                        ExitCode::SUCCESS
                    }
                }
                Err(e) => print_error(json_output, &e),
            }
        }
        "init-client" => {
            let Some(host) = parsed.val("--host") else {
                return print_usage_error(
                    json_output,
                    "ssh init-client: --host <hostname> is required",
                );
            };
            let user = parsed.val("--user");
            let pkcs11 = parsed.val("--pkcs11-lib");
            let remote_sudo = parsed.has("--remote-sudo");
            let ssh_dir = std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(".ssh"))
                .unwrap_or_else(|| PathBuf::from(".ssh"));

            match init_ssh_client(host, user, pkcs11, remote_sudo, &ssh_dir, &audit, dry_run) {
                Ok(res) => print_ssh_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "init-server" => {
            let disable_pw = parsed.has("--disable-passwords");
            match init_ssh_server(mode, disable_pw, &paths.sshd_dropin, &audit, dry_run, true) {
                Ok(res) => print_ssh_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "enable-remote-sudo" => {
            let pam_sudo = Path::new("/etc/pam.d/sudo");
            match enable_remote_sudo(mode, &paths.sudoers_dropin, pam_sudo, &audit, dry_run, true) {
                Ok(res) => print_ssh_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "disable-remote-sudo" => {
            let pam_sudo = Path::new("/etc/pam.d/sudo");
            match disable_remote_sudo(&paths.sudoers_dropin, pam_sudo, &audit, dry_run) {
                Ok(res) => print_ssh_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        _ => ExitCode::from(2),
    }
}

fn print_ssh_result(res: &sentinel_core::ssh::SshActionResult, json_output: bool) -> ExitCode {
    if json_output {
        print_json(res)
    } else {
        println!("{}", res.message);
        for w in &res.warnings {
            eprintln!("  WARNING: {w}");
        }
        for s in &res.next_steps {
            println!("  NEXT: {s}");
        }
        ExitCode::SUCCESS
    }
}

fn print_help() {
    println!(
        "Sentinel {VERSION} (AGPL-3.0) - DoD CAC/PIV Enterprise Tooling for Linux\n\
         \n\
         USAGE:\n\
           sentinel <COMMAND> [SUBCOMMAND] [OPTIONS]\n\
         \n\
         PHASE 1 COMMANDS (ACTIVE):\n\
           status                     Show platform, FIPS posture, FHS paths, and audit status\n\
           doctor                     Audit pcscd, Polkit, OpenSC CVEs, PKI, SSH, SSSD, and audit log\n\
           audit status|verify        Verify Dread Ledger hash-chained security audit integrity\n\
           trust status|verify        Inspect DoD PKI bundle validity and upcoming CA expirations\n\
           trust install              Install DoD Root CAs into OS trust store (--sssd-ca-db, --dry-run)\n\
           trust rollback             Remove Sentinel-owned OS trust anchors and refresh trust store\n\
           trust import <bundle>      Import a DISA .p7b or .pem bundle (--profile <name>, --dry-run)\n\
           card readers               List all connected PC/SC readers (no YubiKey shadowing)\n\
           card info                  Inspect CHUID/GUID/FASC-N, PIN retries, and PIV + retired certs\n\
           card export [dir]          Export card certificates (--format pem|der, --force)\n\
           card pin-status            Non-destructively query smart card PIN retry counter\n\
           card pin-change            Interactively change smart card PIN via page-isolated PinBuffer\n\
           ssh export-key             Export OpenSSH public keys from inserted CAC via PKCS#11\n\
           ssh init-client            Write host-scoped ~/.ssh/config.d CAC config (--host, --remote-sudo)\n\
           ssh init-server            Write sshd -t/-T validated /etc/ssh/sshd_config.d/05-sentinel-cac.conf\n\
           ssh enable-remote-sudo     Configure visudo-checked sudoers + hardened pam_ssh_agent_auth\n\
           ssh disable-remote-sudo    Symmetrically revert Sentinel remote sudo drop-in and PAM block\n\
         \n\
         SCHEDULED COMMANDS (Phase 2-3):\n\
           host                       AD/IdM/local SSSD and PAM smart card logon with auto-rollback\n\
           desktop                    Browser, Omnissa Horizon Client, and lock-on-removal setup\n\
         \n\
         GLOBAL OPTIONS:\n\
           --json                     Emit machine-readable JSON output\n\
           --dry-run / --plan         Preview mutations without writing files\n\
           -V, --version              Print version\n\
           -h, --help                 Print help"
    );
}
