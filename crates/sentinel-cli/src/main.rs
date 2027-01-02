//! Headless `sentinel` CLI binary (packaged in `sentinel-core`).
//!
//! Zero GUI dependencies. Designed for headless Linux servers (RHEL 9/10,
//! Rocky/Alma 9, Ubuntu 22.04/24.04, Debian 12+) and workstations.

use sentinel_core::VERSION;
use sentinel_core::agent::{
    AgentActivityEvent, AgentConfig, agent_termination_requested, default_agent_socket_path,
    default_cli_pin_prompt, default_control_socket_path, install_agent_termination_handler,
    send_agent_lock_now, send_agent_set_lock_on_removal, start_agent_control_server,
    start_zero_trust_agent,
};
use sentinel_core::audit::{AuditPhase, AuditSink, AuditVerifyReport};
use sentinel_core::card::{
    CardInfoReport, CardWatchEvent, change_card_pin, export_card_certificates, inspect_card,
    list_readers, query_pin_status, read_pin_from_tty, start_card_watcher,
};
use sentinel_core::desktop::{
    DesktopActionResult, configure_browsers_nss, configure_lock_on_removal,
    configure_omnissa_horizon, inspect_desktop_status, inspect_lock_on_removal,
    install_user_agent_service, lock_current_session, remove_browsers_nss,
    remove_user_agent_service,
};
use sentinel_core::doctor::{CheckStatus, run_doctor};
use sentinel_core::host::{
    HostActionResult, HostAuthMode, HostConfigureOptions, OcspPolicy, OcspPolicyOptions,
    PamEnforcement, configure_host_logon, configure_polkit_pcsc, disable_cockpit_cac,
    enable_cockpit_cac_with_prereqs, rollback_host_logon, rollback_polkit_pcsc,
    set_host_ocsp_policy,
};
use sentinel_core::platform::{PathLayout, PlatformInfo, current_euid, detect_platform};
use sentinel_core::security::constant_time_eq;
use sentinel_core::ssh::{
    RemoteSudoBackend, SshKeyMode, disable_remote_sudo, enable_remote_sudo_with_options,
    export_ssh_public_keys, init_ssh_client_with_agent, init_ssh_server,
};
use sentinel_core::trust::{
    import_pkcs7_bundle, inspect_pki_bundle, install_crl_bundle, install_system_trust,
    rollback_system_trust_with_sssd,
};
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::os::unix::fs::MetadataExt;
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
                    if parsed.values.contains_key(flag_name) {
                        return Err(format!("duplicate option '{flag_name}'"));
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
                        "flag '{tok}' requires a value (got option '{next}'; use '{tok}=<val>' if intentional)"
                    ));
                }
                if parsed.values.contains_key(tok.as_str()) {
                    return Err(format!("duplicate option '{tok}'"));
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

fn wants_help(args: &[String]) -> bool {
    args.iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "-h" || a == "--help")
}

fn main() -> ExitCode {
    let raw_args: Vec<String> = std::env::args().skip(1).collect();
    if raw_args.is_empty() {
        print_help();
        return ExitCode::SUCCESS;
    }

    let json_output = raw_args
        .iter()
        .take_while(|a| a.as_str() != "--")
        .any(|a| a == "--json");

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
            let Some(next) = raw_args.get(i + 1) else {
                return print_usage_error(
                    json_output,
                    &format!("global option '{a}' requires a value"),
                );
            };
            if next.starts_with('-') {
                return print_usage_error(
                    json_output,
                    &format!(
                        "global option '{a}' requires a value (got option '{next}'; use '{a}=<val>' if intentional)"
                    ),
                );
            }
            i += 2;
            continue;
        }
        if a.starts_with("--pki-dir=") || a.starts_with("--audit-path=") {
            if a.ends_with('=') {
                return print_usage_error(
                    json_output,
                    &format!(
                        "global option '{}' requires a non-empty value",
                        a.trim_end_matches('=')
                    ),
                );
            }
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
        return print_usage_error(
            json_output,
            "missing command. Run 'sentinel --help' for usage.",
        );
    };

    let cmd = raw_args[ci].clone();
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
        "host" => cmd_host(&rest, json_output),
        "agent" => cmd_agent(&rest, json_output),
        "desktop" => cmd_desktop(&rest, json_output),
        other => print_usage_error(
            json_output,
            &format!("unknown command '{other}'. Run 'sentinel --help' for usage."),
        ),
    }
}

fn resolve_paths(
    parsed: &ParsedArgs,
) -> std::result::Result<PathLayout, sentinel_core::error::SentinelError> {
    PathLayout::resolve_default().apply_cli_overrides_for_euid(
        current_euid(),
        parsed.val("--pki-dir").map(Path::new),
        parsed.val("--audit-path").map(Path::new),
    )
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
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let parsed = match parse_args(args, &["--json"], &["--pki-dir", "--audit-path"], 0) {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };
    let platform = detect_platform();
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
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
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let parsed = match parse_args(args, &["--json"], &["--pki-dir", "--audit-path"], 0) {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
    let report = run_doctor(&paths);

    if json_output {
        let _ = print_json(&report);
        return if report.healthy {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        };
    }

    let posture = if !report.healthy {
        "FAILING"
    } else if report.degraded {
        "DEGRADED"
    } else {
        "HEALTHY"
    };
    println!(
        "Sentinel Doctor ({}) [{posture}] - pass: {}, warn: {}, fail: {}, info: {}",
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
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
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
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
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
            if report.valid && !report.exists {
                "EMPTY (no audit log present)"
            } else if report.valid {
                "VALID"
            } else {
                "FAILED"
            }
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

fn extract_subcommand(args: &[String]) -> std::result::Result<(String, Vec<String>), String> {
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
                    | "--backend"
                    | "--host"
                    | "--user"
                    | "--pkcs11-lib"
                    | "--output"
                    | "--verify-ca"
                    | "--domain"
                    | "--edipi"
                    | "--ocsp-policy"
                    | "--policy"
                    | "--crl-file"
                    | "--p11-uri"
                    | "--p11-timeout"
                    | "--group"
                    | "--socket"
                    | "--pin-timeout"
                    | "--max-pin-timeout"
                    | "--sudo-timeout"
                    | "--sentinel-bin"
            ) {
                let Some(next) = args.get(i + 1) else {
                    return Err(format!("flag '{a}' requires a value"));
                };
                if next.starts_with('-') {
                    return Err(format!(
                        "flag '{a}' requires a value (got option '{next}'; use '{a}=<val>' if intentional)"
                    ));
                }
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
        return Ok((sub, rest));
    }
    Err("missing subcommand".to_string())
}

fn cmd_trust(args: &[String], json_output: bool) -> ExitCode {
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let (sub, rest) = match extract_subcommand(args) {
        Ok(v) => v,
        Err(e) => {
            let msg = if e == "missing subcommand" {
                "trust: expected 'status', 'verify', 'install', 'rollback', 'import', or 'crl-install'"
                    .to_string()
            } else {
                format!("trust: {e}")
            };
            return print_usage_error(json_output, &msg);
        }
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
        "crl-install" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--allow-unverified"],
            &["--pki-dir", "--audit-path", "--output", "--verify-ca"],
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
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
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
        "rollback" => {
            match rollback_system_trust_with_sssd(
                &platform,
                Some(&paths.sssd_ca_db),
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
        "import" => {
            let Some(explicit_profile) = parsed.val("--profile") else {
                return print_usage_error(
                    json_output,
                    "trust import: --profile <custom-name> is required (cannot overwrite the packaged 'dod' profile)",
                );
            };
            let Some(bundle_arg) = parsed.positionals.first() else {
                return print_usage_error(
                    json_output,
                    "trust import: missing path to .p7b or .pem bundle",
                );
            };
            let import_dir = paths.pki_dir.join(explicit_profile);
            match import_pkcs7_bundle(
                Path::new(bundle_arg),
                &import_dir,
                explicit_profile,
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
        "crl-install" => {
            let Some(src_arg) = parsed.positionals.first() else {
                return print_usage_error(
                    json_output,
                    "trust crl-install: missing path to CRL file or directory",
                );
            };
            if parsed.val("--verify-ca").is_some() && parsed.has("--allow-unverified") {
                return print_usage_error(
                    json_output,
                    "trust crl-install: cannot combine --verify-ca with --allow-unverified",
                );
            }
            let dest = parsed
                .val("--output")
                .map(PathBuf::from)
                .unwrap_or_else(|| paths.sssd_crl_file.clone());
            let verify_ca_buf: Option<PathBuf> = if let Some(ca) = parsed.val("--verify-ca") {
                Some(PathBuf::from(ca))
            } else if parsed.has("--allow-unverified") {
                None
            } else if paths.sssd_ca_db.is_file() {
                Some(paths.sssd_ca_db.clone())
            } else {
                return print_usage_error(
                    json_output,
                    &format!(
                        "trust crl-install: refusing unverified CRL install because {} does not exist (pass --verify-ca <ca.pem> or --allow-unverified)",
                        paths.sssd_ca_db.display()
                    ),
                );
            };
            match install_crl_bundle(
                Path::new(src_arg),
                &dest,
                verify_ca_buf.as_deref(),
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
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let (sub, rest) = match extract_subcommand(args) {
        Ok(v) => v,
        Err(e) => {
            let msg = if e == "missing subcommand" {
                "card: expected 'readers', 'info', 'export', 'pin-status', or 'pin-change'"
                    .to_string()
            } else {
                format!("card: {e}")
            };
            return print_usage_error(json_output, &msg);
        }
    };

    let parsed = match sub.as_str() {
        "readers" => parse_args(&rest, &["--json"], &["--pki-dir", "--audit-path"], 0),
        "info" => parse_args(
            &rest,
            &["--json", "--show-ids"],
            &["--pki-dir", "--audit-path", "--reader"],
            0,
        ),
        "pin-status" => parse_args(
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
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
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
            Ok(mut info) => {
                let show_ids = parsed.has("--show-ids");
                if !show_ids {
                    redact_card_info(&mut info);
                }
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
                    if !show_ids {
                        println!("  (Pass --show-ids to unmask full EDIPI and CHUID GUID)");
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
                    if res.ok {
                        // Scrub any cached old PIN in a running background Zero Trust agent.
                        let _ = send_agent_lock_now(&default_control_socket_path());
                    }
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
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let (sub, rest) = match extract_subcommand(args) {
        Ok(v) => v,
        Err(e) => {
            let msg = if e == "missing subcommand" {
                "ssh: expected 'export-key', 'init-client', 'init-server', 'enable-remote-sudo', or 'disable-remote-sudo'"
                    .to_string()
            } else {
                format!("ssh: {e}")
            };
            return print_usage_error(json_output, &msg);
        }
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
            &[
                "--json",
                "--dry-run",
                "--plan",
                "--remote-sudo",
                "--sentinel-agent",
            ],
            &[
                "--pki-dir",
                "--audit-path",
                "--host",
                "--user",
                "--pkcs11-lib",
                "--socket",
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
            &[
                "--pki-dir",
                "--audit-path",
                "--mode",
                "--backend",
                "--sudo-timeout",
            ],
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
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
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
    let backend = match parsed.val("--backend").unwrap_or("auto") {
        "auto" => RemoteSudoBackend::Auto,
        "pam-ssh-agent-auth" => RemoteSudoBackend::PamSshAgentAuth,
        "pam-rssh" => RemoteSudoBackend::PamRssh,
        bad => {
            return print_usage_error(
                json_output,
                &format!(
                    "ssh: invalid --backend '{bad}' (expected 'auto', 'pam-ssh-agent-auth', or 'pam-rssh')"
                ),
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
            let identity_agent =
                if parsed.has("--sentinel-agent") || parsed.val("--socket").is_some() {
                    Some(
                        parsed
                            .val("--socket")
                            .map(PathBuf::from)
                            .unwrap_or_else(default_agent_socket_path),
                    )
                } else {
                    None
                };
            let ssh_dir = std::env::var_os("HOME")
                .map(|h| PathBuf::from(h).join(".ssh"))
                .unwrap_or_else(|| PathBuf::from(".ssh"));

            match init_ssh_client_with_agent(
                host,
                user,
                pkcs11,
                remote_sudo,
                identity_agent.as_deref(),
                &ssh_dir,
                &audit,
                dry_run,
            ) {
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
            // Default to 0 minutes (DISA STIG V-258084 per-sudo CAC PIN) unless the admin
            // explicitly opts into a nonzero --sudo-timeout window.
            let sudo_timeout_mins = match parsed.val("--sudo-timeout") {
                Some(raw) => match raw.parse::<u32>() {
                    Ok(v) if v <= 60 => Some(v),
                    _ => {
                        return print_usage_error(
                            json_output,
                            "ssh enable-remote-sudo: --sudo-timeout must be an integer between 0 and 60 minutes",
                        );
                    }
                },
                None => Some(0),
            };
            let pam_sudo = Path::new("/etc/pam.d/sudo");
            match enable_remote_sudo_with_options(
                mode,
                backend,
                sudo_timeout_mins,
                &paths.sudoers_dropin,
                pam_sudo,
                &audit,
                dry_run,
                true,
            ) {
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

fn parse_ocsp_policy(val: &str) -> std::result::Result<OcspPolicy, String> {
    match val {
        "strict" => Ok(OcspPolicy::Strict),
        "soft-ocsp" => Ok(OcspPolicy::SoftOcsp),
        "crl-only" => Ok(OcspPolicy::CrlOnly),
        "disabled" => Ok(OcspPolicy::Disabled),
        other => Err(format!(
            "invalid OCSP policy '{other}' (expected 'strict', 'soft-ocsp', 'crl-only', or 'disabled')"
        )),
    }
}

fn cmd_host(args: &[String], json_output: bool) -> ExitCode {
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let (sub, rest) = match extract_subcommand(args) {
        Ok(v) => v,
        Err(e) => {
            let msg = if e == "missing subcommand" {
                "host: expected 'configure', 'rollback', 'ocsp-policy', 'enable-cockpit-cac', 'disable-cockpit-cac', 'polkit-pcsc', or 'polkit-pcsc-rollback'"
                    .to_string()
            } else {
                format!("host: {e}")
            };
            return print_usage_error(json_output, &msg);
        }
    };

    let parsed = match sub.as_str() {
        "configure" => parse_args(
            &rest,
            &[
                "--json",
                "--dry-run",
                "--plan",
                "--require-smartcard",
                "--allow-sddm",
                "--skip-preflight",
                "--accept-lockout-risk",
                "--no-restart",
            ],
            &[
                "--pki-dir",
                "--audit-path",
                "--mode",
                "--domain",
                "--user",
                "--edipi",
                "--ocsp-policy",
                "--crl-file",
                "--p11-uri",
                "--p11-timeout",
            ],
            0,
        ),
        "rollback" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--no-restart"],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        "ocsp-policy" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--no-restart"],
            &[
                "--pki-dir",
                "--audit-path",
                "--policy",
                "--crl-file",
                "--p11-timeout",
            ],
            0,
        ),
        "enable-cockpit-cac" => parse_args(
            &rest,
            &[
                "--json",
                "--dry-run",
                "--plan",
                "--disable-passwords",
                "--accept-lockout-risk",
            ],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        "disable-cockpit-cac" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--restore-passwords"],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        "polkit-pcsc" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &["--pki-dir", "--audit-path", "--group"],
            0,
        ),
        "polkit-pcsc-rollback" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        other => {
            return print_usage_error(json_output, &format!("host: unknown action '{other}'"));
        }
    };
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };

    let dry_run = parsed.has("--dry-run") || parsed.has("--plan");
    let no_restart = parsed.has("--no-restart");
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
    let platform = detect_platform();
    let audit = AuditSink::new(paths.audit_log.clone());

    match sub.as_str() {
        "configure" => {
            let mode = match parsed.val("--mode") {
                Some("ad") => HostAuthMode::Ad,
                Some("idm") => HostAuthMode::Idm,
                Some("local") => HostAuthMode::Local,
                Some(bad) => {
                    return print_usage_error(
                        json_output,
                        &format!(
                            "host configure: invalid --mode '{bad}' (expected 'ad', 'idm', or 'local')"
                        ),
                    );
                }
                None => {
                    return print_usage_error(
                        json_output,
                        "host configure: --mode ad|idm|local is required",
                    );
                }
            };
            if mode == HostAuthMode::Local && parsed.val("--domain").is_some() {
                return print_usage_error(
                    json_output,
                    "host configure: --domain is not valid with --mode local",
                );
            }
            if matches!(mode, HostAuthMode::Ad | HostAuthMode::Idm)
                && (parsed.val("--user").is_some() || parsed.val("--edipi").is_some())
            {
                return print_usage_error(
                    json_output,
                    "host configure: --user and --edipi are only valid with --mode local",
                );
            }
            let ocsp_policy =
                match parse_ocsp_policy(parsed.val("--ocsp-policy").unwrap_or("soft-ocsp")) {
                    Ok(p) => p,
                    Err(e) => return print_usage_error(json_output, &e),
                };
            if ocsp_policy != OcspPolicy::CrlOnly && parsed.val("--crl-file").is_some() {
                return print_usage_error(
                    json_output,
                    "host configure: --crl-file is only valid with --ocsp-policy crl-only",
                );
            }
            let timeout = match parsed.val("--p11-timeout") {
                Some(t) => match t.parse::<u32>() {
                    Ok(v) if (5..=120).contains(&v) => v,
                    _ => {
                        return print_usage_error(
                            json_output,
                            "host configure: --p11-timeout must be an integer between 5 and 120",
                        );
                    }
                },
                None => 30,
            };
            let crl_file = parsed
                .val("--crl-file")
                .map(PathBuf::from)
                .unwrap_or_else(|| paths.sssd_crl_file.clone());
            let opts = HostConfigureOptions {
                mode,
                domain: parsed.val("--domain").map(str::to_string),
                local_user: parsed.val("--user").map(str::to_string),
                edipi: parsed.val("--edipi").map(str::to_string),
                ocsp_policy,
                crl_file,
                sssd_ca_db: paths.sssd_ca_db.clone(),
                p11_uri: parsed.val("--p11-uri").map(str::to_string),
                enforcement: if parsed.has("--require-smartcard") {
                    PamEnforcement::Required
                } else {
                    PamEnforcement::Optional
                },
                allow_sddm: parsed.has("--allow-sddm"),
                p11_timeout_secs: timeout,
                skip_preflight: parsed.has("--skip-preflight"),
                accept_lockout_risk: parsed.has("--accept-lockout-risk"),
                no_restart,
                dry_run,
            };
            match configure_host_logon(&opts, &platform, &paths.sssd_dropin, &audit, true) {
                Ok(res) => print_host_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "rollback" => {
            match rollback_host_logon(
                &platform,
                &paths.sssd_dropin,
                &audit,
                dry_run,
                no_restart,
                true,
            ) {
                Ok(res) => print_host_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "ocsp-policy" => {
            let Some(pol_str) = parsed.val("--policy") else {
                return print_usage_error(
                    json_output,
                    "host ocsp-policy: --policy strict|soft-ocsp|crl-only|disabled is required",
                );
            };
            let policy = match parse_ocsp_policy(pol_str) {
                Ok(p) => p,
                Err(e) => return print_usage_error(json_output, &e),
            };
            if policy != OcspPolicy::CrlOnly && parsed.val("--crl-file").is_some() {
                return print_usage_error(
                    json_output,
                    "host ocsp-policy: --crl-file is only valid with --policy crl-only",
                );
            }
            let timeout = match parsed.val("--p11-timeout") {
                Some(t) => match t.parse::<u32>() {
                    Ok(v) if (5..=120).contains(&v) => Some(v),
                    _ => {
                        return print_usage_error(
                            json_output,
                            "host ocsp-policy: --p11-timeout must be an integer between 5 and 120",
                        );
                    }
                },
                None => None,
            };
            let crl_file = parsed
                .val("--crl-file")
                .map(PathBuf::from)
                .unwrap_or_else(|| paths.sssd_crl_file.clone());
            match set_host_ocsp_policy(
                &OcspPolicyOptions {
                    policy,
                    crl_file,
                    timeout_secs: timeout,
                    dry_run,
                    no_restart,
                },
                &paths.sssd_dropin,
                &audit,
                true,
            ) {
                Ok(res) => print_host_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "enable-cockpit-cac" => {
            let disable_pw = parsed.has("--disable-passwords");
            let accept_risk = parsed.has("--accept-lockout-risk");
            match enable_cockpit_cac_with_prereqs(
                &paths.cockpit_conf,
                disable_pw,
                accept_risk,
                Some(&paths.sssd_dropin),
                Some(&paths.sssd_ca_db),
                &audit,
                dry_run,
                true,
            ) {
                Ok(res) => print_host_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "disable-cockpit-cac" => {
            let restore_passwords = parsed.has("--restore-passwords");
            match disable_cockpit_cac(
                &paths.cockpit_conf,
                restore_passwords,
                &audit,
                dry_run,
                true,
            ) {
                Ok(res) => print_host_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "polkit-pcsc" => {
            let group = parsed.val("--group");
            match configure_polkit_pcsc(&paths.polkit_pcsc_rules, group, &audit, dry_run) {
                Ok(res) => print_host_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "polkit-pcsc-rollback" => {
            match rollback_polkit_pcsc(&paths.polkit_pcsc_rules, &audit, dry_run) {
                Ok(res) => print_host_result(&res, json_output),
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

fn print_host_result(res: &HostActionResult, json_output: bool) -> ExitCode {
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

fn cmd_agent(args: &[String], json_output: bool) -> ExitCode {
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let parsed = match parse_args(
        args,
        &["--json", "--watch-card", "--no-watch-card"],
        &[
            "--pki-dir",
            "--audit-path",
            "--socket",
            "--pin-timeout",
            "--max-pin-timeout",
            "--pkcs11-lib",
        ],
        0,
    ) {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };

    let pin_timeout_secs = match parsed.val("--pin-timeout") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) if v <= 3600 => v,
            _ => {
                return print_usage_error(
                    json_output,
                    "agent: --pin-timeout must be an integer between 0 and 3600 seconds",
                );
            }
        },
        None => 0,
    };
    let max_pin_timeout_secs = match parsed.val("--max-pin-timeout") {
        Some(raw) => match raw.parse::<u64>() {
            Ok(v) if v <= 3600 => v,
            _ => {
                return print_usage_error(
                    json_output,
                    "agent: --max-pin-timeout must be an integer between 0 and 3600 seconds",
                );
            }
        },
        // Default ceiling equals the startup timeout (0 means strict 0, never silently raiseable).
        None => pin_timeout_secs,
    };
    if pin_timeout_secs > max_pin_timeout_secs {
        return print_usage_error(
            json_output,
            &format!(
                "agent: --pin-timeout ({pin_timeout_secs}) cannot exceed --max-pin-timeout ({max_pin_timeout_secs})"
            ),
        );
    }

    // Default card hotplug watcher ON for the Zero Trust agent unless explicitly disabled.
    let watch_card = !parsed.has("--no-watch-card");
    let socket_path = parsed
        .val("--socket")
        .map(PathBuf::from)
        .unwrap_or_else(default_agent_socket_path);
    let control_path = if parsed.val("--socket").is_some() {
        socket_path
            .parent()
            .map(|p| p.join("control.sock"))
            .unwrap_or_else(default_control_socket_path)
    } else {
        default_control_socket_path()
    };

    // Install SIGINT/SIGTERM/SIGHUP handler BEFORE binding sockets so early termination
    // cleans up socket files and mlocked PIN state reliably.
    install_agent_termination_handler();

    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
    let audit = AuditSink::new(paths.audit_log);
    let cfg = AgentConfig {
        socket_path: socket_path.clone(),
        pkcs11_lib: parsed.val("--pkcs11-lib").map(str::to_string),
        pin_timeout_secs,
    };

    let recent_events =
        std::sync::Arc::new(std::sync::Mutex::new(Vec::<AgentActivityEvent>::new()));
    let ev_store = std::sync::Arc::clone(&recent_events);
    let on_event = Some(std::sync::Arc::new(move |ev: AgentActivityEvent| {
        eprintln!(
            "[{}] {} {} ({}) -> {}: {}",
            ev.timestamp_utc, ev.action, ev.key_label, ev.algorithm, ev.outcome, ev.detail
        );
        if let Ok(mut list) = ev_store.lock() {
            list.insert(0, ev);
            list.truncate(20);
        }
    }) as sentinel_core::agent::ActivityEventFn);

    let handle =
        match start_zero_trust_agent(cfg, default_cli_pin_prompt(), on_event, audit.clone()) {
            Ok(h) => h,
            Err(e) => return print_error(json_output, &e),
        };

    let lock_on_removal = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(
        inspect_lock_on_removal().enabled,
    ));

    // Never permit unauthenticated same-UID IPC Stop on the control socket; stop via SIGINT/SIGTERM
    // or `systemctl --user stop sentinel-agent.service`.
    let ctl_server = match start_agent_control_server(
        control_path.clone(),
        handle.clone(),
        std::sync::Arc::clone(&recent_events),
        std::sync::Arc::clone(&lock_on_removal),
        max_pin_timeout_secs,
        false,
        audit.clone(),
    ) {
        Ok(s) => Some(s),
        Err(e) => {
            eprintln!("WARNING: could not start agent control socket: {e}");
            None
        }
    };

    let card_watcher = if watch_card {
        let h_watch = handle.clone();
        let lock_watch = std::sync::Arc::clone(&lock_on_removal);
        let audit_watch = audit.clone();
        match start_card_watcher(move |ev| match ev {
            CardWatchEvent::Inserted { .. } => {
                // Restore identities cleanly on fresh physical card re-insertion (Codex #2).
                h_watch.reset_removed_identities();
            }
            CardWatchEvent::Removed { reader } => {
                // Immediately scrub in-memory PIN cache on the hotplug event itself.
                h_watch.lock_now();
                // Dispatch audit + desktop session-lock check on a short worker thread
                // so the PC/SC watcher loop is never blocked on disk I/O or D-Bus/gsettings.
                let lock_flag = std::sync::Arc::clone(&lock_watch);
                let audit_bg = audit_watch.clone();
                let _ = std::thread::Builder::new()
                    .name("sentinel-card-removed".to_string())
                    .spawn(move || {
                        audit_bg.record_outcome_safe(
                            "agent.card_removed",
                            AuditPhase::Completed,
                            &reader,
                            "smart card removed; agent PIN cache scrubbed",
                        );
                        let should_lock = lock_flag.load(std::sync::atomic::Ordering::SeqCst)
                            || inspect_lock_on_removal().enabled;
                        if should_lock {
                            match lock_current_session() {
                                Ok(()) => audit_bg.record_outcome_safe(
                                    "desktop.session_lock",
                                    AuditPhase::Completed,
                                    &reader,
                                    "workstation session locked on CAC removal",
                                ),
                                Err(e) => audit_bg.record_outcome_safe(
                                    "desktop.session_lock",
                                    AuditPhase::Failed,
                                    &reader,
                                    &format!("session lock on CAC removal failed: {e}"),
                                ),
                            }
                        }
                    });
            }
        }) {
            Ok(w) => Some(w),
            Err(e) => {
                eprintln!("WARNING: PC/SC card hotplug watcher unavailable: {e}");
                None
            }
        }
    } else {
        None
    };

    if json_output {
        let _ = print_json(&serde_json::json!({
            "ok": true,
            "socket": handle.socket_path.to_string_lossy(),
            "control_socket": control_path.to_string_lossy(),
            "pin_timeout_secs": pin_timeout_secs,
            "max_pin_timeout_secs": max_pin_timeout_secs,
            "watch_card": watch_card
        }));
    } else {
        println!(
            "Sentinel Zero Trust PKCS#11 SSH Agent listening on {}",
            handle.socket_path.display()
        );
        println!("  Control:    {}", control_path.display());
        println!(
            "  PIN Policy: {} (ceiling {}s)",
            if pin_timeout_secs == 0 {
                "STRICT ZERO TRUST (prompt CAC PIN on every SSH login and every sudo)".to_string()
            } else {
                format!("cache CAC PIN per host in mlocked PinBuffer for {pin_timeout_secs}s")
            },
            max_pin_timeout_secs
        );
        if watch_card {
            println!(
                "  Hotplug:    watching PC/SC card/reader removal (scrubs PINs + honors lock-on-removal)"
            );
        }
        println!(
            "  Use with:   export SSH_AUTH_SOCK={}",
            handle.socket_path.display()
        );
        println!(
            "  Or pin per host: sentinel ssh init-client --host <ip> --remote-sudo --sentinel-agent"
        );
        println!("Press Ctrl+C to stop and scrub agent state.");
    }
    let _ = std::io::stdout().flush();

    while !agent_termination_requested() && !handle.is_stopped() {
        std::thread::sleep(std::time::Duration::from_millis(200));
    }

    if let Some(w) = card_watcher {
        w.stop();
    }
    if let Some(s) = ctl_server {
        s.stop();
    }
    handle.stop();
    ExitCode::SUCCESS
}

fn print_desktop_result(res: &DesktopActionResult, json_output: bool) -> ExitCode {
    if json_output {
        let rc = print_json(res);
        if res.ok { rc } else { ExitCode::FAILURE }
    } else {
        println!("{}", res.message);
        for w in &res.warnings {
            eprintln!("  WARNING: {w}");
        }
        if res.ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}

fn cmd_desktop(args: &[String], json_output: bool) -> ExitCode {
    if wants_help(args) {
        print_help();
        return ExitCode::SUCCESS;
    }
    let (sub, rest) = match extract_subcommand(args) {
        Ok(v) => v,
        Err(e) => {
            let msg = if e == "missing subcommand" {
                "desktop: expected 'status', 'browsers', 'omnissa', 'lock-on-removal', 'autostart-enable', or 'autostart-disable'"
                    .to_string()
            } else {
                format!("desktop: {e}")
            };
            return print_usage_error(json_output, &msg);
        }
    };

    let parsed = match sub.as_str() {
        "status" => parse_args(&rest, &["--json"], &["--pki-dir", "--audit-path"], 0),
        "browsers" | "remove-browsers" | "omnissa" | "autostart-disable" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        "lock-on-removal" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan", "--disable"],
            &["--pki-dir", "--audit-path"],
            0,
        ),
        "autostart-enable" => parse_args(
            &rest,
            &["--json", "--dry-run", "--plan"],
            &[
                "--pki-dir",
                "--audit-path",
                "--pin-timeout",
                "--sentinel-bin",
            ],
            0,
        ),
        other => {
            return print_usage_error(json_output, &format!("desktop: unknown action '{other}'"));
        }
    };
    let parsed = match parsed {
        Ok(p) => p,
        Err(e) => return print_usage_error(json_output, &e),
    };

    let dry_run = parsed.has("--dry-run") || parsed.has("--plan");
    let paths = match resolve_paths(&parsed) {
        Ok(p) => p,
        Err(e) => return print_error(json_output, &e),
    };
    let audit = AuditSink::new(paths.audit_log);
    let home_dir = match std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        Some(h) => PathBuf::from(h),
        None => {
            return print_error(
                json_output,
                &"HOME environment variable is unset; refusing to operate on current working directory",
            );
        }
    };

    // Guard user-session mutations against accidental `sudo` invocation that would create
    // root-owned files inside a non-root user's `$HOME` or talk to root's D-Bus.
    if matches!(
        sub.as_str(),
        "browsers"
            | "remove-browsers"
            | "lock-on-removal"
            | "autostart-enable"
            | "autostart-disable"
    ) && current_euid() == 0
    {
        if let Ok(meta) = std::fs::metadata(&home_dir) {
            if meta.uid() != 0 {
                return print_error(
                    json_output,
                    &format!(
                        "desktop {sub} must run as your regular desktop user (not via sudo while HOME={} belongs to UID {})",
                        home_dir.display(),
                        meta.uid()
                    ),
                );
            }
        }
    }

    match sub.as_str() {
        "status" => {
            let rep = inspect_desktop_status(&home_dir);
            if json_output {
                print_json(&rep)
            } else {
                println!(
                    "PKCS#11 Module: {}",
                    rep.pkcs11_module.as_deref().unwrap_or("not found")
                );
                println!(
                    "NSS Tools:      certutil={} modutil={}",
                    rep.certutil_available, rep.modutil_available
                );
                println!("Browsers ({}):", rep.browsers.len());
                for b in &rep.browsers {
                    println!(
                        "  - {} ({}) | pkcs11={} dod_roots={}",
                        b.browser, b.db_path, b.pkcs11_registered, b.dod_roots_present
                    );
                }
                println!("Omnissa:        {}", rep.omnissa.detail);
                println!(
                    "Lock on Remove: {} ({}, desktop={})",
                    if rep.lock_on_removal.enabled {
                        "ENABLED"
                    } else {
                        "disabled"
                    },
                    rep.lock_on_removal.current_value,
                    rep.lock_on_removal.desktop_env
                );
                println!("OS Login / GDM: {}", rep.os_logon.summary);
                println!("User Service:   {}", rep.background_service.detail);
                ExitCode::SUCCESS
            }
        }
        "browsers" => {
            let roots_dir = paths.pki_dir.join("dod").join("roots");
            match configure_browsers_nss(&home_dir, &roots_dir, &audit, dry_run) {
                Ok(res) => print_desktop_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "remove-browsers" => match remove_browsers_nss(&home_dir, &audit, dry_run) {
            Ok(res) => print_desktop_result(&res, json_output),
            Err(e) => print_error(json_output, &e),
        },
        "omnissa" => match configure_omnissa_horizon(&audit, dry_run) {
            Ok(res) => print_desktop_result(&res, json_output),
            Err(e) => print_error(json_output, &e),
        },
        "lock-on-removal" => {
            let enable = !parsed.has("--disable");
            match configure_lock_on_removal(enable, &audit, dry_run) {
                Ok(res) => {
                    if !dry_run && res.ok {
                        let _ =
                            send_agent_set_lock_on_removal(&default_control_socket_path(), enable);
                    }
                    print_desktop_result(&res, json_output)
                }
                Err(e) => print_error(json_output, &e),
            }
        }
        "autostart-enable" => {
            let pin_timeout_secs = match parsed.val("--pin-timeout") {
                Some(raw) => match raw.parse::<u64>() {
                    Ok(v) if v <= 3600 => v,
                    _ => {
                        return print_usage_error(
                            json_output,
                            "desktop autostart-enable: --pin-timeout must be between 0 and 3600",
                        );
                    }
                },
                None => 0,
            };
            let bin = parsed
                .val("--sentinel-bin")
                .map(PathBuf::from)
                .or_else(|| std::env::current_exe().ok())
                .unwrap_or_else(|| PathBuf::from("/usr/bin/sentinel"));
            match install_user_agent_service(&bin, pin_timeout_secs, &home_dir, &audit, dry_run) {
                Ok(res) => print_desktop_result(&res, json_output),
                Err(e) => print_error(json_output, &e),
            }
        }
        "autostart-disable" => match remove_user_agent_service(&home_dir, &audit, dry_run) {
            Ok(res) => print_desktop_result(&res, json_output),
            Err(e) => print_error(json_output, &e),
        },
        _ => ExitCode::from(2),
    }
}

fn mask_identifier_tail(val: &str, keep_tail: usize) -> String {
    let chars: Vec<char> = val.chars().collect();
    if chars.len() <= keep_tail {
        return "*".repeat(chars.len());
    }
    let mask_len = chars.len() - keep_tail;
    let tail: String = chars[mask_len..].iter().collect();
    format!("{}{tail}", "*".repeat(mask_len))
}

fn mask_upn(raw_upn: &str) -> String {
    if let Some((local, domain)) = raw_upn.split_once('@') {
        format!("{}@{domain}", mask_identifier_tail(local, 4))
    } else {
        mask_identifier_tail(raw_upn, 4)
    }
}

/// Mask EDIPI, FASC-N raw digits, raw UPN (which embeds EDIPI + 6-digit agency/POA), subject DN
/// EDIPIs, and CHUID GUID across both human and JSON output unless `--show-ids` is passed (AxL #8).
fn redact_card_info(info: &mut CardInfoReport) {
    if let Some(ch) = info.chuid.as_mut() {
        if let Some(g) = ch.guid.as_mut() {
            *g = mask_identifier_tail(g, 4);
        }
        if let Some(f) = ch.fascn.as_mut() {
            f.person_identifier = mask_identifier_tail(&f.person_identifier, 4);
            f.raw_digits = mask_identifier_tail(&f.raw_digits, 4);
        }
    }
    for c in &mut info.certificates {
        if let Some(raw_edipi) = c.edipi.clone() {
            let masked = mask_identifier_tail(&raw_edipi, 4);
            c.subject = c.subject.replace(&raw_edipi, &masked);
            c.edipi = Some(masked);
        }
        if let Some(u) = c.upn.as_mut() {
            let masked_e = mask_identifier_tail(&u.edipi, 4);
            c.subject = c.subject.replace(&u.edipi, &masked_e);
            u.edipi = masked_e;
            u.raw_upn = mask_upn(&u.raw_upn);
        }
    }
}

fn print_help() {
    println!(
        "Sentinel {VERSION} (Apache-2.0) - DoD CAC/PIV Enterprise Tooling for Linux\n\
         \n\
         USAGE:\n\
           sentinel <COMMAND> [SUBCOMMAND] [OPTIONS]\n\
         \n\
         COMMANDS:\n\
           status                     Show platform, FIPS posture, FHS paths, and audit status\n\
           doctor                     14-check host audit (PKI, pcscd, Polkit, OpenSC, SSH, SSSD, Cockpit, audit)\n\
           audit status|verify        Verify Dread Ledger hash-chained security audit integrity\n\
           trust status|verify        Inspect DoD PKI bundle validity and upcoming CA expirations\n\
           trust install              Install DoD Root CAs into OS trust store (--sssd-ca-db, --dry-run)\n\
           trust rollback             Remove Sentinel-owned OS trust anchors and refresh trust store\n\
           trust import <bundle>      Import a DISA .p7b or .pem bundle (--profile <name>, --dry-run)\n\
           trust crl-install <path>   Validate and install offline/air-gapped CRLs (--output, --verify-ca, --allow-unverified)\n\
           card readers               List all connected PC/SC readers (no YubiKey shadowing)\n\
           card info                  Inspect CHUID/GUID/FASC-N, PIN retries, and PIV + retired certs\n\
           card export [dir]          Export card certificates (--format pem|der, --force)\n\
           card pin-status            Non-destructively query smart card PIN retry counter\n\
           card pin-change            Interactively change smart card PIN via page-isolated PinBuffer\n\
           ssh export-key             Export OpenSSH public keys from inserted CAC via PKCS#11\n\
           ssh init-client            Write host-scoped ~/.ssh/config.d CAC config (--host, --remote-sudo, --sentinel-agent)\n\
           ssh init-server            Write sshd -t/-T validated /etc/ssh/sshd_config.d/05-sentinel-cac.conf\n\
           ssh enable-remote-sudo     Configure visudo-checked sudoers + pam_ssh_agent_auth or pam_rssh (--backend, --sudo-timeout)\n\
           ssh disable-remote-sudo    Symmetrically revert Sentinel remote sudo drop-in and PAM block\n\
           host configure             Configure AD/IdM/local SSSD + PAM logon with auto-rollback (--mode, --no-restart)\n\
           host rollback              Symmetrically remove Sentinel SSSD drop-in and PAM smart card features (--no-restart)\n\
           host ocsp-policy           Tune SSSD OCSP/CRL revocation policy (--policy strict|soft-ocsp|crl-only|disabled)\n\
           host enable-cockpit-cac    Enable Cockpit web console ClientCertAuthentication (--disable-passwords)\n\
           host disable-cockpit-cac   Remove Sentinel Cockpit CAC settings cleanly (--restore-passwords)\n\
           host polkit-pcsc           Install scoped Polkit PC/SC access rule (--group <group>)\n\
           host polkit-pcsc-rollback  Remove Sentinel Polkit PC/SC access rule\n\
           agent                      Run Zero Trust PKCS#11 SSH agent (--pin-timeout, --max-pin-timeout, --socket, --watch-card)\n\
           desktop status|browsers|omnissa|lock-on-removal|autostart-enable|autostart-disable\n\
                                      Workstation browser NSS, Omnissa Horizon, lock-on-removal, and user daemon\n\
         \n\
         GLOBAL OPTIONS:\n\
           --json                     Emit machine-readable JSON output\n\
           --dry-run / --plan         Preview mutations without writing files\n\
           -V, --version              Print version\n\
           -h, --help                 Print help"
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_core::card::{CardCertificate, ChuidInfo, DodUpnInfo, FascnInfo};

    #[test]
    fn redact_card_info_masks_edipi_upn_fascn_subject_and_guid_by_default() {
        let mut info = CardInfoReport {
            readers: Vec::new(),
            selected_reader: Some("Test Reader".to_string()),
            card_present: true,
            applet: None,
            chuid: Some(ChuidInfo {
                guid: Some("11223344-5566-7788-99aa-bbccddeeff00".to_string()),
                fascn: Some(FascnInfo {
                    agency_code: "9700".to_string(),
                    system_code: "0001".to_string(),
                    credential_number: "000001".to_string(),
                    person_identifier: "1234567890".to_string(),
                    poa_code: '1',
                    poa_category: "Active Duty".to_string(),
                    raw_digits: "97000001000001011234567890121001".to_string(),
                }),
                expiration_yyyymmdd: Some("20290101".to_string()),
            }),
            pin_status: None,
            certificates: vec![CardCertificate {
                slot: "9A".to_string(),
                container_tag: "5FC105".to_string(),
                label: "PIV Auth".to_string(),
                subject: "CN=DOE.JOHN.1234567890, OU=PKI, OU=DoD".to_string(),
                issuer: "CN=DOD ID CA-70, OU=PKI, OU=DoD".to_string(),
                issuer_cn: "DOD ID CA-70".to_string(),
                holder_name: "John Doe".to_string(),
                edipi: Some("1234567890".to_string()),
                upn: Some(DodUpnInfo {
                    raw_upn: "1234567890123456@mil".to_string(),
                    edipi: "1234567890".to_string(),
                    federal_agency_flag: '1',
                    agency_code: "2345".to_string(),
                    poa_code: '6',
                    poa_category: "Civilian".to_string(),
                }),
                serial_hex: "01".to_string(),
                not_before_utc: "2025-01-01T00:00:00Z".to_string(),
                not_after_utc: "2028-01-01T00:00:00Z".to_string(),
                is_valid_now: true,
                ocsp_urls: Vec::new(),
                ca_issuers_urls: Vec::new(),
                raw_der: Vec::new(),
            }],
            retired_key_count: 0,
        };
        redact_card_info(&mut info);
        let serialized = serde_json::to_string(&info).unwrap();
        assert!(
            !serialized.contains("1234567890"),
            "raw EDIPI leaked: {serialized}"
        );
        assert!(
            !serialized.contains("1234567890123456@mil"),
            "raw UPN leaked: {serialized}"
        );
        assert!(
            !serialized.contains("11223344-5566"),
            "raw GUID leaked: {serialized}"
        );
        assert!(
            !serialized.contains("97000001000001"),
            "raw FASC-N leaked: {serialized}"
        );
        assert!(serialized.contains("******7890"));
        assert!(serialized.contains("************3456@mil"));
    }
}
