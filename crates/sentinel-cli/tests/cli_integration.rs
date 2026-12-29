use std::path::PathBuf;
use std::process::{Command, Stdio};

fn sentinel_bin() -> &'static str {
    env!("CARGO_BIN_EXE_sentinel")
}

fn repo_pki_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("..")
        .join("pki")
}

#[test]
fn version_and_help_succeed() {
    let ver = Command::new(sentinel_bin())
        .arg("--version")
        .output()
        .unwrap();
    assert!(ver.status.success());
    let stdout = String::from_utf8_lossy(&ver.stdout);
    assert!(stdout.starts_with("sentinel "));

    let help = Command::new(sentinel_bin()).arg("--help").output().unwrap();
    assert!(help.status.success());
    let help_txt = String::from_utf8_lossy(&help.stdout);
    assert!(help_txt.contains("trust status|verify"));
    assert!(help_txt.contains("ssh enable-remote-sudo"));
    assert!(help_txt.contains("05-sentinel-cac.conf"));
}

#[test]
fn doctor_json_is_clean_with_no_stderr_pollution() {
    let tmp_audit = std::env::temp_dir().join(format!(
        "sentinel-cli-doctor-audit-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_audit);

    let out = Command::new(sentinel_bin())
        .args(["doctor", "--json", "--pki-dir"])
        .arg(repo_pki_dir())
        .arg("--audit-path")
        .arg(&tmp_audit)
        .output()
        .unwrap();

    assert!(
        out.stderr.is_empty(),
        "expected empty stderr on doctor --json, got: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("doctor --json stdout must be valid JSON");
    assert!(parsed["checks"].as_array().unwrap().len() >= 10);
    assert_eq!(parsed["healthy"], serde_json::Value::Bool(true));

    let _ = std::fs::remove_file(&tmp_audit);
}

#[test]
fn trust_status_and_install_dry_run_validate_bundled_dod_pki() {
    let tmp_audit = std::env::temp_dir().join(format!(
        "sentinel-cli-trust-audit-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_audit);

    let out = Command::new(sentinel_bin())
        .args(["--json", "trust", "status", "--pki-dir"])
        .arg(repo_pki_dir())
        .arg("--audit-path")
        .arg(&tmp_audit)
        .output()
        .unwrap();
    assert!(out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["valid_roots"], 4);
    assert_eq!(v["valid_intermediates"], 41);
    assert_eq!(v["rejected"].as_array().unwrap().len(), 0);

    let dry = Command::new(sentinel_bin())
        .args(["trust", "install", "--dry-run", "--json", "--pki-dir"])
        .arg(repo_pki_dir())
        .arg("--audit-path")
        .arg(&tmp_audit)
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dv: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dv["ok"], true);
    assert_eq!(dv["dry_run"], true);
    assert_eq!(dv["roots_processed"], 4);

    // Path traversal profile name must be rejected with valid JSON.
    let bad = Command::new(sentinel_bin())
        .args(["trust", "status", "--profile", "../../etc", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    let bv: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bv["ok"], false);

    let _ = std::fs::remove_file(&tmp_audit);
}

#[test]
fn strict_cli_parser_rejects_typos_swallowed_flags_and_emits_json_errors() {
    // Typo `--dryrun` must NEVER silently execute a live mutation.
    let typo = Command::new(sentinel_bin())
        .args(["trust", "install", "--dryrun", "--json"])
        .output()
        .unwrap();
    assert_eq!(typo.status.code(), Some(2));
    let tv: serde_json::Value = serde_json::from_slice(&typo.stdout).unwrap();
    assert_eq!(tv["ok"], false);

    // Flag value swallowing (`--host --remote-sudo`) must be rejected.
    let swallow = Command::new(sentinel_bin())
        .args(["ssh", "init-client", "--host", "--remote-sudo", "--json"])
        .output()
        .unwrap();
    assert_eq!(swallow.status.code(), Some(2));
    let sv: serde_json::Value = serde_json::from_slice(&swallow.stdout).unwrap();
    assert_eq!(sv["ok"], false);

    // Unsupported `--dry-run` on `card pin-change` must be rejected.
    let bad_dry = Command::new(sentinel_bin())
        .args(["card", "pin-change", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_dry.status.code(), Some(2));
    let bdv: serde_json::Value = serde_json::from_slice(&bad_dry.stdout).unwrap();
    assert_eq!(bdv["ok"], false);

    // `audit --json` (omitting explicit subcommand) defaults cleanly to verify.
    let tmp_audit = std::env::temp_dir().join(format!(
        "sentinel-cli-audit-short-{}.jsonl",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp_audit);
    let aud = Command::new(sentinel_bin())
        .args(["audit", "--json", "--audit-path"])
        .arg(&tmp_audit)
        .output()
        .unwrap();
    assert!(aud.status.success());
    let av: serde_json::Value = serde_json::from_slice(&aud.stdout).unwrap();
    assert_eq!(av["valid"], true);
}

#[test]
fn ssh_client_rejects_wildcard_and_server_dry_run_uses_05_prefix() {
    let bad = Command::new(sentinel_bin())
        .args([
            "ssh",
            "init-client",
            "--host",
            "*",
            "--remote-sudo",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad.status.success());
    let bv: serde_json::Value = serde_json::from_slice(&bad.stdout).unwrap();
    assert_eq!(bv["ok"], false);

    let srv = Command::new(sentinel_bin())
        .args([
            "ssh",
            "init-server",
            "--mode",
            "local-keys",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(srv.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&srv.stdout).unwrap();
    assert_eq!(sv["ok"], true);
    assert_eq!(sv["dry_run"], true);
    assert_eq!(
        sv["written_paths"][0].as_str().unwrap(),
        "/etc/ssh/sshd_config.d/05-sentinel-cac.conf"
    );
}

#[test]
fn card_pin_change_fails_closed_on_non_tty_stdin() {
    let out = Command::new(sentinel_bin())
        .args(["card", "pin-change", "--json"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!out.status.success());
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["ok"], false);
    assert!(
        v["error"].as_str().unwrap_or("").contains("requires a TTY"),
        "expected TTY refusal, got: {v}"
    );
}
