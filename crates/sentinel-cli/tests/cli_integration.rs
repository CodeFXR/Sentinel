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
    assert!(help_txt.contains("trust crl-install"));
    assert!(help_txt.contains("host configure"));
    assert!(help_txt.contains("host enable-cockpit-cac"));
    assert!(help_txt.contains("pam_rssh"));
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
    assert!(parsed["checks"].as_array().unwrap().len() >= 14);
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
    let typo = Command::new(sentinel_bin())
        .args(["trust", "install", "--dryrun", "--json"])
        .output()
        .unwrap();
    assert_eq!(typo.status.code(), Some(2));
    let tv: serde_json::Value = serde_json::from_slice(&typo.stdout).unwrap();
    assert_eq!(tv["ok"], false);

    let swallow = Command::new(sentinel_bin())
        .args(["ssh", "init-client", "--host", "--remote-sudo", "--json"])
        .output()
        .unwrap();
    assert_eq!(swallow.status.code(), Some(2));
    let sv: serde_json::Value = serde_json::from_slice(&swallow.stdout).unwrap();
    assert_eq!(sv["ok"], false);

    let bad_dry = Command::new(sentinel_bin())
        .args(["card", "pin-change", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_dry.status.code(), Some(2));
    let bdv: serde_json::Value = serde_json::from_slice(&bad_dry.stdout).unwrap();
    assert_eq!(bdv["ok"], false);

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
fn ssh_client_rejects_wildcard_and_pam_rssh_validation_works() {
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
    assert_eq!(
        sv["written_paths"][0].as_str().unwrap(),
        "/etc/ssh/sshd_config.d/05-sentinel-cac.conf"
    );

    // pam_rssh supports BOTH Sssd (authorized_keys_command) and LocalKeys (${user}).
    let rssh_sssd = Command::new(sentinel_bin())
        .args([
            "ssh",
            "enable-remote-sudo",
            "--mode",
            "sssd",
            "--backend",
            "pam-rssh",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        rssh_sssd.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&rssh_sssd.stdout)
    );
    let rsv: serde_json::Value = serde_json::from_slice(&rssh_sssd.stdout).unwrap();
    assert_eq!(rsv["ok"], true);
    assert_eq!(rsv["dry_run"], true);

    let rssh_local = Command::new(sentinel_bin())
        .args([
            "ssh",
            "enable-remote-sudo",
            "--mode",
            "local-keys",
            "--backend",
            "pam-rssh",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(rssh_local.status.success());

    let bad_backend = Command::new(sentinel_bin())
        .args([
            "ssh",
            "enable-remote-sudo",
            "--mode",
            "sssd",
            "--backend",
            "bogus-pam",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_backend.status.code(), Some(2));
    let brv: serde_json::Value = serde_json::from_slice(&bad_backend.stdout).unwrap();
    assert_eq!(brv["ok"], false);
}

#[test]
fn cli_parser_hardening_rejects_missing_global_values_duplicates_and_mode_mismatches() {
    // Missing value after global option must exit 2, never exit 0.
    let missing_pki = Command::new(sentinel_bin())
        .args(["--pki-dir"])
        .output()
        .unwrap();
    assert_eq!(missing_pki.status.code(), Some(2));

    let swallowed_global = Command::new(sentinel_bin())
        .args(["--pki-dir", "--json", "status"])
        .output()
        .unwrap();
    assert_eq!(swallowed_global.status.code(), Some(2));

    // Subcommand --help exits 0 cleanly.
    let sub_help = Command::new(sentinel_bin())
        .args(["host", "configure", "--help"])
        .output()
        .unwrap();
    assert!(sub_help.status.success());

    // Swallowed subcommand after flag exits 2 cleanly.
    let bad_sub = Command::new(sentinel_bin())
        .args(["host", "--mode", "configure", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_sub.status.code(), Some(2));

    // Duplicate value flag rejected.
    let dup = Command::new(sentinel_bin())
        .args([
            "host",
            "configure",
            "--mode",
            "local",
            "--mode",
            "ad",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(dup.status.code(), Some(2));

    // Mode-irrelevant flags rejected.
    let bad_domain = Command::new(sentinel_bin())
        .args([
            "host",
            "configure",
            "--mode",
            "local",
            "--domain",
            "mil.example",
            "--user",
            "jdoe",
            "--edipi",
            "1234567890",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_domain.status.code(), Some(2));

    let bad_crl = Command::new(sentinel_bin())
        .args([
            "host",
            "ocsp-policy",
            "--policy",
            "strict",
            "--crl-file",
            "/etc/sssd/pki/sssd_auth_crl.pem",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_crl.status.code(), Some(2));
}

#[test]
fn desktop_status_sentinel_agent_client_and_sudo_timeout_flags_work() {
    let desk = Command::new(sentinel_bin())
        .args(["desktop", "status", "--json"])
        .output()
        .unwrap();
    assert!(desk.status.success());
    let dv: serde_json::Value = serde_json::from_slice(&desk.stdout).unwrap();
    assert!(dv.get("browsers").is_some());
    assert!(dv.get("omnissa").is_some());

    let zt_client = Command::new(sentinel_bin())
        .args([
            "ssh",
            "init-client",
            "--host",
            "192.168.0.217",
            "--user",
            "codefxr",
            "--remote-sudo",
            "--sentinel-agent",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(zt_client.status.success());
    let zv: serde_json::Value = serde_json::from_slice(&zt_client.stdout).unwrap();
    assert_eq!(zv["ok"], true);

    let sudo_stig = Command::new(sentinel_bin())
        .args([
            "ssh",
            "enable-remote-sudo",
            "--mode",
            "local-keys",
            "--sudo-timeout",
            "0",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(sudo_stig.status.success());

    let sudo_bad_timeout = Command::new(sentinel_bin())
        .args([
            "ssh",
            "enable-remote-sudo",
            "--mode",
            "local-keys",
            "--sudo-timeout",
            "999",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(sudo_bad_timeout.status.code(), Some(2));
}

#[test]
fn host_configure_cockpit_and_polkit_dry_runs_succeed() {
    let cfg = Command::new(sentinel_bin())
        .args([
            "host",
            "configure",
            "--mode",
            "local",
            "--user",
            "jdoe",
            "--edipi",
            "1234567890",
            "--ocsp-policy",
            "soft-ocsp",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(
        cfg.status.success(),
        "stdout: {}",
        String::from_utf8_lossy(&cfg.stdout)
    );
    let cv: serde_json::Value = serde_json::from_slice(&cfg.stdout).unwrap();
    assert_eq!(cv["ok"], true);
    assert_eq!(cv["dry_run"], true);

    let bad_edipi = Command::new(sentinel_bin())
        .args([
            "host",
            "configure",
            "--mode",
            "local",
            "--user",
            "jdoe",
            "--edipi",
            "not10digits",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_edipi.status.success());

    let cockpit = Command::new(sentinel_bin())
        .args(["host", "enable-cockpit-cac", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(cockpit.status.success());
    let ckv: serde_json::Value = serde_json::from_slice(&cockpit.stdout).unwrap();
    assert_eq!(ckv["ok"], true);

    let polkit = Command::new(sentinel_bin())
        .args([
            "host",
            "polkit-pcsc",
            "--group",
            "wheel",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(polkit.status.success());
    let pkv: serde_json::Value = serde_json::from_slice(&polkit.stdout).unwrap();
    assert_eq!(pkv["ok"], true);

    // JS injection attempt in --group MUST be rejected.
    let bad_grp = Command::new(sentinel_bin())
        .args([
            "host",
            "polkit-pcsc",
            "--group",
            "wheel\"); return YES;",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(!bad_grp.status.success());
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

#[test]
fn desktop_autostart_and_os_logon_status_dry_runs_succeed() {
    let status = Command::new(sentinel_bin())
        .args(["desktop", "status", "--json"])
        .output()
        .unwrap();
    assert!(status.status.success());
    let sv: serde_json::Value = serde_json::from_slice(&status.stdout).unwrap();
    assert!(sv["os_logon"]["summary"].is_string());
    assert!(sv["background_service"]["unit_path"].is_string());

    let enable = Command::new(sentinel_bin())
        .args([
            "desktop",
            "autostart-enable",
            "--pin-timeout",
            "60",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(enable.status.success());
    let ev: serde_json::Value = serde_json::from_slice(&enable.stdout).unwrap();
    assert_eq!(ev["ok"], true);
    assert_eq!(ev["dry_run"], true);

    let bad_timeout = Command::new(sentinel_bin())
        .args([
            "desktop",
            "autostart-enable",
            "--pin-timeout",
            "99999",
            "--dry-run",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_timeout.status.code(), Some(2));

    let disable = Command::new(sentinel_bin())
        .args(["desktop", "autostart-disable", "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(disable.status.success());

    // Agent policy ceiling validation: --pin-timeout exceeding --max-pin-timeout exits 2.
    let bad_ceiling = Command::new(sentinel_bin())
        .args([
            "agent",
            "--pin-timeout",
            "600",
            "--max-pin-timeout",
            "300",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_ceiling.status.code(), Some(2));
}
