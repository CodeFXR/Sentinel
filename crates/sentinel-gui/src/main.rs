//! Sentinel Desktop GUI (`sentinel-gui`, packaged separately as `sentinel`).
//!
//! Native Rust + Slint ActivClient interface and Zero Trust PKCS#11 SSH agent
//! controller built on top of `sentinel-core`.

use sentinel_core::agent::{
    ActivityEventFn, AgentActivityEvent, AgentConfig, AgentSignPrompt, PinPromptFn,
    ZeroTrustAgentHandle, default_agent_socket_path, start_zero_trust_agent,
};
use sentinel_core::audit::AuditSink;
use sentinel_core::card::{change_card_pin, inspect_card, list_readers};
use sentinel_core::desktop::{
    configure_browsers_nss, configure_lock_on_removal, inspect_desktop_status,
};
use sentinel_core::doctor::{CheckStatus, run_doctor};
use sentinel_core::platform::{PathLayout, detect_platform};
use sentinel_core::security::{PinBuffer, constant_time_eq};
use sentinel_core::ssh::{export_ssh_public_keys, init_ssh_client_with_agent};
use sentinel_core::trust::inspect_pki_bundle;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};

slint::include_modules!();

struct GuiController {
    agent_handle: Mutex<Option<ZeroTrustAgentHandle>>,
    pending_pin_tx: Mutex<Option<SyncSender<Option<PinBuffer>>>>,
    pin_prompt_lock: Mutex<()>,
    events: Mutex<Vec<AgentActivityEvent>>,
    socket_path: PathBuf,
    paths: PathLayout,
    home_dir: PathBuf,
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = SentinelApp::new()?;
    let paths = PathLayout::resolve_default();
    let socket_path = default_agent_socket_path();
    let home_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));

    ui.set_agent_socket(SharedString::from(socket_path.to_string_lossy().as_ref()));
    ui.set_agent_pin_timeout(0);

    let ctrl = Arc::new(GuiController {
        agent_handle: Mutex::new(None),
        pending_pin_tx: Mutex::new(None),
        pin_prompt_lock: Mutex::new(()),
        events: Mutex::new(Vec::new()),
        socket_path,
        paths,
        home_dir,
    });

    // Initial full state refresh on background thread.
    trigger_refresh(ui.as_weak(), Arc::clone(&ctrl));

    // Auto-start Zero Trust SSH Agent in Strict (0s) mode for immediate testing.
    start_agent_for_gui(ui.as_weak(), Arc::clone(&ctrl), 0);

    // Refresh button
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_refresh_all(move || {
            trigger_refresh(weak.clone(), Arc::clone(&c));
        });
    }

    // Export CAC OpenSSH public keys
    {
        let weak = ui.as_weak();
        ui.on_export_ssh_keys(move || {
            let w = weak.clone();
            std::thread::spawn(move || {
                let res = export_ssh_public_keys(None);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        match res {
                            Ok(exp) => {
                                let joined = exp.public_keys.join("\n");
                                app.set_exported_ssh_key(SharedString::from(joined));
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(format!(
                                    "Exported {} CAC public key(s) from {}",
                                    exp.public_keys.len(),
                                    exp.pkcs11_library
                                )));
                            }
                            Err(e) => {
                                app.set_banner_tone(SharedString::from("danger"));
                                app.set_banner_text(SharedString::from(format!(
                                    "SSH key export failed: {e}"
                                )));
                            }
                        }
                    }
                });
            });
        });
    }

    // Start / Stop Zero Trust SSH Agent
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_toggle_agent(move || {
            let currently_running = c.agent_handle.lock().map(|g| g.is_some()).unwrap_or(false);
            if currently_running {
                if let Ok(mut guard) = c.agent_handle.lock() {
                    if let Some(h) = guard.take() {
                        h.stop();
                    }
                }
                if let Some(app) = weak.upgrade() {
                    app.set_agent_running(false);
                    app.set_banner_tone(SharedString::from("info"));
                    app.set_banner_text(SharedString::from(
                        "Zero Trust SSH Agent stopped and PIN cache scrubbed.",
                    ));
                }
            } else {
                let timeout = weak
                    .upgrade()
                    .map(|a| a.get_agent_pin_timeout().max(0) as u64)
                    .unwrap_or(0);
                start_agent_for_gui(weak.clone(), Arc::clone(&c), timeout);
            }
        });
    }

    // Update Zero Trust PIN cache timeout (0s / 60s / 300s)
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_set_agent_timeout(move |secs| {
            let clean = secs.max(0) as u64;
            if let Ok(guard) = c.agent_handle.lock() {
                if let Some(h) = guard.as_ref() {
                    h.set_pin_timeout_secs(clean);
                }
            }
            if let Some(app) = weak.upgrade() {
                app.set_agent_pin_timeout(secs.max(0));
                app.set_banner_tone(SharedString::from("info"));
                let msg = if clean == 0 {
                    "PIN policy set to Strict Zero Trust (prompt on every SSH login and remote sudo)."
                        .to_string()
                } else {
                    format!("PIN timer set to {clean} seconds (mlocked PinBuffer, scrubbed on expiry).")
                };
                app.set_banner_text(SharedString::from(msg));
            }
        });
    }

    // Immediate Lock Card Now
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_lock_agent_now(move || {
            if let Ok(guard) = c.agent_handle.lock() {
                if let Some(h) = guard.as_ref() {
                    h.lock_now();
                }
            }
            if let Some(app) = weak.upgrade() {
                app.set_banner_tone(SharedString::from("pass"));
                app.set_banner_text(SharedString::from(
                    "Cached PIN scrubbed. Next SSH or sudo action will require your CAC PIN.",
                ));
            }
        });
    }

    // Configure host-scoped ~/.ssh/config.d routed through Sentinel Zero Trust Agent
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_configure_zt_ssh_host(move |host, user| {
            let host_s = host.trim().to_string();
            let user_opt = {
                let u = user.trim().to_string();
                if u.is_empty() { None } else { Some(u) }
            };
            let ssh_dir = c.home_dir.join(".ssh");
            let sock = c.socket_path.clone();
            let audit = AuditSink::new(c.paths.audit_log.clone());
            let w = weak.clone();
            std::thread::spawn(move || {
                let res = init_ssh_client_with_agent(
                    &host_s,
                    user_opt.as_deref(),
                    None,
                    true,
                    Some(&sock),
                    &ssh_dir,
                    &audit,
                    false,
                );
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        match res {
                            Ok(r) => {
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(format!(
                                    "{} (IdentityAgent -> {})",
                                    r.message,
                                    sock.display()
                                )));
                            }
                            Err(e) => {
                                app.set_banner_tone(SharedString::from("danger"));
                                app.set_banner_text(SharedString::from(format!(
                                    "Failed to configure host: {e}"
                                )));
                            }
                        }
                    }
                });
            });
        });
    }

    // Zero Trust PIN challenge modal Approve / Deny
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_submit_pin_challenge(move |pin_str| {
            let bytes = pin_str.as_bytes().to_vec();
            let pin_buf = PinBuffer::from_bytes(bytes);
            if let Some(app) = weak.upgrade() {
                app.set_pin_modal_open(false);
                app.set_pin_modal_input(SharedString::new());
            }
            if let Ok(mut guard) = c.pending_pin_tx.lock() {
                if let Some(tx) = guard.take() {
                    let _ = tx.send(Some(pin_buf));
                }
            }
        });
    }
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_cancel_pin_challenge(move || {
            if let Some(app) = weak.upgrade() {
                app.set_pin_modal_open(false);
                app.set_pin_modal_input(SharedString::new());
            }
            if let Ok(mut guard) = c.pending_pin_tx.lock() {
                if let Some(tx) = guard.take() {
                    let _ = tx.send(None);
                }
            }
        });
    }

    // Smart Card Change PIN modal
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_submit_change_pin(move |old_s, new_s, confirm_s| {
            let old_pin = PinBuffer::from_bytes(old_s.as_bytes().to_vec());
            let new_pin = PinBuffer::from_bytes(new_s.as_bytes().to_vec());
            let confirm_pin = PinBuffer::from_bytes(confirm_s.as_bytes().to_vec());
            if !constant_time_eq(new_pin.expose_bytes(), confirm_pin.expose_bytes()) {
                if let Some(app) = weak.upgrade() {
                    app.set_change_pin_error(SharedString::from(
                        "Confirmation PIN does not match.",
                    ));
                }
                return;
            }
            drop(confirm_pin);
            let audit = AuditSink::new(c.paths.audit_log.clone());
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let res = change_card_pin(&old_pin, &new_pin, None, false, &audit);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        match res {
                            Ok(r) if r.ok => {
                                app.set_change_pin_open(false);
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(r.message));
                                trigger_refresh(w.clone(), c2);
                            }
                            Ok(r) => {
                                app.set_change_pin_error(SharedString::from(r.message));
                            }
                            Err(e) => {
                                app.set_change_pin_error(SharedString::from(e.to_string()));
                            }
                        }
                    }
                });
            });
        });
    }

    // Configure browser NSS smart card databases
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_configure_browsers(move || {
            let home = c.home_dir.clone();
            let roots = c.paths.pki_dir.join("dod").join("roots");
            let audit = AuditSink::new(c.paths.audit_log.clone());
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let res = configure_browsers_nss(&home, &roots, &audit, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        match res {
                            Ok(r) => {
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(r.message));
                                trigger_refresh(w.clone(), c2);
                            }
                            Err(e) => {
                                app.set_banner_tone(SharedString::from("danger"));
                                app.set_banner_text(SharedString::from(format!(
                                    "Browser setup failed: {e}"
                                )));
                            }
                        }
                    }
                });
            });
        });
    }

    // Toggle GNOME Lock-on-CAC-Removal
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_toggle_lock_on_removal(move || {
            let currently_enabled = weak
                .upgrade()
                .map(|a| a.get_lock_on_removal_enabled())
                .unwrap_or(false);
            let audit = AuditSink::new(c.paths.audit_log.clone());
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let res = configure_lock_on_removal(!currently_enabled, &audit, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        match res {
                            Ok(r) => {
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(r.message));
                                trigger_refresh(w.clone(), c2);
                            }
                            Err(e) => {
                                app.set_banner_tone(SharedString::from("danger"));
                                app.set_banner_text(SharedString::from(format!(
                                    "Lock-on-removal update failed: {e}"
                                )));
                            }
                        }
                    }
                });
            });
        });
    }

    // Run 14-check doctor
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_run_doctor_now(move || {
            trigger_refresh(weak.clone(), Arc::clone(&c));
        });
    }

    let run_res = ui.run();

    // Cleanly stop agent and scrub cached PINs before process exit.
    if let Ok(mut guard) = ctrl.agent_handle.lock() {
        if let Some(h) = guard.take() {
            h.stop();
        }
    }
    run_res
}

fn start_agent_for_gui(weak: slint::Weak<SentinelApp>, ctrl: Arc<GuiController>, timeout: u64) {
    let w_prompt = weak.clone();
    let c_prompt = Arc::clone(&ctrl);

    let pin_prompt: PinPromptFn = Arc::new(move |req: &AgentSignPrompt| {
        // Serialize simultaneous sign requests so modals never overlap.
        let _seq_guard = c_prompt.pin_prompt_lock.lock().map_err(|_| {
            sentinel_core::error::SentinelError::Security("prompt lock poisoned".into())
        })?;
        let (tx, rx) = mpsc::sync_channel::<Option<PinBuffer>>(1);
        if let Ok(mut g) = c_prompt.pending_pin_tx.lock() {
            *g = Some(tx);
        }

        let key_label = req.key_label.clone();
        let token_label = req.token_label.clone();
        let algo = req.algorithm.clone();
        let peer_pid = req.peer_pid;
        let warn_msg = if req.final_try_warning {
            "WARNING: FINAL PIN ATTEMPT REMAINING. One incorrect entry will lock your CAC."
                .to_string()
        } else if req.retries_low_warning {
            "Notice: Smart card PIN retry count is low. Verify your PIN carefully.".to_string()
        } else {
            String::new()
        };

        let w2 = w_prompt.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = w2.upgrade() {
                app.set_pin_modal_key_label(SharedString::from(key_label));
                app.set_pin_modal_token_label(SharedString::from(token_label));
                app.set_pin_modal_algorithm(SharedString::from(algo));
                app.set_pin_modal_peer_pid(peer_pid);
                app.set_pin_modal_warning(SharedString::from(warn_msg));
                app.set_pin_modal_input(SharedString::new());
                app.set_pin_modal_open(true);
            }
        });

        match rx.recv() {
            Ok(opt) => Ok(opt),
            Err(_) => Ok(None),
        }
    });

    let w_ev = weak.clone();
    let c_ev = Arc::clone(&ctrl);
    let on_event: ActivityEventFn = Arc::new(move |ev: AgentActivityEvent| {
        let snapshot = {
            let Ok(mut list) = c_ev.events.lock() else {
                return;
            };
            list.insert(0, ev);
            list.truncate(20);
            list.clone()
        };
        let w2 = w_ev.clone();
        let _ = slint::invoke_from_event_loop(move || {
            if let Some(app) = w2.upgrade() {
                let rows: Vec<ActivityRow> = snapshot
                    .into_iter()
                    .map(|e| {
                        let tone = match e.outcome.as_str() {
                            "APPROVED" => "pass",
                            "DENIED" | "FAILED" | "ERROR" => "danger",
                            _ => "info",
                        };
                        ActivityRow {
                            timestamp: SharedString::from(e.timestamp_utc),
                            key_label: SharedString::from(e.key_label),
                            algorithm: SharedString::from(e.algorithm),
                            outcome: SharedString::from(e.outcome),
                            tone: SharedString::from(tone),
                            detail: SharedString::from(e.detail),
                        }
                    })
                    .collect();
                app.set_agent_events(ModelRc::from(Rc::new(VecModel::from(rows))));
            }
        });
    });

    let cfg = AgentConfig {
        socket_path: ctrl.socket_path.clone(),
        pkcs11_lib: None,
        pin_timeout_secs: timeout,
    };
    let audit = AuditSink::new(ctrl.paths.audit_log.clone());
    match start_zero_trust_agent(cfg, pin_prompt, Some(on_event), audit) {
        Ok(handle) => {
            if let Ok(mut g) = ctrl.agent_handle.lock() {
                *g = Some(handle);
            }
            if let Some(app) = weak.upgrade() {
                app.set_agent_running(true);
                app.set_agent_pin_timeout(timeout as i32);
            }
        }
        Err(e) => {
            if let Some(app) = weak.upgrade() {
                app.set_agent_running(false);
                app.set_banner_tone(SharedString::from("warn"));
                app.set_banner_text(SharedString::from(format!(
                    "Zero Trust Agent could not start automatically: {e}"
                )));
            }
        }
    }
}

fn trigger_refresh(weak: slint::Weak<SentinelApp>, ctrl: Arc<GuiController>) {
    std::thread::spawn(move || {
        let platform = detect_platform();
        let readers = list_readers().unwrap_or_default();
        let card_res = inspect_card(None).ok();
        let pki_dir = ctrl.paths.pki_dir.join("dod");
        let pki_res = inspect_pki_bundle(&pki_dir, &platform, &ctrl.paths.sssd_ca_db, 180).ok();
        let desktop = inspect_desktop_status(&ctrl.home_dir);
        let doctor = run_doctor(&ctrl.paths);
        let audit = AuditSink::new(ctrl.paths.audit_log.clone())
            .verify_chain()
            .ok();

        let _ = slint::invoke_from_event_loop(move || {
            let Some(app) = weak.upgrade() else {
                return;
            };

            app.set_platform_pretty(SharedString::from(platform.pretty_name.clone()));
            app.set_fips_enabled(platform.fips_enabled);
            app.set_reader_count(readers.len() as i32);

            if let Some(info) = card_res {
                app.set_card_present(info.card_present);
                app.set_reader_name(SharedString::from(
                    info.selected_reader
                        .unwrap_or_else(|| "No smart card reader detected".to_string()),
                ));
                app.set_applet_text(SharedString::from(
                    info.applet
                        .map(|a| format!("{a:?}"))
                        .unwrap_or_else(|| "-".to_string()),
                ));
                app.set_retired_key_count(info.retired_key_count as i32);

                if let Some(first_cert) = info.certificates.first() {
                    app.set_holder_name(SharedString::from(first_cert.holder_name.clone()));
                } else if info.card_present {
                    app.set_holder_name(SharedString::from("Smart Card Inserted"));
                } else {
                    app.set_holder_name(SharedString::from("Insert DoD CAC / PIV Card"));
                }

                if let Some(ch) = info.chuid {
                    app.set_guid_text(SharedString::from(
                        ch.guid.unwrap_or_else(|| "-".to_string()),
                    ));
                    if let Some(f) = ch.fascn {
                        app.set_edipi_text(SharedString::from(f.person_identifier));
                        app.set_agency_text(SharedString::from(format!(
                            "{} ({})",
                            f.agency_code, f.poa_category
                        )));
                    }
                } else if let Some(edipi) = info.certificates.iter().find_map(|c| c.edipi.clone()) {
                    app.set_edipi_text(SharedString::from(edipi));
                }

                if let Some(ps) = info.pin_status {
                    app.set_pin_status_text(SharedString::from(ps.message));
                    let tone = if ps.locked || ps.retries_remaining == Some(1) {
                        "danger"
                    } else if ps.retries_remaining == Some(2) {
                        "warn"
                    } else {
                        "pass"
                    };
                    app.set_pin_status_tone(SharedString::from(tone));
                    app.set_pin_retries(ps.retries_remaining.map(i32::from).unwrap_or(-1));
                } else {
                    app.set_pin_status_text(SharedString::from("No card inserted"));
                    app.set_pin_status_tone(SharedString::from("neutral"));
                    app.set_pin_retries(-1);
                }

                let cert_rows: Vec<CertRow> = info
                    .certificates
                    .into_iter()
                    .map(|c| CertRow {
                        slot: SharedString::from(c.slot),
                        label: SharedString::from(c.label),
                        holder: SharedString::from(c.holder_name),
                        edipi: SharedString::from(c.edipi.unwrap_or_else(|| "-".to_string())),
                        issuer: SharedString::from(c.issuer_cn),
                        expires: SharedString::from(c.not_after_utc),
                    })
                    .collect();
                app.set_certificates(ModelRc::from(Rc::new(VecModel::from(cert_rows))));
            }

            if let Some((rep, _, _)) = pki_res {
                app.set_pki_version(SharedString::from(rep.bundle_version));
                app.set_pki_valid_roots(rep.valid_roots as i32);
                app.set_pki_valid_intermediates(rep.valid_intermediates as i32);
                app.set_os_trust_installed(rep.system_trust_installed);
                app.set_sssd_ca_installed(rep.sssd_ca_db_installed);
            }

            app.set_desktop_pkcs11(SharedString::from(
                desktop
                    .pkcs11_module
                    .unwrap_or_else(|| "Not detected".to_string()),
            ));
            let browser_rows: Vec<BrowserRow> = desktop
                .browsers
                .into_iter()
                .map(|b| {
                    let (status, tone) = if b.pkcs11_registered && b.dod_roots_present {
                        ("Ready (CAC + Roots)", "pass")
                    } else if b.pkcs11_registered {
                        ("PKCS#11 Only", "warn")
                    } else {
                        ("Not Configured", "neutral")
                    };
                    BrowserRow {
                        name: SharedString::from(b.browser),
                        path: SharedString::from(b.db_path),
                        status: SharedString::from(status),
                        tone: SharedString::from(tone),
                    }
                })
                .collect();
            app.set_desktop_browsers(ModelRc::from(Rc::new(VecModel::from(browser_rows))));
            app.set_omnissa_installed(desktop.omnissa.installed);
            app.set_omnissa_summary(SharedString::from(desktop.omnissa.detail));
            app.set_lock_on_removal_enabled(desktop.lock_on_removal.enabled);
            app.set_lock_on_removal_detail(SharedString::from(format!(
                "{} ({})",
                desktop.lock_on_removal.current_value, desktop.lock_on_removal.desktop_env
            )));

            app.set_doctor_healthy(doctor.healthy);
            app.set_doctor_pass(doctor.pass_count as i32);
            app.set_doctor_warn(doctor.warn_count as i32);
            app.set_doctor_fail(doctor.fail_count as i32);
            let check_rows: Vec<CheckRow> = doctor
                .checks
                .into_iter()
                .map(|c| {
                    let (st, tone) = match c.status {
                        CheckStatus::Pass => ("PASS", "pass"),
                        CheckStatus::Warn => ("WARN", "warn"),
                        CheckStatus::Fail => ("FAIL", "danger"),
                        CheckStatus::Info => ("INFO", "info"),
                    };
                    CheckRow {
                        id: SharedString::from(c.id),
                        category: SharedString::from(c.category),
                        status: SharedString::from(st),
                        tone: SharedString::from(tone),
                        summary: SharedString::from(c.summary),
                    }
                })
                .collect();
            app.set_doctor_checks(ModelRc::from(Rc::new(VecModel::from(check_rows))));

            if let Some(a) = audit {
                app.set_audit_valid(a.valid);
                app.set_audit_records(a.record_count as i32);
                app.set_audit_head_hash(SharedString::from(a.head_hash));
            }
        });
    });
}
