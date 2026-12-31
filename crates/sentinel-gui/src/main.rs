//! Sentinel Desktop GUI (`sentinel-gui`, packaged separately as `sentinel`).
//!
//! Fast-starting native Rust + Slint ActivClient interface and Zero Trust PKCS#11
//! SSH agent controller built on top of `sentinel-core`.
//!
//! Startup and UX invariants:
//! - Main UI thread paints immediately (< 50ms): zero blocking PC/SC, PKCS#11,
//!   or OpenSSL subprocesses before `ui.run()`.
//! - Progressive background load reads ONLY the smart card first (~300ms) and
//!   updates My Card + Certificates immediately, then starts the Zero Trust Agent
//!   without PC/SC lock contention.
//! - Admin diagnostics (`inspect_pki_bundle`, `inspect_desktop_status`, `run_doctor`)
//!   load lazily only when the user enables Admin Tools.
//! - On GNOME/KDE Wayland, Zero Trust CAC PIN challenges use the OS privileged
//!   system prompter (`pinentry-gnome3` / `pinentry-qt`) so the PIN dialog pops
//!   directly on top of terminals with immediate keyboard focus; falls back to a
//!   compact standalone `PinChallengeDialog` Slint window (`400x204`, crisp vector dots).

use sentinel_core::agent::{
    ActivityEventFn, AgentActivityEvent, AgentConfig, AgentSignPrompt, PinPromptFn,
    ZeroTrustAgentHandle, default_agent_socket_path, find_system_pinentry_binary,
    prompt_pin_via_system_pinentry, start_zero_trust_agent,
};
use sentinel_core::audit::AuditSink;
use sentinel_core::card::{
    CardWatchEvent, CardWatcherHandle, change_card_pin, inspect_card, start_card_watcher,
};
use sentinel_core::desktop::{
    configure_browsers_nss, configure_lock_on_removal, inspect_desktop_status,
    inspect_lock_on_removal, lock_current_session,
};
use sentinel_core::doctor::{CheckStatus, run_doctor};
use sentinel_core::platform::{PathLayout, detect_platform};
use sentinel_core::security::{PinBuffer, constant_time_eq};
use sentinel_core::ssh::{export_ssh_public_keys, init_ssh_client_with_agent};
use sentinel_core::trust::inspect_pki_bundle;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};

slint::include_modules!();

thread_local! {
    static ACTIVE_PIN_DIALOG: RefCell<Option<PinChallengeDialog>> = const { RefCell::new(None) };
}

struct GuiController {
    agent_handle: Mutex<Option<ZeroTrustAgentHandle>>,
    card_watcher: Mutex<Option<CardWatcherHandle>>,
    lock_on_removal_enabled: AtomicBool,
    pin_prompt_lock: Mutex<()>,
    events: Mutex<Vec<AgentActivityEvent>>,
    socket_path: PathBuf,
    paths: PathLayout,
    home_dir: PathBuf,
}

fn main() -> Result<(), slint::PlatformError> {
    let ui = SentinelApp::new()?;
    // Bind Wayland xdg_toplevel app_id and X11 WM_CLASS to sentinel-gui.desktop
    // before ui.run() shows the window so GNOME/KDE docks render the Sentinel icon.
    let _ = slint::set_xdg_app_id("sentinel-gui");
    let paths = PathLayout::resolve_default();
    let socket_path = default_agent_socket_path();
    let home_dir = std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    let has_sys_pinentry = find_system_pinentry_binary().is_some();

    ui.set_agent_socket(SharedString::from(socket_path.to_string_lossy().as_ref()));
    ui.set_agent_pin_timeout(0);
    ui.set_system_prompter_active(has_sys_pinentry);

    let ctrl = Arc::new(GuiController {
        agent_handle: Mutex::new(None),
        card_watcher: Mutex::new(None),
        lock_on_removal_enabled: AtomicBool::new(false),
        pin_prompt_lock: Mutex::new(()),
        events: Mutex::new(Vec::new()),
        socket_path,
        paths,
        home_dir,
    });

    // Non-blocking startup worker: read card FIRST (~300ms), update UI immediately,
    // read live lock-on-removal state, start Zero Trust Agent, then start 0%-CPU
    // PC/SC hotplug watcher for live insert/removal and screen lock on card pull.
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        std::thread::spawn(move || {
            refresh_card_sync(weak.clone());
            let lock_status = inspect_lock_on_removal();
            c.lock_on_removal_enabled
                .store(lock_status.enabled, Ordering::SeqCst);
            let w_lock = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = w_lock.upgrade() {
                    app.set_lock_on_removal_enabled(lock_status.enabled);
                    app.set_lock_on_removal_detail(SharedString::from(format!(
                        "{} ({})",
                        lock_status.current_value, lock_status.desktop_env
                    )));
                }
            });
            start_agent_for_gui_sync(weak.clone(), Arc::clone(&c), 0);
            start_hotplug_watcher(weak, c);
        });
    }

    // Fast card-only refresh button
    {
        let weak = ui.as_weak();
        ui.on_refresh_card(move || {
            if let Some(app) = weak.upgrade() {
                app.set_loading_card(true);
            }
            let w = weak.clone();
            std::thread::spawn(move || refresh_card_sync(w));
        });
    }

    // Lazy Admin Tools toggle (loads PKI / Workstation / 14-check Doctor only when enabled)
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_toggle_admin_mode(move || {
            if let Some(app) = weak.upgrade() {
                let next = !app.get_admin_mode();
                app.set_admin_mode(next);
                if !next && app.get_active_tab() > 2 {
                    app.set_active_tab(0);
                }
                if next && !app.get_admin_data_loaded() {
                    let w = weak.clone();
                    let c2 = Arc::clone(&c);
                    std::thread::spawn(move || refresh_admin_sync(w, c2));
                }
            }
        });
    }

    // Explicit Admin Data Refresh
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_refresh_admin_data(move || {
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || refresh_admin_sync(w, c2));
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
                                app.set_exported_ssh_key(SharedString::from(
                                    exp.public_keys.join("\n"),
                                ));
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(format!(
                                    "Exported {} CAC public key(s).",
                                    exp.public_keys.len()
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
                        "Zero Trust Agent stopped and PIN cache scrubbed.",
                    ));
                }
            } else {
                let timeout = weak
                    .upgrade()
                    .map(|a| a.get_agent_pin_timeout().max(0) as u64)
                    .unwrap_or(0);
                let w = weak.clone();
                let c2 = Arc::clone(&c);
                std::thread::spawn(move || start_agent_for_gui_sync(w, c2, timeout));
            }
        });
    }

    // Update Zero Trust PIN timeout (0s / 60s / 300s)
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
                    "PIN policy: prompt on every SSH login and every sudo.".to_string()
                } else {
                    format!("PIN timer set to {clean} seconds.")
                };
                app.set_banner_text(SharedString::from(msg));
            }
        });
    }

    // Lock Card Now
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
                    "PIN cache scrubbed. Next SSH or sudo action requires your CAC PIN.",
                ));
            }
        });
    }

    // Route host through Sentinel Zero Trust Agent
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
                                    "{} (routed via Sentinel Zero Trust Agent)",
                                    r.message
                                )));
                            }
                            Err(e) => {
                                app.set_banner_tone(SharedString::from("danger"));
                                app.set_banner_text(SharedString::from(format!(
                                    "Host setup failed: {e}"
                                )));
                            }
                        }
                    }
                });
            });
        });
    }

    // Track crisp vector dot counts in Change PIN fields
    {
        let weak = ui.as_weak();
        ui.on_change_pin_field_edited(move |idx, text| {
            let count = text.chars().count() as i32;
            if let Some(app) = weak.upgrade() {
                match idx {
                    0 => app.set_old_pin_dots(count),
                    1 => app.set_new_pin_dots(count),
                    2 => app.set_confirm_pin_dots(count),
                    _ => {}
                }
            }
        });
    }

    // Smart Card Change PIN submission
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
            std::thread::spawn(move || {
                let res = change_card_pin(&old_pin, &new_pin, None, false, &audit);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        match res {
                            Ok(r) if r.ok => {
                                app.set_change_pin_open(false);
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(r.message));
                                let w2 = w.clone();
                                std::thread::spawn(move || refresh_card_sync(w2));
                            }
                            Ok(r) => app.set_change_pin_error(SharedString::from(r.message)),
                            Err(e) => app.set_change_pin_error(SharedString::from(e.to_string())),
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
            if let Some(app) = weak.upgrade() {
                app.set_configuring_browsers(true);
            }
            let home = c.home_dir.clone();
            let roots = resolve_dod_roots_dir(&c.paths);
            let audit = AuditSink::new(c.paths.audit_log.clone());
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let res = configure_browsers_nss(&home, &roots, &audit, false);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        app.set_configuring_browsers(false);
                        match res {
                            Ok(r) => {
                                let tone = if r.warnings.is_empty() {
                                    "pass"
                                } else {
                                    "warn"
                                };
                                app.set_banner_tone(SharedString::from(tone));
                                app.set_banner_text(SharedString::from(r.message));
                                let w2 = w.clone();
                                std::thread::spawn(move || refresh_admin_sync(w2, c2));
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

    // Toggle Lock-on-CAC-Removal
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_toggle_lock_on_removal(move || {
            let currently_enabled = weak
                .upgrade()
                .map(|a| {
                    a.set_toggling_lock(true);
                    a.get_lock_on_removal_enabled()
                })
                .unwrap_or(false);
            let next_enable = !currently_enabled;
            let audit = AuditSink::new(c.paths.audit_log.clone());
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let res = configure_lock_on_removal(next_enable, &audit, false);
                let live_status = inspect_lock_on_removal();
                if res.is_ok() {
                    c2.lock_on_removal_enabled
                        .store(next_enable, Ordering::SeqCst);
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        app.set_toggling_lock(false);
                        match res {
                            Ok(r) => {
                                app.set_lock_on_removal_enabled(next_enable);
                                app.set_lock_on_removal_detail(SharedString::from(format!(
                                    "{} ({})",
                                    live_status.current_value, live_status.desktop_env
                                )));
                                let tone = if r.warnings.is_empty() {
                                    "pass"
                                } else {
                                    "warn"
                                };
                                app.set_banner_tone(SharedString::from(tone));
                                app.set_banner_text(SharedString::from(r.message));
                            }
                            Err(e) => {
                                app.set_banner_tone(SharedString::from("danger"));
                                app.set_banner_text(SharedString::from(format!(
                                    "Lock-on-removal failed: {e}"
                                )));
                            }
                        }
                    }
                });
            });
        });
    }

    let run_res = ui.run();

    if let Ok(mut guard) = ctrl.card_watcher.lock() {
        if let Some(w) = guard.take() {
            w.stop();
        }
    }
    if let Ok(mut guard) = ctrl.agent_handle.lock() {
        if let Some(h) = guard.take() {
            h.stop();
        }
    }
    run_res
}

fn resolve_dod_roots_dir(paths: &PathLayout) -> PathBuf {
    let default_roots = paths.pki_dir.join("dod").join("roots");
    if default_roots.is_dir() {
        return default_roots;
    }
    // Support running from the development build tree even when launched from the app menu (CWD=$HOME).
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            let cand = ancestor.join("pki").join("dod").join("roots");
            if cand.is_dir() {
                return cand;
            }
        }
    }
    default_roots
}

fn start_hotplug_watcher(weak: slint::Weak<SentinelApp>, ctrl: Arc<GuiController>) {
    let w_cb = weak.clone();
    let c_cb = Arc::clone(&ctrl);
    if let Ok(handle) = start_card_watcher(move |ev| match ev {
        CardWatchEvent::Inserted { .. } => {
            let w_ui = w_cb.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = w_ui.upgrade() {
                    app.set_loading_card(true);
                }
            });
            refresh_card_sync(w_cb.clone());
        }
        CardWatchEvent::Removed { .. } => {
            // Immediately zeroize all cached per-host Zero Trust PINs when the CAC is pulled.
            if let Ok(guard) = c_cb.agent_handle.lock() {
                if let Some(agent) = guard.as_ref() {
                    agent.lock_now();
                }
            }
            if c_cb.lock_on_removal_enabled.load(Ordering::SeqCst) {
                let _ = lock_current_session();
            }
            refresh_card_sync(w_cb.clone());
        }
    }) {
        if let Ok(mut guard) = ctrl.card_watcher.lock() {
            *guard = Some(handle);
        }
    }
}

fn start_agent_for_gui_sync(
    weak: slint::Weak<SentinelApp>,
    ctrl: Arc<GuiController>,
    timeout: u64,
) {
    let c_prompt = Arc::clone(&ctrl);

    let pin_prompt: PinPromptFn = Arc::new(move |req: &AgentSignPrompt| {
        let _seq_guard = c_prompt.pin_prompt_lock.lock().map_err(|_| {
            sentinel_core::error::SentinelError::Security("prompt lock poisoned".into())
        })?;

        // Prefer OS privileged system-modal prompter (`pinentry-gnome3` / `pinentry-qt`)
        // so the PIN box ALWAYS pops directly on top of active terminals on Wayland.
        if find_system_pinentry_binary().is_some() {
            if let Ok(res) = prompt_pin_via_system_pinentry(req) {
                return Ok(res);
            }
        }

        // Universal fallback: spawn a compact standalone Slint PinChallengeDialog (400x204,
        // always-on-top, crisp vector circle dots, auto-focused input).
        let (tx, rx) = mpsc::sync_channel::<Option<PinBuffer>>(1);
        let tx_cell = Arc::new(Mutex::new(Some(tx)));

        let key_label = req.key_label.clone();
        let algo = req.algorithm.clone();
        let target_host = req.target_host.clone().unwrap_or_default();
        let warn_msg = if req.final_try_warning {
            "WARNING: FINAL PIN ATTEMPT REMAINING.".to_string()
        } else if req.retries_low_warning {
            "Notice: Smart card PIN retry count is low.".to_string()
        } else {
            String::new()
        };

        let _ = slint::invoke_from_event_loop(move || {
            let Ok(dlg) = PinChallengeDialog::new() else {
                if let Ok(mut g) = tx_cell.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(None);
                    }
                }
                return;
            };
            dlg.set_key_label(SharedString::from(key_label));
            dlg.set_algorithm(SharedString::from(algo));
            dlg.set_target_host(SharedString::from(target_host));
            dlg.set_warning_text(SharedString::from(warn_msg));

            let dlg_w1 = dlg.as_weak();
            dlg.on_pin_edited(move |t| {
                if let Some(d) = dlg_w1.upgrade() {
                    d.set_pin_dots(t.chars().count() as i32);
                }
            });

            let tx_ok = Arc::clone(&tx_cell);
            let dlg_w2 = dlg.as_weak();
            dlg.on_approve(move |pin_str| {
                let pin_buf = PinBuffer::from_bytes(pin_str.as_bytes().to_vec());
                if let Some(d) = dlg_w2.upgrade() {
                    d.set_pin_value(SharedString::new());
                    d.set_pin_dots(0);
                    let _ = d.hide();
                }
                if let Ok(mut g) = tx_ok.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(Some(pin_buf));
                    }
                }
                let _ = slint::invoke_from_event_loop(|| {
                    ACTIVE_PIN_DIALOG.with(|cell| {
                        let _ = cell.borrow_mut().take();
                    });
                });
            });

            let tx_no = Arc::clone(&tx_cell);
            let dlg_w3 = dlg.as_weak();
            dlg.on_deny(move || {
                if let Some(d) = dlg_w3.upgrade() {
                    d.set_pin_value(SharedString::new());
                    d.set_pin_dots(0);
                    let _ = d.hide();
                }
                if let Ok(mut g) = tx_no.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(None);
                    }
                }
                let _ = slint::invoke_from_event_loop(|| {
                    ACTIVE_PIN_DIALOG.with(|cell| {
                        let _ = cell.borrow_mut().take();
                    });
                });
            });

            let tx_close = Arc::clone(&tx_cell);
            dlg.window().on_close_requested(move || {
                if let Ok(mut g) = tx_close.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(None);
                    }
                }
                let _ = slint::invoke_from_event_loop(|| {
                    ACTIVE_PIN_DIALOG.with(|cell| {
                        let _ = cell.borrow_mut().take();
                    });
                });
                slint::CloseRequestResponse::HideWindow
            });

            let _ = dlg.show();
            dlg.invoke_focus_pin();
            ACTIVE_PIN_DIALOG.with(|cell| {
                *cell.borrow_mut() = Some(dlg);
            });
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
    let res = start_zero_trust_agent(cfg, pin_prompt, Some(on_event), audit);
    match res {
        Ok(handle) => {
            if let Ok(mut g) = ctrl.agent_handle.lock() {
                *g = Some(handle);
            }
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_agent_running(true);
                    app.set_agent_pin_timeout(timeout as i32);
                }
            });
        }
        Err(e) => {
            let err_s = e.to_string();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_agent_running(false);
                    app.set_banner_tone(SharedString::from("warn"));
                    app.set_banner_text(SharedString::from(format!(
                        "Zero Trust Agent could not start: {err_s}"
                    )));
                }
            });
        }
    }
}

/// Fast card-only refresh (~300ms): reads ONLY PC/SC card state and updates UI immediately.
fn refresh_card_sync(weak: slint::Weak<SentinelApp>) {
    let card_res = inspect_card(None).ok();
    let _ = slint::invoke_from_event_loop(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        app.set_loading_card(false);

        if let Some(info) = card_res {
            app.set_reader_count(info.readers.len() as i32);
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
                app.set_holder_name(SharedString::from("Insert DoD CAC"));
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
            } else {
                app.set_edipi_text(SharedString::from("-"));
                app.set_agency_text(SharedString::from("-"));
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
            } else {
                app.set_pin_status_text(SharedString::from("No card"));
                app.set_pin_status_tone(SharedString::from("neutral"));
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
        } else {
            app.set_card_present(false);
            app.set_holder_name(SharedString::from("Insert DoD CAC"));
            app.set_reader_name(SharedString::from("PC/SC service unavailable"));
            app.set_pin_status_text(SharedString::from("Unavailable"));
            app.set_pin_status_tone(SharedString::from("warn"));
        }
    });
}

/// Lazy admin refresh: runs PKI verification, browser/Omnissa scan, 14-check doctor, and audit
/// verification ONLY when the user opens Admin Tools.
fn refresh_admin_sync(weak: slint::Weak<SentinelApp>, ctrl: Arc<GuiController>) {
    let platform = detect_platform();
    let pki_dir = resolve_dod_roots_dir(&ctrl.paths)
        .parent()
        .map(PathBuf::from)
        .unwrap_or_else(|| ctrl.paths.pki_dir.join("dod"));
    let pki_res = inspect_pki_bundle(&pki_dir, &platform, &ctrl.paths.sssd_ca_db, 180).ok();
    let desktop = inspect_desktop_status(&ctrl.home_dir);
    ctrl.lock_on_removal_enabled
        .store(desktop.lock_on_removal.enabled, Ordering::SeqCst);
    let doctor = run_doctor(&ctrl.paths);
    let audit = AuditSink::new(ctrl.paths.audit_log.clone())
        .verify_chain()
        .ok();

    let _ = slint::invoke_from_event_loop(move || {
        let Some(app) = weak.upgrade() else {
            return;
        };
        app.set_admin_data_loaded(true);
        app.set_platform_pretty(SharedString::from(platform.pretty_name));
        app.set_fips_enabled(platform.fips_enabled);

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
        }
    });
}
