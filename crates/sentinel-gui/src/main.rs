//! Sentinel Desktop GUI (`sentinel-gui`, packaged separately as `sentinel`).
//!
//! Fast-starting native Rust + Slint smart card manager and Zero Trust PKCS#11
//! SSH agent controller built on top of `sentinel-core`.
//!
//! Startup and UX invariants:
//! - Main UI thread paints immediately (< 50ms): zero blocking PC/SC, PKCS#11,
//!   or OpenSSL subprocesses before `ui.run()`.
//! - Progressive background load reads ONLY the smart card first (~300ms) and
//!   updates My Card + Certificates immediately, then attaches to an already-running
//!   `systemd --user` `sentinel-agent.service` over `control.sock` (or starts an
//!   in-process Zero Trust agent when running standalone).
//! - Closing the GUI window leaves an enabled `sentinel-agent.service` running
//!   uninterrupted in the background.
//! - Admin diagnostics (`inspect_pki_bundle`, `inspect_desktop_status`, `run_doctor`)
//!   load lazily only when the user enables Admin Tools.
//! - On GNOME/KDE Wayland, Zero Trust CAC PIN challenges use the OS privileged
//!   system prompter (`pinentry-gnome3` / `pinentry-qt`) so the PIN dialog pops
//!   directly on top of terminals with immediate keyboard focus; falls back to a
//!   compact standalone `PinChallengeDialog` Slint window (`400x204`, crisp vector dots).

use sentinel_core::agent::{
    ActivityEventFn, AgentActivityEvent, AgentConfig, AgentSignPrompt, PinPromptFn,
    ZeroTrustAgentHandle, default_agent_socket_path, default_control_socket_path,
    find_system_pinentry_binary, prompt_pin_via_system_pinentry, query_running_agent,
    send_agent_lock_now, send_agent_set_lock_on_removal, send_agent_set_timeout, send_agent_stop,
    start_zero_trust_agent,
};
use sentinel_core::audit::{AuditPhase, AuditSink};
use sentinel_core::card::{
    CardWatchEvent, CardWatcherHandle, change_card_pin, inspect_card, start_card_watcher,
};
use sentinel_core::desktop::{
    configure_browsers_nss, configure_lock_on_removal, control_user_agent_service,
    inspect_desktop_status, inspect_lock_on_removal, inspect_user_agent_service,
    install_user_agent_service, lock_current_session, remove_user_agent_service,
};
use sentinel_core::doctor::{CheckStatus, run_doctor};
use sentinel_core::platform::{PathLayout, current_euid, detect_platform};
use sentinel_core::security::{PinBuffer, constant_time_eq};
use sentinel_core::ssh::{export_ssh_public_keys, init_ssh_client_with_agent};
use sentinel_core::trust::inspect_pki_bundle;
use slint::{ComponentHandle, ModelRc, SharedString, Timer, TimerMode, VecModel};
use std::cell::RefCell;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::Duration;

slint::include_modules!();

thread_local! {
    static ACTIVE_PIN_DIALOG: RefCell<Option<PinChallengeDialog>> = const { RefCell::new(None) };
}

struct GuiController {
    agent_handle: Mutex<Option<ZeroTrustAgentHandle>>,
    external_agent_attached: AtomicBool,
    lifecycle_lock: Mutex<()>,
    agent_epoch: AtomicU64,
    sync_in_flight: AtomicBool,
    card_refresh_lock: Mutex<()>,
    card_refresh_seq: AtomicU64,
    card_watcher: Mutex<Option<CardWatcherHandle>>,
    lock_on_removal_enabled: AtomicBool,
    pin_prompt_lock: Mutex<()>,
    events: Mutex<Vec<AgentActivityEvent>>,
    socket_path: PathBuf,
    control_path: PathBuf,
    paths: PathLayout,
    home_dir: PathBuf,
}

struct SyncInFlightGuard(Arc<GuiController>);

impl Drop for SyncInFlightGuard {
    fn drop(&mut self) {
        self.0.sync_in_flight.store(false, Ordering::SeqCst);
    }
}

fn main() -> Result<(), slint::PlatformError> {
    let Some(home_dir) = std::env::var_os("HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    else {
        eprintln!(
            "sentinel-gui: HOME environment variable is unset; refusing to operate on current working directory"
        );
        std::process::exit(1);
    };

    let ui = SentinelApp::new()?;
    // Bind Wayland xdg_toplevel app_id and X11 WM_CLASS to sentinel-gui.desktop
    // before ui.run() shows the window so GNOME/KDE docks render the Sentinel icon.
    let _ = slint::set_xdg_app_id("sentinel-gui");
    let paths = PathLayout::resolve_default();
    let socket_path = default_agent_socket_path();
    let control_path = default_control_socket_path();
    let has_sys_pinentry = find_system_pinentry_binary().is_some();

    ui.set_app_version(SharedString::from(env!("CARGO_PKG_VERSION")));
    ui.set_agent_socket(SharedString::from(socket_path.to_string_lossy().as_ref()));
    ui.set_agent_pin_timeout(0);
    ui.set_system_prompter_active(has_sys_pinentry);

    let ctrl = Arc::new(GuiController {
        agent_handle: Mutex::new(None),
        external_agent_attached: AtomicBool::new(false),
        lifecycle_lock: Mutex::new(()),
        agent_epoch: AtomicU64::new(0),
        sync_in_flight: AtomicBool::new(false),
        card_refresh_lock: Mutex::new(()),
        card_refresh_seq: AtomicU64::new(0),
        card_watcher: Mutex::new(None),
        lock_on_removal_enabled: AtomicBool::new(false),
        pin_prompt_lock: Mutex::new(()),
        events: Mutex::new(Vec::new()),
        socket_path,
        control_path,
        paths,
        home_dir,
    });

    // Non-blocking startup worker:
    // 1) Read smart card FIRST (~300ms) -> paint My Card + Certificates immediately.
    // 2) Read live lock-on-removal & systemd user service status (~10ms).
    // 3) Attach to running background `sentinel-agent.service` over `control.sock`, OR start
    //    an in-process Zero Trust agent when running standalone.
    // 4) Start 0%-CPU PC/SC hotplug watcher for live card insert/removal updates.
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        std::thread::spawn(move || {
            refresh_card_sync(weak.clone(), Arc::clone(&c));

            let lock_status = inspect_lock_on_removal();
            c.lock_on_removal_enabled
                .store(lock_status.enabled, Ordering::SeqCst);
            let svc_status = inspect_user_agent_service(&c.home_dir);

            let w_meta = weak.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = w_meta.upgrade() {
                    app.set_lock_on_removal_enabled(lock_status.enabled);
                    app.set_lock_on_removal_detail(SharedString::from(format!(
                        "{} ({})",
                        lock_status.current_value, lock_status.desktop_env
                    )));
                    app.set_autostart_enabled(svc_status.enabled);
                    app.set_autostart_active(svc_status.active);
                    app.set_autostart_detail(SharedString::from(svc_status.detail));
                }
            });

            {
                let _life = c.lifecycle_lock.lock();
                if let Some(status) = query_running_agent(&c.control_path) {
                    c.external_agent_attached.store(true, Ordering::SeqCst);
                    c.lock_on_removal_enabled
                        .store(status.lock_on_removal, Ordering::SeqCst);
                    apply_external_agent_status(weak.clone(), status);
                } else {
                    start_agent_for_gui_sync(weak.clone(), Arc::clone(&c), 0);
                }
            }
            start_hotplug_watcher(weak, c);
        });
    }

    // Periodic lightweight sync (every 2s) with single-flight + epoch guard so background
    // SSH / sudo events stay live, systemd restarts re-attach cleanly, and stale polls
    // never overwrite an in-flight start/stop transition.
    let sync_timer = Timer::default();
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        sync_timer.start(TimerMode::Repeated, Duration::from_secs(2), move || {
            if c.sync_in_flight
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_err()
            {
                return;
            }
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let _guard = SyncInFlightGuard(Arc::clone(&c2));
                let epoch_before = c2.agent_epoch.load(Ordering::SeqCst);
                let attached = c2.external_agent_attached.load(Ordering::SeqCst);
                let local_running = c2.agent_handle.lock().map(|g| g.is_some()).unwrap_or(false);

                if attached {
                    let polled = query_running_agent(&c2.control_path);
                    if c2.agent_epoch.load(Ordering::SeqCst) != epoch_before {
                        return;
                    }
                    if let Some(st) = polled {
                        c2.lock_on_removal_enabled
                            .store(st.lock_on_removal, Ordering::SeqCst);
                        apply_external_agent_status(w, st);
                    } else {
                        c2.external_agent_attached.store(false, Ordering::SeqCst);
                        let svc = inspect_user_agent_service(&c2.home_dir);
                        if c2.agent_epoch.load(Ordering::SeqCst) != epoch_before {
                            return;
                        }
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(app) = w.upgrade() {
                                app.set_agent_running(false);
                                app.set_agent_attached_service(false);
                                app.set_autostart_enabled(svc.enabled);
                                app.set_autostart_active(svc.active);
                                app.set_autostart_detail(SharedString::from(svc.detail));
                            }
                        });
                    }
                } else if !local_running {
                    // Re-attach cleanly if `systemd --user` restarted `sentinel-agent.service`
                    // (e.g. after `RestartSec=2`) or an admin started it outside the GUI.
                    if let Some(st) = query_running_agent(&c2.control_path) {
                        let svc = inspect_user_agent_service(&c2.home_dir);
                        if c2.agent_epoch.load(Ordering::SeqCst) != epoch_before {
                            return;
                        }
                        c2.external_agent_attached.store(true, Ordering::SeqCst);
                        c2.lock_on_removal_enabled
                            .store(st.lock_on_removal, Ordering::SeqCst);
                        let w_svc = w.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(app) = w_svc.upgrade() {
                                app.set_autostart_enabled(svc.enabled);
                                app.set_autostart_active(svc.active);
                                app.set_autostart_detail(SharedString::from(svc.detail));
                            }
                        });
                        apply_external_agent_status(w, st);
                    }
                }
            });
        });
    }

    // Fast card-only refresh button
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_refresh_card(move || {
            if let Some(app) = weak.upgrade() {
                app.set_loading_card(true);
            }
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || refresh_card_sync(w, c2));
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

    // Start / Stop Zero Trust SSH Agent (serialized via lifecycle_lock; handles systemd
    // service, manual external CLI agent, and in-process agent cleanly).
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_toggle_agent(move || {
            let timeout = weak
                .upgrade()
                .map(|a| a.get_agent_pin_timeout().max(0) as u64)
                .unwrap_or(0);
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let _life = c2.lifecycle_lock.lock();
                c2.agent_epoch.fetch_add(1, Ordering::SeqCst);

                let attached = c2.external_agent_attached.load(Ordering::SeqCst);
                let local_running = c2.agent_handle.lock().map(|g| g.is_some()).unwrap_or(false);

                if attached {
                    let svc_before = inspect_user_agent_service(&c2.home_dir);
                    let stop_res = if svc_before.active {
                        control_user_agent_service(false)
                    } else {
                        send_agent_stop(&c2.control_path)
                    };
                    let still_running = query_running_agent(&c2.control_path).is_some();
                    if stop_res.is_ok() || !still_running {
                        c2.external_agent_attached.store(false, Ordering::SeqCst);
                    }
                    let svc_after = inspect_user_agent_service(&c2.home_dir);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = w.upgrade() {
                            app.set_agent_running(still_running);
                            app.set_agent_attached_service(still_running);
                            app.set_autostart_enabled(svc_after.enabled);
                            app.set_autostart_active(svc_after.active);
                            app.set_autostart_detail(SharedString::from(svc_after.detail));
                            match stop_res {
                                Ok(()) => {
                                    app.set_banner_tone(SharedString::from("info"));
                                    app.set_banner_text(SharedString::from(
                                        "Background Zero Trust Agent stopped and PIN cache scrubbed.",
                                    ));
                                }
                                Err(e) => {
                                    app.set_banner_tone(SharedString::from("warn"));
                                    app.set_banner_text(SharedString::from(format!(
                                        "Could not stop background agent: {e}"
                                    )));
                                }
                            }
                        }
                    });
                } else if local_running {
                    if let Ok(mut guard) = c2.agent_handle.lock() {
                        if let Some(h) = guard.take() {
                            h.stop();
                        }
                    }
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = w.upgrade() {
                            app.set_agent_running(false);
                            app.set_agent_attached_service(false);
                            app.set_banner_tone(SharedString::from("info"));
                            app.set_banner_text(SharedString::from(
                                "Zero Trust Agent stopped and PIN cache scrubbed.",
                            ));
                        }
                    });
                } else if let Some(st) = query_running_agent(&c2.control_path) {
                    c2.external_agent_attached.store(true, Ordering::SeqCst);
                    c2.lock_on_removal_enabled
                        .store(st.lock_on_removal, Ordering::SeqCst);
                    apply_external_agent_status(w, st);
                } else {
                    let svc = inspect_user_agent_service(&c2.home_dir);
                    if svc.enabled && control_user_agent_service(true).is_ok() {
                        let mut attached_now = false;
                        for _ in 0..20 {
                            if let Some(st) = query_running_agent(&c2.control_path) {
                                c2.external_agent_attached.store(true, Ordering::SeqCst);
                                c2.lock_on_removal_enabled
                                    .store(st.lock_on_removal, Ordering::SeqCst);
                                apply_external_agent_status(w.clone(), st);
                                attached_now = true;
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(150));
                        }
                        let svc_after = inspect_user_agent_service(&c2.home_dir);
                        let w_svc = w.clone();
                        let _ = slint::invoke_from_event_loop(move || {
                            if let Some(app) = w_svc.upgrade() {
                                app.set_autostart_enabled(svc_after.enabled);
                                app.set_autostart_active(svc_after.active);
                                app.set_autostart_detail(SharedString::from(svc_after.detail));
                            }
                        });
                        if !attached_now {
                            start_agent_for_gui_sync(w, Arc::clone(&c2), timeout);
                        }
                    } else {
                        start_agent_for_gui_sync(w, Arc::clone(&c2), timeout);
                    }
                }
            });
        });
    }

    // Enable / Disable `systemd --user` Auto-Start Background Agent
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_toggle_autostart(move || {
            let (currently_enabled, timeout_secs) = weak
                .upgrade()
                .map(|a| {
                    a.set_toggling_autostart(true);
                    (
                        a.get_autostart_enabled(),
                        a.get_agent_pin_timeout().max(0) as u64,
                    )
                })
                .unwrap_or((false, 0));

            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let _life = c2.lifecycle_lock.lock();
                c2.agent_epoch.fetch_add(1, Ordering::SeqCst);

                let audit = AuditSink::new(c2.paths.audit_log.clone());
                let res = if currently_enabled {
                    let r = remove_user_agent_service(&c2.home_dir, &audit, false);
                    if matches!(&r, Ok(res) if res.ok) {
                        c2.external_agent_attached.store(false, Ordering::SeqCst);
                        // Keep protection alive in-process while the GUI window stays open.
                        start_agent_for_gui_sync(w.clone(), Arc::clone(&c2), timeout_secs);
                    } else if let Some(st) = query_running_agent(&c2.control_path) {
                        c2.external_agent_attached.store(true, Ordering::SeqCst);
                        apply_external_agent_status(w.clone(), st);
                    }
                    r
                } else {
                    // Release our in-process agent socket BEFORE systemd starts the background daemon.
                    if let Ok(mut guard) = c2.agent_handle.lock() {
                        if let Some(h) = guard.take() {
                            h.stop();
                        }
                    }
                    let cli_bin = resolve_sentinel_cli_binary();
                    let r = install_user_agent_service(
                        &cli_bin,
                        timeout_secs,
                        &c2.home_dir,
                        &audit,
                        false,
                    );
                    if matches!(&r, Ok(res) if res.ok) {
                        // Briefly wait for the systemd background daemon control.sock to come up.
                        let mut attached = false;
                        for _ in 0..20 {
                            if let Some(st) = query_running_agent(&c2.control_path) {
                                c2.external_agent_attached.store(true, Ordering::SeqCst);
                                c2.lock_on_removal_enabled
                                    .store(st.lock_on_removal, Ordering::SeqCst);
                                apply_external_agent_status(w.clone(), st);
                                attached = true;
                                break;
                            }
                            std::thread::sleep(Duration::from_millis(150));
                        }
                        if !attached {
                            start_agent_for_gui_sync(w.clone(), Arc::clone(&c2), timeout_secs);
                        }
                    } else {
                        start_agent_for_gui_sync(w.clone(), Arc::clone(&c2), timeout_secs);
                    }
                    r
                };

                let svc = inspect_user_agent_service(&c2.home_dir);
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        app.set_toggling_autostart(false);
                        app.set_autostart_enabled(svc.enabled);
                        app.set_autostart_active(svc.active);
                        app.set_autostart_detail(SharedString::from(svc.detail));
                        match res {
                            Ok(r) => {
                                let tone = if !r.ok {
                                    "danger"
                                } else if r.warnings.is_empty() {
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
                                    "Background service setup failed: {e}"
                                )));
                            }
                        }
                    }
                });
            });
        });
    }

    // Update Zero Trust PIN timeout (0s / 60s / 300s)
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_set_agent_timeout(move |secs| {
            let clean = secs.max(0) as u64;
            if c.external_agent_attached.load(Ordering::SeqCst) {
                let w = weak.clone();
                let c2 = Arc::clone(&c);
                std::thread::spawn(move || {
                    let res = send_agent_set_timeout(&c2.control_path, clean);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = w.upgrade() {
                            match res {
                                Ok(_) => {
                                    app.set_agent_pin_timeout(clean as i32);
                                    app.set_banner_tone(SharedString::from("info"));
                                    let msg = if clean == 0 {
                                        "PIN policy: prompt on every SSH login and every sudo."
                                            .to_string()
                                    } else {
                                        format!(
                                            "Per-server PIN timer set to {clean} seconds on background service."
                                        )
                                    };
                                    app.set_banner_text(SharedString::from(msg));
                                }
                                Err(e) => {
                                    app.set_banner_tone(SharedString::from("warn"));
                                    app.set_banner_text(SharedString::from(format!(
                                        "Timer ceiling enforced by background agent ({e}). Disable and re-enable Auto-Start with the desired timer to raise the ceiling."
                                    )));
                                }
                            }
                        }
                    });
                });
                return;
            }

            if let Ok(guard) = c.agent_handle.lock() {
                if let Some(h) = guard.as_ref() {
                    h.set_pin_timeout_secs(clean);
                }
            }
            if let Some(app) = weak.upgrade() {
                app.set_agent_pin_timeout(clean as i32);
                app.set_banner_tone(SharedString::from("info"));
                let msg = if clean == 0 {
                    "PIN policy: prompt on every SSH login and every sudo.".to_string()
                } else {
                    format!("Per-server PIN timer set to {clean} seconds.")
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
            if c.external_agent_attached.load(Ordering::SeqCst) {
                let w = weak.clone();
                let c2 = Arc::clone(&c);
                std::thread::spawn(move || {
                    let res = send_agent_lock_now(&c2.control_path);
                    let _ = slint::invoke_from_event_loop(move || {
                        if let Some(app) = w.upgrade() {
                            match res {
                                Ok(()) => {
                                    app.set_banner_tone(SharedString::from("pass"));
                                    app.set_banner_text(SharedString::from(
                                        "PIN cache scrubbed on background service. Next SSH or sudo requires your CAC PIN.",
                                    ));
                                }
                                Err(e) => {
                                    app.set_banner_tone(SharedString::from("danger"));
                                    app.set_banner_text(SharedString::from(format!(
                                        "Could not scrub background agent cache: {e}"
                                    )));
                                }
                            }
                        }
                    });
                });
                return;
            }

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

    // Smart Card Change PIN submission (guarded against double-submit; scrubs cached agent PIN)
    {
        let weak = ui.as_weak();
        let c = Arc::clone(&ctrl);
        ui.on_submit_change_pin(move |old_s, new_s, confirm_s| {
            if let Some(app) = weak.upgrade() {
                if app.get_changing_pin() {
                    return;
                }
                app.set_change_pin_error(SharedString::new());
            }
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
            if let Some(app) = weak.upgrade() {
                app.set_changing_pin(true);
            }
            let audit = AuditSink::new(c.paths.audit_log.clone());
            let w = weak.clone();
            let c2 = Arc::clone(&c);
            std::thread::spawn(move || {
                let res = change_card_pin(&old_pin, &new_pin, None, false, &audit);
                if matches!(&res, Ok(r) if r.ok) {
                    // Scrub any cached old PIN in both external daemon and local in-process agent.
                    if c2.external_agent_attached.load(Ordering::SeqCst) {
                        let _ = send_agent_lock_now(&c2.control_path);
                    }
                    if let Ok(guard) = c2.agent_handle.lock() {
                        if let Some(h) = guard.as_ref() {
                            h.lock_now();
                        }
                    }
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        app.set_changing_pin(false);
                        match res {
                            Ok(r) if r.ok => {
                                app.set_change_pin_open(false);
                                app.set_banner_tone(SharedString::from("pass"));
                                app.set_banner_text(SharedString::from(r.message));
                                let w2 = w.clone();
                                let c3 = Arc::clone(&c2);
                                std::thread::spawn(move || refresh_card_sync(w2, c3));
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
                let succeeded = matches!(&res, Ok(r) if r.ok);
                if succeeded {
                    c2.lock_on_removal_enabled
                        .store(next_enable, Ordering::SeqCst);
                    if c2.external_agent_attached.load(Ordering::SeqCst) {
                        let _ = send_agent_set_lock_on_removal(&c2.control_path, next_enable);
                    }
                } else {
                    c2.lock_on_removal_enabled
                        .store(live_status.enabled, Ordering::SeqCst);
                }
                let _ = slint::invoke_from_event_loop(move || {
                    if let Some(app) = w.upgrade() {
                        app.set_toggling_lock(false);
                        app.set_lock_on_removal_detail(SharedString::from(format!(
                            "{} ({})",
                            live_status.current_value, live_status.desktop_env
                        )));
                        match res {
                            Ok(r) => {
                                app.set_lock_on_removal_enabled(if r.ok {
                                    next_enable
                                } else {
                                    live_status.enabled
                                });
                                let tone = if !r.ok {
                                    "danger"
                                } else if r.warnings.is_empty() {
                                    "pass"
                                } else {
                                    "warn"
                                };
                                app.set_banner_tone(SharedString::from(tone));
                                app.set_banner_text(SharedString::from(r.message));
                            }
                            Err(e) => {
                                app.set_lock_on_removal_enabled(live_status.enabled);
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

    // Always stop our local GUI card watcher; ONLY stop an in-process agent (never kill an
    // external systemd background agent when the user simply closes the GUI window!).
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

fn apply_external_agent_status(
    weak: slint::Weak<SentinelApp>,
    status: sentinel_core::agent::AgentControlStatus,
) {
    let _ = slint::invoke_from_event_loop(move || {
        if let Some(app) = weak.upgrade() {
            app.set_agent_running(status.running);
            app.set_agent_attached_service(status.running);
            app.set_agent_pin_timeout(status.pin_timeout_secs as i32);
            app.set_lock_on_removal_enabled(status.lock_on_removal);
            let rows = events_to_rows(status.recent_events);
            app.set_agent_events(ModelRc::from(Rc::new(VecModel::from(rows))));
        }
    });
}

fn events_to_rows(events: Vec<AgentActivityEvent>) -> Vec<ActivityRow> {
    events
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
        .collect()
}

/// Verify that a candidate binary or PKI root path is a non-symlink regular file or directory
/// owned by root or the current UID, not group/world-writable, and never inside `/tmp`,
/// `/var/tmp`, or `/`.
fn is_trusted_owned_path(path: &Path, must_be_dir: bool, must_be_exec: bool) -> bool {
    if !path.is_absolute()
        || path == Path::new("/")
        || path.starts_with("/tmp")
        || path.starts_with("/var/tmp")
    {
        return false;
    }
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if must_be_dir {
        if !meta.file_type().is_dir() {
            return false;
        }
    } else if !meta.file_type().is_file() {
        return false;
    }
    let euid = current_euid();
    if meta.uid() != 0 && meta.uid() != euid {
        return false;
    }
    let mode = meta.permissions().mode();
    if (mode & 0o022) != 0 {
        return false;
    }
    if must_be_exec && (mode & 0o111) == 0 {
        return false;
    }
    let mut cur = path.parent();
    while let Some(dir) = cur {
        let Ok(dmeta) = std::fs::symlink_metadata(dir) else {
            return false;
        };
        if (dmeta.permissions().mode() & 0o022) != 0 {
            return false;
        }
        if dmeta.uid() != 0 && dmeta.uid() != euid {
            return false;
        }
        if dir == Path::new("/") {
            break;
        }
        cur = dir.parent();
    }
    true
}

fn resolve_sentinel_cli_binary() -> PathBuf {
    // 1. Prefer packaged system CLI when installed and root-verified.
    for cand in ["/usr/bin/sentinel", "/usr/local/bin/sentinel"] {
        let p = PathBuf::from(cand);
        if is_trusted_owned_path(&p, false, true) {
            return p;
        }
    }
    // 2. Fallback to repo release build next to `crates/sentinel-gui/target/release/sentinel-gui`,
    //    never walking into `/`, `/tmp`, or `/var/tmp` and verifying ownership/permissions.
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor == Path::new("/")
                || ancestor.starts_with("/tmp")
                || ancestor.starts_with("/var/tmp")
            {
                break;
            }
            let cand = ancestor.join("target").join("release").join("sentinel");
            if is_trusted_owned_path(&cand, false, true) {
                return cand;
            }
        }
    }
    PathBuf::from("/usr/bin/sentinel")
}

fn resolve_dod_roots_dir(paths: &PathLayout) -> PathBuf {
    let default_roots = paths.pki_dir.join("dod").join("roots");
    if is_trusted_owned_path(&default_roots, true, false) {
        return default_roots;
    }
    // Support running from the development build tree even when launched from the app menu (CWD=$HOME),
    // validating ownership and never walking into `/`, `/tmp`, or `/var/tmp`.
    if let Ok(exe) = std::env::current_exe() {
        for ancestor in exe.ancestors() {
            if ancestor == Path::new("/")
                || ancestor.starts_with("/tmp")
                || ancestor.starts_with("/var/tmp")
            {
                break;
            }
            let cand = ancestor.join("pki").join("dod").join("roots");
            if is_trusted_owned_path(&cand, true, false) {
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
            if let Ok(guard) = c_cb.agent_handle.lock() {
                if let Some(agent) = guard.as_ref() {
                    agent.reset_removed_identities();
                }
            }
            let w_ui = w_cb.clone();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = w_ui.upgrade() {
                    app.set_loading_card(true);
                }
            });
            // Never block the PC/SC hotplug watcher loop with card reads.
            let w_bg = w_cb.clone();
            let c_bg = Arc::clone(&c_cb);
            let _ = std::thread::Builder::new()
                .name("sentinel-gui-card-insert".to_string())
                .spawn(move || refresh_card_sync(w_bg, c_bg));
        }
        CardWatchEvent::Removed { reader } => {
            // Immediately scrub any in-process agent PIN cache on the hotplug event itself.
            let external = c_cb.external_agent_attached.load(Ordering::SeqCst);
            if !external {
                if let Ok(guard) = c_cb.agent_handle.lock() {
                    if let Some(agent) = guard.as_ref() {
                        agent.lock_now();
                    }
                }
            }
            // Dispatch external-agent scrub + session lock + audit + UI refresh off the watcher thread.
            let w_bg = w_cb.clone();
            let c_bg = Arc::clone(&c_cb);
            let _ = std::thread::Builder::new()
                .name("sentinel-gui-card-remove".to_string())
                .spawn(move || {
                    if c_bg.external_agent_attached.load(Ordering::SeqCst) {
                        let _ = send_agent_lock_now(&c_bg.control_path);
                    } else {
                        let audit = AuditSink::new(c_bg.paths.audit_log.clone());
                        let should_lock = c_bg.lock_on_removal_enabled.load(Ordering::SeqCst)
                            || inspect_lock_on_removal().enabled;
                        if should_lock {
                            match lock_current_session() {
                                Ok(()) => audit.record_outcome_safe(
                                    "desktop.session_lock",
                                    AuditPhase::Completed,
                                    &reader,
                                    "workstation session locked on CAC removal",
                                ),
                                Err(e) => audit.record_outcome_safe(
                                    "desktop.session_lock",
                                    AuditPhase::Failed,
                                    &reader,
                                    &format!("session lock on CAC removal failed: {e}"),
                                ),
                            }
                        }
                    }
                    refresh_card_sync(w_bg, c_bg);
                });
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
        let target_host = match (&req.verified_hostkey_fp, &req.target_host) {
            (Some(fp), Some(hint)) => format!("{fp} (hint: {hint})"),
            (Some(fp), None) => fp.clone(),
            (None, Some(hint)) => format!("unverified hint: {hint}"),
            (None, None) => "unverified caller".to_string(),
        };
        let is_forwarded = req.is_forwarded;
        let mut warn_parts: Vec<String> = Vec::new();
        if req.final_try_warning {
            warn_parts.push("WARNING: FINAL PIN ATTEMPT REMAINING.".to_string());
        } else if req.retries_low_warning {
            warn_parts.push("Notice: Smart card PIN retry count is low.".to_string());
        }
        if let Some(ctx) = &req.auth_context {
            warn_parts.push(ctx.clone());
        }
        let warn_msg = warn_parts.join(" ");

        let tx_dispatch = Arc::clone(&tx_cell);
        if slint::invoke_from_event_loop(move || {
            let Ok(dlg) = PinChallengeDialog::new() else {
                if let Ok(mut g) = tx_dispatch.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(None);
                    }
                }
                return;
            };
            dlg.set_key_label(SharedString::from(key_label));
            dlg.set_algorithm(SharedString::from(algo));
            dlg.set_target_host(SharedString::from(target_host));
            dlg.set_is_forwarded(is_forwarded);
            dlg.set_warning_text(SharedString::from(warn_msg));

            let dlg_w1 = dlg.as_weak();
            dlg.on_pin_edited(move |t| {
                if let Some(d) = dlg_w1.upgrade() {
                    d.set_pin_dots(t.chars().count() as i32);
                }
            });

            let tx_ok = Arc::clone(&tx_dispatch);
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

            let tx_no = Arc::clone(&tx_dispatch);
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

            let tx_close = Arc::clone(&tx_dispatch);
            let dlg_w4 = dlg.as_weak();
            dlg.window().on_close_requested(move || {
                if let Some(d) = dlg_w4.upgrade() {
                    d.set_pin_value(SharedString::new());
                    d.set_pin_dots(0);
                }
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

            if dlg.show().is_err() {
                if let Ok(mut g) = tx_dispatch.lock() {
                    if let Some(tx) = g.take() {
                        let _ = tx.send(None);
                    }
                }
                return;
            }
            dlg.invoke_focus_pin();
            ACTIVE_PIN_DIALOG.with(|cell| {
                *cell.borrow_mut() = Some(dlg);
            });
        })
        .is_err()
        {
            return Ok(None);
        }

        match rx.recv_timeout(Duration::from_secs(120)) {
            Ok(opt) => Ok(opt),
            Err(_) => {
                if let Ok(mut g) = tx_cell.lock() {
                    let _ = g.take();
                }
                let _ = slint::invoke_from_event_loop(|| {
                    ACTIVE_PIN_DIALOG.with(|cell| {
                        if let Some(d) = cell.borrow_mut().take() {
                            d.set_pin_value(SharedString::new());
                            d.set_pin_dots(0);
                            let _ = d.hide();
                        }
                    });
                });
                Ok(None)
            }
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
                let rows = events_to_rows(snapshot);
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
            ctrl.external_agent_attached.store(false, Ordering::SeqCst);
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_agent_running(true);
                    app.set_agent_attached_service(false);
                    app.set_agent_pin_timeout(timeout as i32);
                }
            });
        }
        Err(e) => {
            let err_s = e.to_string();
            let _ = slint::invoke_from_event_loop(move || {
                if let Some(app) = weak.upgrade() {
                    app.set_agent_running(false);
                    app.set_agent_attached_service(false);
                    app.set_banner_tone(SharedString::from("warn"));
                    app.set_banner_text(SharedString::from(format!(
                        "Zero Trust Agent could not start: {err_s}"
                    )));
                }
            });
        }
    }
}

/// Fast card-only refresh (~300ms): reads ONLY PC/SC card state, serialized with sequence
/// dropping so stale reads never overwrite newer hotplug events, and resets all card PII on removal.
fn refresh_card_sync(weak: slint::Weak<SentinelApp>, ctrl: Arc<GuiController>) {
    let seq = ctrl.card_refresh_seq.fetch_add(1, Ordering::SeqCst) + 1;
    let card_res = {
        let _guard = ctrl.card_refresh_lock.lock();
        if ctrl.card_refresh_seq.load(Ordering::SeqCst) != seq {
            return;
        }
        inspect_card(None).ok()
    };
    if ctrl.card_refresh_seq.load(Ordering::SeqCst) != seq {
        return;
    }

    let c_ui = Arc::clone(&ctrl);
    let _ = slint::invoke_from_event_loop(move || {
        if c_ui.card_refresh_seq.load(Ordering::SeqCst) != seq {
            return;
        }
        let Some(app) = weak.upgrade() else {
            return;
        };
        app.set_loading_card(false);

        // Unconditionally scrub all card PII fields before populating so removing a card
        // or swapping to a card without CHUID/FASC-N never leaves stale identity on screen.
        app.set_holder_name(SharedString::from("Insert DoD CAC"));
        app.set_reveal_ids(false);
        app.set_edipi_text(SharedString::from("-"));
        app.set_edipi_masked(SharedString::from("-"));
        app.set_agency_text(SharedString::from("-"));
        app.set_applet_text(SharedString::from("-"));
        app.set_guid_text(SharedString::from("-"));
        app.set_guid_masked(SharedString::from("-"));
        app.set_retired_key_count(0);
        app.set_certificates(ModelRc::from(Rc::new(
            VecModel::from(Vec::<CertRow>::new()),
        )));

        let mask_tail = |s: &str, keep: usize| -> String {
            let chars: Vec<char> = s.chars().collect();
            if chars.len() <= keep {
                return "*".repeat(chars.len());
            }
            let n = chars.len() - keep;
            let tail: String = chars[n..].iter().collect();
            format!("{}{tail}", "*".repeat(n))
        };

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
            }

            if let Some(ch) = info.chuid {
                if let Some(g) = ch.guid {
                    app.set_guid_masked(SharedString::from(mask_tail(&g, 4)));
                    app.set_guid_text(SharedString::from(g));
                }
                if let Some(f) = ch.fascn {
                    app.set_edipi_masked(SharedString::from(mask_tail(&f.person_identifier, 4)));
                    app.set_edipi_text(SharedString::from(f.person_identifier));
                    app.set_agency_text(SharedString::from(format!(
                        "{} ({})",
                        f.agency_code, f.poa_category
                    )));
                } else if let Some(edipi) = info.certificates.iter().find_map(|c| c.edipi.clone()) {
                    app.set_edipi_masked(SharedString::from(mask_tail(&edipi, 4)));
                    app.set_edipi_text(SharedString::from(edipi));
                }
            } else if let Some(edipi) = info.certificates.iter().find_map(|c| c.edipi.clone()) {
                app.set_edipi_masked(SharedString::from(mask_tail(&edipi, 4)));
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
            app.set_reader_count(0);
            app.set_card_present(false);
            app.set_reader_name(SharedString::from("PC/SC service unavailable"));
            app.set_pin_status_text(SharedString::from("Unavailable"));
            app.set_pin_status_tone(SharedString::from("warn"));
        }
    });
}

/// Lazy admin refresh: runs PKI verification, browser/Omnissa/OS-logon scan, 14-check doctor,
/// and audit verification ONLY when the user opens Admin Tools.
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
        app.set_os_logon_enabled(desktop.os_logon.enabled);
        app.set_os_logon_required(desktop.os_logon.required);
        app.set_os_logon_summary(SharedString::from(desktop.os_logon.summary));
        app.set_autostart_enabled(desktop.background_service.enabled);
        app.set_autostart_active(desktop.background_service.active);
        app.set_autostart_detail(SharedString::from(desktop.background_service.detail));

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
