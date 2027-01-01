//! Birdo VPN Desktop Client
//!
//! Main entry point for the Tauri application.
//! Handles window management, system tray, and IPC commands.
//! Supports Windows, macOS, and Linux.

// FIX-R11: Hide console window in release builds (Windows only)
#![cfg_attr(
    all(not(debug_assertions), target_os = "windows"),
    windows_subsystem = "windows"
)]

mod api;
mod commands;
mod storage;
mod utils;
mod vpn;

use api::BirdoApi;
use commands::tray::restore_and_focus;
use storage::CredentialStore;
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Listener, LogicalPosition, Manager, RunEvent, WindowEvent,
};
use tracing::{debug, error, info};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, Layer};
use vpn::{AutoReconnectService, VpnManager};

/// Exit-teardown state machine. pf rulesets and iptables chains SURVIVE
/// process exit — unlike Windows WFP dynamic sessions, which self-clean — so
/// quitting without a teardown left macOS/Linux without IPv6 after a normal
/// session, or with NO network at all if the quit landed while the kill switch
/// was blocking (e.g. mid-reconnect), with nothing pointing at the VPN client.
///
/// STARTED guards the teardown from running twice; DONE is what lets the exit
/// we re-request after teardown pass through instead of looping back in.
static EXIT_TEARDOWN_STARTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static EXIT_TEARDOWN_DONE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
/// This exit is a restart into an installed update (see
/// `RunEvent::ExitRequested`): the teardown at the end of the run then ends the
/// session as the update does, for the new version to put back.
static EXIT_RESTARTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Hard cap over the whole exit teardown: quitting must never hang. Most steps
/// inside `end_session` carry their own tighter budgets (the backend notify
/// 3 s, the tunnel 6 s), but the stop of the reconnect loop waits up to 35 s
/// for a re-dial that missed the cancel: see [`exit_teardown`].
const EXIT_TEARDOWN_CAP: std::time::Duration = std::time::Duration::from_secs(15);

/// What a teardown that ran out of that time gets for its one step that must
/// not be missing ([`exit_teardown`]). It ends before the exit fallback comes.
const EXIT_LAST_STEP_CAP: std::time::Duration = std::time::Duration::from_secs(4);
const _: () = assert!(EXIT_LAST_STEP_CAP.as_secs() < EXIT_FALLBACK_MARGIN.as_secs());

/// How long past [`EXIT_TEARDOWN_CAP`] the exit fallback thread waits before
/// it exits without the teardown (WIN-FIX-3, see `RunEvent::ExitRequested`).
const EXIT_FALLBACK_MARGIN: std::time::Duration = std::time::Duration::from_secs(5);

/// What the exit fallback gives its own last steps (the log line, the DNS
/// restore) before it exits regardless (WIN3-006).
const EXIT_FALLBACK_CLEANUP: std::time::Duration = std::time::Duration::from_secs(3);

/// Best-effort teardown run while an exit request is held open, or at the end
/// of a run that could not be held. It is the SAME teardown as a user
/// Disconnect (`session::end_session`): quitting IS the user ending the
/// session, so the kill switch is disarmed unconditionally — on macOS/Linux a
/// gate there would leave the machine behind a kernel firewall with no running
/// app to disarm it.
///
/// `restarting` (MR-3350 / MR-3170): the restart into an installed update. The
/// same teardown, but the user did not end the session, so the new version
/// puts it back.
async fn teardown_for_exit(app: &tauri::AppHandle, restarting: bool) {
    if restarting {
        commands::updater::end_session_to_restart(app).await;
    } else {
        commands::session::end_session(app, commands::session::EndReason::AppExit).await;
    }
}

/// [`teardown_for_exit`] within [`EXIT_TEARDOWN_CAP`].
///
/// A teardown that is cut off there never reached its end, and on macOS and
/// Linux what a session puts into the system outlives the process: the kill
/// switch's block, the IPv6 block, the tunnel's name servers. The machine had
/// no internet after a Quit, and no app that said why. So all of it is taken
/// out on its own then ([`last_exit_step`]). On Windows the block goes with the
/// process; there the DNS an older build left parked gets another try.
async fn exit_teardown(app: &tauri::AppHandle, restarting: bool) {
    let last_step = async {
        #[cfg(target_os = "windows")]
        {
            let _ = app.state::<VpnManager>().restore_dns_blocking();
        }
        #[cfg(not(target_os = "windows"))]
        last_exit_step().await;
    };
    utils::cut_short(
        EXIT_TEARDOWN_CAP,
        teardown_for_exit(app, restarting),
        EXIT_LAST_STEP_CAP,
        last_step,
    )
    .await;
}

/// What must not be missing from a teardown that was cut off (macOS, Linux).
///
/// The app's own lifts first, so that nothing in it puts a block up again
/// while the rest runs: on macOS the IPv6 block, which also keeps every name
/// lookup for a tunnel that is about to go, then the kill switch's. They wait
/// for a lock that the teardown may have stopped with, so they get a part of
/// the time only. Then all that a session leaves in the system, as after a
/// crash.
#[cfg(not(target_os = "windows"))]
async fn last_exit_step() {
    // MR-3329: this is a normal end too, so the next start does not put the
    // block back and ask, even if the lift below never gets its lock.
    #[cfg(target_os = "macos")]
    vpn::block_record::set(false);
    let lifts = async {
        #[cfg(target_os = "macos")]
        commands::killswitch::ipv6_block_deactivate().await;
        commands::killswitch::disarm().await
    };
    let _ = tokio::time::timeout(EXIT_LAST_STEP_CAP / 4, lifts).await;
    let _ = tokio::task::spawn_blocking(clean_up_the_system).await;
}

/// The same for the exit fallback, which gets nothing from the app's async
/// runtime (WIN-FIX-3): on a small one of its own, which it does not wait for
/// afterwards.
#[cfg(not(target_os = "windows"))]
fn last_exit_step_without_the_runtime() {
    let own = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    if let Ok(own) = own {
        own.block_on(last_exit_step());
        own.shutdown_background();
    }
}

/// A birdo:// URL captured from the launch argv at cold start, held until the
/// frontend has mounted its "deep-link" listener and pulls it via
/// `take_pending_deep_link`. Emitting the event at `setup()` time would be lost
/// because the webview's listener is not attached until React mounts.
#[derive(Default)]
struct PendingDeepLink(std::sync::Mutex<Option<String>>);

/// Frontend calls this once on mount to retrieve (and clear) any deep link the
/// app was launched with. Returns None on a normal launch.
#[tauri::command]
fn take_pending_deep_link(pending: tauri::State<'_, PendingDeepLink>) -> Option<String> {
    pending.0.lock().ok().and_then(|mut g| g.take())
}

/// Surface the window and hand a birdo:// URL to the frontend router. Shared by
/// the runtime deep-link listener and the cold-start path.
fn deliver_deep_link(app: &tauri::AppHandle, url: &str) {
    // P6-CLI-D-03: a birdo:// URL carries the target server id, i.e. connection
    // history. Record the arrival at INFO, the payload only at debug.
    info!("Deep link received");
    debug!("Deep link received: {}", url);
    restore_and_focus(app);
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.emit("deep-link", url);
    }
}

/// Linux: how long a start waits for a copy of the app that is just ending.
#[cfg(target_os = "linux")]
const ENDING_COPY_PATIENCE: std::time::Duration = std::time::Duration::from_secs(5);

/// Linux: another copy of the app is running, so this start did nothing.
#[cfg(target_os = "linux")]
const ALREADY_RUNNING_EXIT: i32 = 4;

/// The uninstaller's PREUNINSTALL hook (nsis-hooks.nsh) runs the exe with this
/// flag: put back what a previous session left behind, then exit (W1-008).
const RECONCILE_AND_EXIT: &str = "--reconcile-and-exit";

/// W1-008: the uninstaller's — and support's — way to undo what a BirdoVPN
/// that was killed rather than quit left on the machine: DNS an older version
/// parked, routes a crash stranded. The same journal-driven reconcile `setup()`
/// runs at every start, with no window, tray or single-instance plugin.
///
/// Only for a machine where BirdoVPN is NOT running (REVIEW-WIN2-008): beside
/// a live session the journals name the routes and the DNS in use. On Windows
/// it leaves the journal of a copy that is still alive alone, and so puts
/// nothing back beside one: the uninstaller stops the app first
/// (nsis-hooks.nsh, NSIS_HOOK_PREUNINSTALL). On macOS, where the user runs it
/// in Terminal and it also lifts the kill switch's block (MR-3329), it refuses
/// while another copy runs, or when that cannot be told
/// ([`RECONCILE_REFUSED_EXIT`]). On Linux it also lifts what a session holds
/// DNS with, and refuses while another copy runs.
fn reconcile_and_exit() -> ! {
    // MR-808: this run never reaches setup(), so the on-device log is decided
    // here from settings.json: on when it says on, or there is none (the
    // default). These two lines are how the install smoke test and support see
    // that the pre-uninstall reconcile ran and finished.
    crate::utils::file_log::decide_from_saved_choice();
    info!(
        "{}: restoring what a previous session left behind",
        RECONCILE_AND_EXIT
    );
    #[cfg(target_os = "linux")]
    if let Err(why) = lift_last_runs_guard() {
        eprintln!("{RECONCILE_AND_EXIT}: {why}");
        std::process::exit(RECONCILE_REFUSED_EXIT);
    }
    // Held until the exit: no second clean-up runs beside this one.
    #[cfg(target_os = "macos")]
    let _alone = match lift_last_runs_block() {
        Ok(alone) => alone,
        Err(why) => {
            eprintln!("{RECONCILE_AND_EXIT}: {why}");
            std::process::exit(RECONCILE_REFUSED_EXIT);
        }
    };
    let restored = vpn::dns_journal::reconcile();
    info!("{} done (DNS restored: {})", RECONCILE_AND_EXIT, restored);
    std::process::exit(0)
}

/// On macOS, `--reconcile-and-exit` or `--remove-leftovers-and-exit
/// --with-app-data` did nothing, could not lift the block, or cannot say that
/// it is gone. No app data was removed then. On Linux, `--reconcile-and-exit`
/// did nothing.
#[cfg(not(target_os = "windows"))]
const RECONCILE_REFUSED_EXIT: i32 = 3;

/// Lift the hold and the guard on DNS that a killed run left, for the
/// command a user runs in a terminal. The kill switch's block stays: the next
/// start of the app removes it. `Err`: the line for the user; nothing was
/// changed. The lock of the running copy is this process's from here on.
#[cfg(target_os = "linux")]
fn lift_last_runs_guard() -> Result<(), &'static str> {
    if !crate::utils::elevation::is_elevated() {
        return Err("run this command with sudo. Nothing was changed");
    }
    if !crate::utils::running_copy::is_the_only_copy(ENDING_COPY_PATIENCE) {
        return Err(
            "BirdoVPN is running. Quit it first. If it does not react, restart the computer. \
             Nothing was changed",
        );
    }
    vpn::tunnel_linux::remove_dns_hold();
    vpn::tunnel_linux::remove_dns_guard();
    Ok(())
}

/// MR-3329: lift the kill switch's block that a run which is over left, and
/// delete its record, for the commands a user runs in Terminal. What it
/// returns turns a second such command away for as long as the caller works.
/// `Err`: the line for the user; nothing was changed, or a restart is left.
#[cfg(target_os = "macos")]
fn lift_last_runs_block() -> Result<std::fs::File, &'static str> {
    use commands::killswitch::{settle_last_run, Settled};
    if !crate::utils::elevation::is_elevated() {
        return Err("run this command with sudo. Nothing was changed");
    }
    let alone = match crate::utils::running_copy::alone() {
        Ok(Some(alone)) => alone,
        Ok(None) => {
            return Err(
                "BirdoVPN is running. Quit it first. If it does not react, restart your Mac. \
                 Nothing was changed",
            )
        }
        Err(_) => {
            return Err(
                "could not check whether BirdoVPN is running. Nothing was changed. \
                 Restart your Mac, then start BirdoVPN once",
            )
        }
    };
    // `false`: whatever the last run's record says, this lifts.
    match settle_last_run(false) {
        Settled::StillLoaded => Err(
            "the kill switch's block could not be removed. Restart your Mac, then start \
             BirdoVPN once",
        ),
        Settled::Unread => Err(
            "could not check whether the kill switch's block is gone. Restart your Mac, then \
             start BirdoVPN once",
        ),
        Settled::Clean | Settled::BlockHeld => Ok(alone),
    }
}

/// The uninstaller's PREUNINSTALL hook (nsis-hooks.nsh) runs the exe with this
/// flag after the reconcile, on a real uninstall only (R2), and adds
/// [`WITH_APP_DATA`] when "Delete the application data" is ticked. On macOS and
/// Linux, which have no uninstaller, the user runs it with [`WITH_APP_DATA`]
/// before deleting the app (MR-654, docs/UNINSTALL.md).
const REMOVE_LEFTOVERS_AND_EXIT: &str = "--remove-leftovers-and-exit";
const WITH_APP_DATA: &str = "--with-app-data";

/// R2 (#287 follow-up L2): remove the updater's `updates\` and the squatted
/// folders moved aside as `%ProgramData%\BirdoVPN.untrusted-*` (and, with
/// [`WITH_APP_DATA`], the accounts' ML-KEM keypairs there, R4/D-23, the
/// per-user app-data folders, D6c HIGH, and this account's settings key,
/// AUD-DESK-19), never another account's settings key or the migration
/// markers (a reinstall needs the keys to verify the user's settings). Done here, not by NSIS: the folders are a user's, and NSIS's
/// `RMDir /r` follows the junctions a user can plant in them
/// (`protected_dir::remove_uninstall_leftovers`). Creates nothing, touches no
/// other state, and exits before any window, tray or plugin.
///
/// D6c BLOCKER: dispatched from `main()` BEFORE `file_log::hold_app_dirs()` and
/// before the file logger opens — otherwise THIS process would hold the very
/// per-user directories (no `FILE_SHARE_DELETE`) and the open `birdo.log` it
/// then tries to delete, and the sweep would fail
/// ("…\Roaming\BirdoVPN\logs survived"). So it logs to stderr only (no
/// subscriber is installed yet); the uninstaller's nsExec captures that.
fn remove_leftovers_and_exit() -> ! {
    #[cfg(windows)]
    {
        let with_app_data = std::env::args().any(|arg| arg == WITH_APP_DATA);
        let done = crate::utils::protected_dir::remove_uninstall_leftovers(with_app_data);
        eprintln!(
            "{}: removed {} updates folder(s), {} set-aside folder(s), {} ML-KEM key(s), \
             {} settings key(s), {} app-data entr(ies); {} failed",
            REMOVE_LEFTOVERS_AND_EXIT,
            done.updates,
            done.set_aside,
            done.pq_keys,
            done.settings_keys,
            done.app_data,
            done.failed
        );
    }
    // MR-654: macOS/Linux keep no leftovers of their own (no updates folder,
    // nothing set aside); with WITH_APP_DATA the account's data goes: the
    // keystore entries and the per-user folders, never following a link
    // (`utils::app_data_removal`). Run as the app is run (as root), so the
    // folders are the ones it used.
    #[cfg(unix)]
    {
        if std::env::args().any(|arg| arg == WITH_APP_DATA) {
            // MR-3329: and the block of a run that was killed, which would
            // outlive the app until the next restart of the Mac. As in
            // `reconcile_and_exit`: held until the exit, and refused beside a
            // running copy.
            #[cfg(target_os = "macos")]
            let _alone = match lift_last_runs_block() {
                Ok(alone) => alone,
                Err(why) => {
                    eprintln!("{REMOVE_LEFTOVERS_AND_EXIT}: {why}");
                    std::process::exit(RECONCILE_REFUSED_EXIT);
                }
            };
            let done = crate::utils::app_data_removal::remove_app_data();
            eprintln!(
                "{} {}: removed {} folder(s) and {} keystore entr(ies); {} failed",
                REMOVE_LEFTOVERS_AND_EXIT,
                WITH_APP_DATA,
                done.folders,
                done.keystore_entries,
                done.failed
            );
        } else {
            eprintln!(
                "{}: nothing to remove without {}",
                REMOVE_LEFTOVERS_AND_EXIT, WITH_APP_DATA
            );
        }
    }
    std::process::exit(0)
}

/// The IPC command table.
///
/// Registering `get_settings` here is its one allowed use in Rust code: it is
/// the UI's read, and clippy.toml disallows it everywhere else (follow-up 5
/// to the review of #222). The expectation keeps that entry honest too: a
/// path that stopped resolving is skipped silently by clippy, and would
/// leave this unfulfilled, which fails the lint job.
#[expect(
    clippy::disallowed_methods,
    reason = "registers get_settings, the UI's read, as an IPC command"
)]
fn ipc_handler() -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static {
    tauri::generate_handler![
        // Authentication
        commands::auth::login,
        commands::auth::login_anonymous,
        commands::auth::register_anonymous,
        commands::auth::rotate_anonymous_number_prepare, // MR-1707
        commands::auth::rotate_anonymous_number_confirm, // MR-1707
        commands::auth::cancel_signup_proof,
        commands::oauth::native_oauth_login, // native Google/GitHub SSO
        commands::oauth::cancel_native_oauth,
        commands::auth::logout,
        commands::auth::get_auth_state,
        commands::auth::is_sign_in_in_file,
        commands::auth::verify_2fa,     // FIX C-2: 2FA TOTP verification
        commands::auth::delete_account, // GDPR account deletion
        commands::auth::deletion_preflight, // what a deletion leaves billing
        commands::auth::send_deletion_code, // MR-179: e-mail the deletion code (SSO)
        commands::auth::request_deletion_hold, // MR-2335: delete in 24 h (cancellable)
        commands::auth::list_pending_changes, // MR-2335: the held deletion, for Profile
        commands::auth::cancel_pending_change, // MR-2335: cancel a held change
        commands::auth::export_user_data, // GDPR data export
        commands::session::end_expired_session, // a command answered session_expired
        // VPN operations
        commands::vpn::connect_vpn,
        commands::vpn::disconnect_vpn,
        commands::vpn::get_vpn_status,
        commands::vpn::get_vpn_stats,
        commands::vpn::quick_connect,
        commands::vpn::reapply_vpn_settings,
        commands::vpn::get_admin_status,
        // Server management
        commands::servers::get_servers,
        commands::servers::ping_server,
        // Settings
        commands::settings::get_settings,
        commands::settings::save_settings,
        commands::settings::set_autostart,
        commands::settings::reset_settings,
        // The consent text accepted, Rust's own record (MR-1607)
        commands::consent::record_consent,
        // The on-device diagnostic log's "Delete Logs Now" (MR-808)
        commands::logs::delete_logs,
        // Kill switch
        commands::killswitch::get_killswitch_status,
        commands::killswitch::set_killswitch_live,
        commands::killswitch::kill_switch_hold_shown,
        // Split Tunneling
        commands::split_tunnel::list_installed_apps,
        // Auto-updater (pinned client — see commands/updater.rs)
        commands::updater::get_app_version,
        commands::updater::check_for_updates,
        commands::updater::install_update,
        commands::updater::restart_into_update,
        commands::updater::get_required_update,
        commands::update_resume::take_update_resume, // MR-1861: the session an update ended
        commands::update_resume::take_failed_update, // MR-3026: the last update did not go in
        commands::update_resume::take_old_version_left, // MR-3065: an old MSI is still installed
        // A-M50: Linux new-version notice (no updater endpoint, no apt repo)
        commands::linux_release::check_linux_release,
        commands::linux_release::open_linux_release_page,
        // Settings › About › Licences (MR-1685)
        commands::licences::get_third_party_notices,
        // Extended VPN info
        commands::vpn::get_subscription_status,
        commands::vpn::get_usage_stats,
        commands::vpn::get_client_config,
        // Multi-Hop (Double VPN)
        commands::vpn_multi_hop::get_multi_hop_routes,
        commands::vpn_multi_hop::connect_multi_hop,
        // Port Forwarding
        commands::vpn_port_forward::get_port_forwards,
        commands::vpn_port_forward::create_port_forward,
        commands::vpn_port_forward::delete_port_forward,
        // Vouchers
        commands::vouchers::redeem_voucher,
        // Speed Test
        commands::speed_test::run_speed_test_command,
        // Biometric (Windows Hello)
        commands::biometric::check_biometric_available,
        commands::biometric::set_biometric_enabled,
        commands::biometric::authenticate_biometric,
        // Deep link captured at cold start
        take_pending_deep_link,
        // The window up from the tray (re-consent behind Start Minimized)
        commands::tray::show_main_window,
        // The anonymous account number, kept out of clipboard history (MR-1723)
        commands::clipboard::copy_sensitive,
    ]
}

fn main() {
    // Before everything else: what is loaded or started from here on reads the
    // environment (`utils::environment`).
    #[cfg(windows)]
    crate::utils::environment::keep_only_known();
    #[cfg(target_os = "linux")]
    crate::utils::accessibility_bus::use_the_users_bus();

    // Set custom panic hook for crash recovery
    setup_panic_hook();

    // R2 / D6c BLOCKER: the uninstaller's cleanup sweep runs FIRST — before
    // hold_app_dirs() holds the per-user directories (without FILE_SHARE_DELETE)
    // and before the file logger opens birdo.log inside one of them. Otherwise
    // this very process would hold what the sweep must delete, and
    // `--with-app-data` would leave `…\Roaming\BirdoVPN\logs` behind. It logs to
    // stderr only (no subscriber yet) and exits; it never consumes the
    // legacy-upgrade marker (item 4).
    if std::env::args().any(|arg| arg == REMOVE_LEFTOVERS_AND_EXIT) {
        remove_leftovers_and_exit();
    }

    // MR-1945 H1: hold the user-writable state directories (config, logs,
    // crashes) open for the whole run, BEFORE anything writes to them, so an
    // unprivileged process cannot swap one for a junction while this elevated
    // process creates, appends to, renames or deletes files in it. Each
    // directory's chain is verified at hold time; one that cannot be is left
    // unheld (the per-operation checks still apply). Any diagnostic is held by
    // the log gate until the subscriber below decides it.
    crate::utils::file_log::hold_app_dirs();

    // Initialize logging.
    //
    // A release GUI build has no console attached, so the stdout fmt layer is
    // invisible in the field — connection failures were undiagnosable. We add a
    // second fmt layer that appends to <data_dir>/BirdoVPN/logs/birdo.log so the
    // real error (e.g. the raw /vpn/connect failure) is always recoverable from
    // disk. No new dependency: `dirs` + std::fs + a closure MakeWriter.
    //
    // MR-808: the user can switch this log off (Settings › Privacy & Security
    // › "Save Diagnostic Logs"), and that choice is only known in setup().
    // Until then the writer opens nothing and holds lines in memory; see
    // utils::file_log. The directory is created when the file is first
    // opened, so a log that is off is never created at all.
    let file_layer = crate::utils::file_log::log_dir().map(|dir| {
        // TWO CAPS ON THE SAME FILE, and they run in this order.
        //
        // LOG-002 (age). Everything else that protects birdo.log is
        // forward-only — the level clamp below, and the redact_* call sites,
        // govern lines written from NOW ON. The file itself is opened in
        // append mode and had never been pruned, so an install from June was
        // still carrying every connection it had ever made: exit-node
        // endpoints, tunnel client IPs, the chosen server names. Upgrading to
        // a redacting build did nothing to those lines. The sweep cuts the
        // log (and the rotated birdo.log.1 beside it) back to the retention
        // window on every launch, so the file can only ever describe recent
        // activity. See utils::log_retention before widening the window.
        // MR-1945: through the directory's checked handles, never a path:
        // this runs elevated in a folder the user can write.
        crate::utils::log_retention::enforce(
            &dir,
            crate::utils::file_log::LOG_FILE_NAME,
            chrono::Utc::now(),
        );
        //
        // PWR-5 (size). birdo.log is open in append mode for the life of the
        // process, so a long-running session (this is a VPN client — it can
        // stay connected for weeks) grows it unbounded. A one-generation
        // rotation caps that: once the log is past MAX_LOG_BYTES, move it
        // aside to birdo.log.1 before we start appending to a fresh file.
        // AFTER the sweep — the sweep may already have brought it back under
        // the cap, and rotating first would only push expired content into
        // .1 to be pruned there.
        crate::utils::log_retention::rotate_if_large(&dir, crate::utils::file_log::LOG_FILE_NAME);
        // The in-session twin of that rotation (W1-019): a weeks-long session
        // passes the cap too, and once it did, every later line used to be
        // dropped until the next launch. A stat per log event at info level is
        // negligible. Owner-only on multi-user Unix hosts (P6-CLI-D-08).
        // Gated on the user's choice (MR-808), which setup() applies.
        let log = crate::utils::file_log::install(dir, crate::utils::file_log::LOG_FILE_NAME);
        // MR-690: boringtun logs from inside the session lock the packet path
        // needs, so its lines are queued for a thread of their own; a stalled
        // birdo.log write must never stall the tunnel. Every other line is
        // written as before (see utils::console_log).
        let off_the_lock = crate::utils::console_log::ConsoleLog::queued(
            "birdo-file-log",
            "birdo.log",
            move || log.writer(),
        );
        tracing_subscriber::fmt::layer()
            .with_ansi(false)
            .with_writer(crate::utils::console_log::lock_free_for_boringtun(
                off_the_lock,
                move || log.writer(),
            ))
            // CLAMP THE PERSISTENT LOG. The redaction strategy leans on
            // "debug never ships": `redact_ip`/`redact_hostname` are
            // pass-throughs under `debug_assertions`, and several
            // connection-history lines are DEMOTED to debug rather than
            // redacted (the node name in manager.rs, the deep-link URL
            // above). `RUST_LOG` is read from the environment below and
            // overrides the default filter for the WHOLE subscriber, so
            // anything able to set an environment variable for this process
            // — a shortcut, a scheduled task, a support instruction copied
            // off a forum — turned birdo.log into a durable record of which
            // exit node was used and when. A per-layer filter fixes that at
            // the sink rather than at the call site: the console layer still
            // honours RUST_LOG in full, the append-only FILE never takes
            // anything below the level this build is allowed to persist.
            .with_filter(crate::utils::log_policy::file_log_max_level())
    });

    tracing_subscriber::registry()
        .with(tracing_subscriber::EnvFilter::new(
            std::env::var("RUST_LOG").unwrap_or_else(|_| {
                // PWR-5: the filter used to default to `debug` unconditionally,
                // including in release builds — every user's machine logging at
                // debug verbosity to disk forever. `RUST_LOG` still overrides
                // this for anyone who needs verbose field diagnostics.
                let level = if cfg!(debug_assertions) {
                    "debug"
                } else {
                    "info"
                };
                if cfg!(target_os = "windows") {
                    format!("birdo_vpn_desktop={level},wintun=info,wintun_dll=info")
                } else {
                    format!("birdo_vpn_desktop={level}")
                }
            }),
        ))
        // The console's writes are queued for a thread of their own: a console
        // that stops taking output must never hold up the thread that logged
        // (WIN-FIX-3 P0, see utils::console_log).
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(crate::utils::console_log::ConsoleLog::stdout()),
        )
        .with(file_layer)
        .init();

    // MR-808: settings.json's word on the on-device log, read before setup()
    // can verify it: a saved "off" switches the log off now, and an "on" is
    // kept for the runs that end before setup() decides (reconcile_and_exit,
    // the panic hook). See utils::file_log.
    crate::utils::file_log::read_saved_choice();

    // P6-CLI-D-05 (age): crash reports leave with birdo.log's retention
    // window at every launch, not only when the next crash is written — a
    // machine that stopped crashing kept its last five for good.
    crate::utils::log_retention::prune_crash_reports(
        &crash_dir(),
        chrono::Utc::now(),
        crate::utils::log_retention::KEEP_CRASH_REPORTS,
    );
    // MR-1946: WebView2's own crash dumps, by the same rule. Here, before
    // Tauri starts, so before this session's WebView2 is running.
    #[cfg(windows)]
    crate::utils::webview2::prune_dumps(chrono::Utc::now());

    // R1 / D6c LOW: latch (read-only) whether this is the first start after the
    // installer upgraded a pre-MR-1721 install — the one run that may migrate
    // (trust once) the settings key's old sources and an unsigned resume
    // record. Latched here, before the `--reconcile-and-exit` short-circuit, so
    // the value is stable for the run; it is NOT consumed here. The marker is
    // deleted only by the PRIMARY instance in `setup()`, after the settings
    // migration has actually landed — so this auxiliary exit, a second
    // instance the single-instance plugin turns away, or a crash before setup
    // never burns the window.
    #[cfg(windows)]
    let _ = crate::utils::protected_dir::legacy_upgrade_window();

    if std::env::args().any(|arg| arg == RECONCILE_AND_EXIT) {
        reconcile_and_exit();
    }

    info!("Birdo VPN Client starting...");

    // Install ring as the process-level rustls CryptoProvider. Our own client
    // configs select it explicitly (`cert_pin::tls_provider`), but library code we
    // don't control (e.g. the updater plugin's reqwest) may build rustls configs
    // from the process default, and rustls panics rather than guessing when a
    // dependency turns a second provider on. Installing one here keeps that
    // from depending on what else is in the graph.
    if api::cert_pin::tls_provider().install_default().is_err() {
        tracing::warn!("rustls CryptoProvider was already installed — continuing");
    }

    // A panic reaches `setup_panic_hook` (local log + local crash file) and
    // nothing else: no crash or error report leaves this device.

    // ── Elevation ───────────────────────────────────────────────────────
    // Wintun adapter creation is an in-process FFI call that requires
    // administrator privileges. The embedded manifest is requireAdministrator
    // (build.rs), so Windows starts this process elevated or not at all.
    // W1-037: the ShellExecuteW "runas" self-relaunch that used to follow could
    // only ever run under a compatibility shim, and it re-joined argv without
    // quoting. A process that is somehow not elevated says so here, and every
    // connect is refused with `not_elevated`. (`tauri dev`: run the terminal as
    // Administrator.)
    #[cfg(windows)]
    {
        if crate::utils::elevation::is_elevated() {
            info!("Running with administrator privileges [OK]");
        } else {
            error!("NOT running as administrator — connecting will fail (not_elevated)");
        }
    }

    // Linux: every connect asks for root (`is_elevated`); CAP_NET_ADMIN on the
    // program is not enough. `sudo` keeps DISPLAY and XAUTHORITY, so the window
    // opens. `pkexec` drops both.
    #[cfg(target_os = "linux")]
    {
        use crate::utils::elevation::is_elevated;
        if is_elevated() {
            info!("Running with root privileges [OK]");
        } else {
            info!(
                "Not running as root: BirdoVPN cannot connect. Start it with: \
                 sudo birdo-vpn-desktop"
            );
        }
    }

    tauri::Builder::default()
        // MUST be the first plugin. A VPN client must never run twice — a second
        // process would fight the first over the WFP filters and the tunnel
        // adapter. On a relaunch we surface the existing window instead; the
        // "deep-link" feature auto-forwards any birdo:// argv to this instance's
        // deep-link handler (fixing warm-start deep links on Windows).
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            info!("Second instance launch intercepted — focusing the running window");
            restore_and_focus(app);
        }))
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_process::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            None,
        ))
        .plugin(tauri_plugin_deep_link::init())
        .plugin(tauri_plugin_dialog::init())
        // Register application state
        .manage(BirdoApi::new())
        .manage(CredentialStore)
        .manage(VpnManager::new())
        .manage(crate::vpn::xray::XrayManager::new())
        .manage(PendingDeepLink::default())
        .setup(|app| {
            info!("Setting up Birdo VPN application...");

            // One copy of the app at a time runs on a machine, and only that
            // copy cleans up below: it holds a lock from here until its
            // process ends, however it ends (utils::running_copy). A start
            // beside it says so and ends, before it changes anything.
            #[cfg(target_os = "linux")]
            if !crate::utils::running_copy::is_the_only_copy(ENDING_COPY_PATIENCE) {
                crate::utils::file_log::decide_from_saved_choice();
                info!("BirdoVPN is already running: this start ends here");
                eprintln!(
                    "BirdoVPN is already running. To see it, choose \"Show Window\" in the \
                     menu of its tray icon. To start it again, choose \"Quit BirdoVPN\" there \
                     first. Nothing was changed."
                );
                std::process::exit(ALREADY_RUNNING_EXIT);
            }

            // Settings first: the on-device log's switch must be applied before
            // anything else in setup can fail, and `start_minimized` is read
            // from the same load further down. A synchronous load is right
            // here: `setup` runs on the main thread before the async runtime
            // serves any command, so it parks no worker.
            let (startup_settings, startup_verified) =
                commands::settings::load_startup_settings(&app.handle().clone());
            // MR-808: decide the on-device log, now on the verified file.
            // Until here it has held its lines in memory and opened nothing
            // (or was switched off already by a saved "off"); on writes them
            // out, off drops them. Off, too, when the file cannot be verified
            // this session: its defaults are not the user's choice, and an
            // "off" must never be overridden by a default "on".
            crate::utils::file_log::apply(commands::settings::file_logging_for_session(
                startup_settings.as_ref(),
                startup_verified,
            ));

            // MR-2373: the BirdoShield fleet gate the last run's config fetch
            // left on record, before the window exists: a cold-start
            // Auto-Connect (the window starts it) then dials with the
            // last-known gate, not with an in-memory "off".
            commands::shield_gate::load(app.handle());

            // MR-1946: the main window is built here, not by Tauri from
            // tauri.conf.json ("create": false), so that on Windows it runs on
            // a WebView2 environment that keeps WebView2's crash reports on
            // this device. Before everything below, which finds it as it did
            // when Tauri built it before `setup` ran; after the log's switch
            // above, so a window that cannot be built is logged the way the
            // user chose.
            {
                let config = app
                    .config()
                    .app
                    .windows
                    .iter()
                    .find(|w| w.label == "main")
                    .cloned()
                    .ok_or("tauri.conf.json has no \"main\" window")?;
                crate::utils::webview2::build_main_window(app.handle(), &config)?;
            }

            // REVIEW-WIN2-011: a GUI upgrade runs the old uninstaller, which
            // deletes the launch-at-login task; put it back if it is missing.
            #[cfg(windows)]
            if startup_settings.as_ref().is_some_and(|s| s.autostart) {
                commands::settings::restore_launch_at_login_task();
            }

            // MR-1861: the VPN session an update ended, if this is the first
            // start of the new version. Read and deleted here; the session
            // controller takes it once (commands::update_resume).
            commands::update_resume::load_at_start();

            // R2: the installer the last in-app update launched stays in the
            // admin-only `updates` folder; this start removes it (here, past
            // the single-instance check, so a second launch can never delete
            // an installer that is still in use).
            #[cfg(windows)]
            crate::utils::protected_dir::remove_updates_at_start();

            // MR-703 / MR-1742: no ML-KEM key is stored any more (one keypair
            // per connect, in memory). Delete the file an older build left,
            // once per start; the first start after the upgrade finds it.
            // Off the setup path: it is only a few file deletions, but setup
            // must not wait on a slow disk.
            std::thread::spawn(crate::vpn::birdo_pq::purge_legacy_keypair_files);

            // R1 / D6c LOW: consume the legacy-upgrade marker now — the PRIMARY
            // instance (only it reaches setup; the single-instance plugin turns
            // a second one away), after the settings migration above. Gated on
            // `startup_verified`: a verified/saved load (including a fresh
            // install with no file) means the migration is done and the window
            // may close; an Unverified load (a transient M1 re-sign failure, or
            // an unreadable key) leaves the marker so the next start migrates
            // again. The window stays latched for the rest of this run, so the
            // DNS reconcile below is unaffected.
            #[cfg(windows)]
            if startup_verified {
                crate::utils::protected_dir::consume_legacy_upgrade_window();
            }

            // Give the forced-version-floor gate a handle so a 426 from ANY
            // request can raise the blocking "update required" screen. Must be
            // set before the first API call is made below.
            crate::api::upgrade_gate::set_app_handle(app.handle().clone());

            // F-001/F-032: reconcile leak-protection state a previous run may have
            // left in the kernel. pf rulesets and ip6tables chains survive process
            // exit, so a crash, a SIGKILL or a power loss mid-session would
            // otherwise leave this host firewalled off or without IPv6 forever.
            // No tunnel can be up this early, so anything we find is stale.
            //
            // MR-3329: but a block whose run did not end normally is put back
            // up, not removed, and the window asks the user (macOS). A
            // preference that cannot be read counts as ON, as when arming.
            #[cfg(target_os = "macos")]
            let block_held = {
                use crate::commands::killswitch::{set_lan_sharing, settle_last_run, Settled};
                crate::utils::running_copy::note_running();
                let saved = startup_settings.as_ref();
                set_lan_sharing(saved.is_some_and(|s| s.local_network_sharing));
                let switch_on = saved.is_none_or(|s| s.killswitch_enabled);
                settle_last_run(switch_on) == Settled::BlockHeld
            };
            #[cfg(not(target_os = "macos"))]
            let block_held = false;
            #[cfg(target_os = "linux")]
            {
                crate::vpn::tunnel_linux::remove_ipv6_leak_block();
                // MR-2135: and a DNS hold a run killed mid-switch left behind.
                // With the kill switch off it would leave the host unable to
                // resolve anything, with nothing to say why.
                crate::vpn::tunnel_linux::remove_dns_hold();
                // And the DNS guard of a session that was killed.
                crate::vpn::tunnel_linux::remove_dns_guard();
                // The v6 chain was reconciled here but BIRDO_KILLSWITCH was not —
                // and that is the one that blocks EVERYTHING. A SIGKILL or power
                // loss with the kill switch armed left the host with a
                // default-deny chain wired into OUTPUT/INPUT/FORWARD that nothing
                // ever removed: no internet at all, surviving restarts of the app,
                // with no indication the VPN client was responsible.
                //
                // Safe unconditionally at this point for the same reason the v6
                // reconcile is: no tunnel can be up this early, so any chain we
                // find is stale by definition. The chain name is ours alone.
                crate::vpn::firewall_linux::emergency_cleanup();
            }

            // The same reconcile, for DNS. The kernel-state arms above cannot
            // cover it: DNS is moved aside with netsh/networksetup/resolv.conf,
            // and the snapshot that says what to put back died with the process
            // that made the change. A SIGKILL, an OOM kill or a power cut never
            // reaches the panic hook at all, so this call is the only thing that
            // can heal them. Safe unconditionally for the same reason as the
            // arms above: no tunnel can be up this early, so a journal on disk
            // means exactly one thing — the previous session did not restore
            // DNS. Except on Windows: another user's copy can be connected, as
            // the lock against a second one is per Windows session, so the
            // journal of a copy that is still alive is left alone there.
            // Each platform still re-checks that the live state is the one
            // it left before touching anything. MR-740: on Linux and macOS the
            // same call removes the routes a killed session left via the
            // physical gateway (vpn::route_journal), which Windows keeps in this
            // journal; it runs from the panic hook and --reconcile-and-exit too.
            if crate::vpn::dns_journal::reconcile() {
                tracing::warn!("Restored DNS left moved aside by a previous session");
            }

            // Wire up AutoReconnectService with references to managed state.
            // BirdoApi and VpnManager use Arc<RwLock<..>> internally, so Clone
            // shares the same underlying state — exactly what we need.
            {
                let vpn_manager: VpnManager = app.state::<VpnManager>().inner().clone();
                let api: BirdoApi = app.state::<BirdoApi>().inner().clone();
                let auto_reconnect = AutoReconnectService::new(
                    std::sync::Arc::new(vpn_manager),
                    std::sync::Arc::new(api),
                );
                auto_reconnect.set_app_handle(app.handle().clone());
                app.manage(auto_reconnect);
                info!("Auto-reconnect service registered");
            }

            // MR-3170: closing the Terminal that started the app, Ctrl+C and a
            // plain `kill` end it the way Quit does. They used to end it on
            // the spot, with the kill switch's block and the tunnel's DNS left
            // in the system. Here, not earlier: the teardown needs the service
            // above, and before it there is no session to tear down.
            #[cfg(unix)]
            {
                let handle = app.handle().clone();
                utils::quit_signals::quit_on_a_signal(
                    EXIT_TEARDOWN_CAP + EXIT_FALLBACK_MARGIN + EXIT_FALLBACK_MARGIN,
                    move |signal| {
                        info!("{signal} received: ending BirdoVPN the way Quit does");
                        handle.exit(0);
                    },
                );
            }

            // The OS network signals the reconnect engine reads (default-route
            // changes, resume). Registered once for the process: zero packets,
            // nothing to start or stop per session (W1-011, W1-018).
            crate::vpn::network_events::start();

            // Contract §1: `kill_switch_blocking` follows the block even when
            // the connection state does not change.
            {
                let vpn_manager = app.state::<VpnManager>().inner().clone();
                commands::killswitch::set_blocking_observer(move || vpn_manager.refresh_status());
            }
            // MR-3329: the block this start put back was up before there was
            // anyone to tell. And it goes again if the window never says so.
            #[cfg(target_os = "macos")]
            if block_held {
                app.state::<VpnManager>().refresh_status();
                tauri::async_runtime::spawn(commands::killswitch::watch_held_block(
                    app.handle().clone(),
                ));
            }

            // A session that could not hold the always-on block runs on the
            // ordinary kill switch; the UI says so and offers Retry.
            #[cfg(target_os = "windows")]
            {
                let handle = app.handle().clone();
                commands::killswitch::set_fallback_observer(move |left| {
                    let _ = handle.emit("always-on-unavailable", left);
                });
            }

            // Contract §3.3: a refresh token the server rejects ends the
            // session everywhere — tunnel, tokens — and the UI is told.
            {
                let handle = app.handle().clone();
                // MR-2552: `ended` names the session the rejection ended, read
                // when it was reported, not when this task first runs.
                crate::api::session_gate::set_handler(move |ended| {
                    let app = handle.clone();
                    // Read now as well: the reconnect loop gets this
                    // same refusal next, and lifts the block on its own.
                    let had = commands::session::protection_now(&app);
                    tauri::async_runtime::spawn(async move {
                        commands::session::handle_session_expired(&app, ended, had).await;
                    });
                });
            }

            // W1-036: heal the <= 1.3.19 firewall rules once per install, in
            // the background, instead of on every disconnect.
            #[cfg(target_os = "windows")]
            crate::vpn::legacy_firewall::spawn_once();

            // Create system tray menu
            let quit = MenuItem::with_id(app, "quit", "Quit BirdoVPN", true, None::<&str>)?;
            let show = MenuItem::with_id(app, "show", "Show Window", true, None::<&str>)?;
            let connect = MenuItem::with_id(app, "connect", "Quick Connect", true, None::<&str>)?;
            let disconnect =
                MenuItem::with_id(app, "disconnect", "Disconnect", false, None::<&str>)?;

            let menu = Menu::with_items(app, &[&connect, &disconnect, &show, &quit])?;

            // Hold handles to the state-dependent menu items so the status
            // emitter below can enable/disable them as the connection state
            // changes. Without this, "Disconnect" (created disabled above) would
            // stay permanently greyed out and the tray Disconnect would never work.
            app.manage(commands::tray::TrayMenuItems {
                connect: connect.clone(),
                disconnect: disconnect.clone(),
            });

            // Build system tray. The icon starts in the "disconnected" state and
            // is updated live (icon, tooltip, menu) from the Rust status
            // emitter below (W1-023). The id "main" lets it find this tray via
            // `app.tray_by_id("main")`.
            let tray_icon =
                commands::tray::load_tray_image(include_bytes!("../icons/tray-disconnected.png"))
                    .expect("embedded tray-disconnected.png is a valid image");
            let tray = TrayIconBuilder::with_id("main")
                .icon(tray_icon)
                .menu(&menu)
                .show_menu_on_left_click(false)
                .tooltip("BirdoVPN — Not connected")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "quit" => {
                        // app.exit() raises RunEvent::ExitRequested, so this
                        // funnels through the same teardown (disconnect +
                        // kill-switch disarm) as every other exit path.
                        info!("User requested quit from tray");
                        app.exit(0);
                    }
                    "show" => {
                        restore_and_focus(app);
                    }
                    // W1-023 / W2-003: both tray actions run in Rust, so they work
                    // with the window hidden, behind the biometric lock or with no
                    // UI listener mounted. The events still fire as notifications
                    // (contract §4); the UI must not repeat the action on them.
                    "connect" => {
                        info!("Quick connect triggered from tray");
                        let _ = app.emit("tray-quick-connect", ());
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let result =
                                commands::vpn::quick_connect(app.clone(), app.state(), app.state())
                                    .await;
                            if let Err(e) = result {
                                // The tray has no room for why (sign-in needed, no
                                // servers, …): show the window, and give it the error.
                                if e.code != commands::ipc_error::IpcErrorCode::Cancelled {
                                    restore_and_focus(&app);
                                    let _ = app.emit("quick-connect-refused", &e);
                                }
                            }
                        });
                    }
                    "disconnect" => {
                        info!("Disconnect triggered from tray");
                        let _ = app.emit("tray-disconnect", ());
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            commands::session::end_session(
                                &app,
                                commands::session::EndReason::UserDisconnect,
                            )
                            .await;
                        });
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        restore_and_focus(tray.app_handle());
                    }
                });
            #[cfg(not(target_os = "linux"))]
            tray.build(app)?;
            // On Linux the icon is a file, in a folder of our own. Without an
            // icon the app still has its window.
            #[cfg(target_os = "linux")]
            if let Err(e) = commands::tray::icon_folder()
                .map_err(tauri::Error::from)
                .and_then(|folder| tray.temp_dir_path(folder).build(app))
            {
                tracing::warn!("No tray icon, the window stays in reach instead: {}", e);
            }
            let has_tray = app.tray_by_id("main").is_some();

            // Contract §1: push every state change to the UI and the tray from
            // the ONE choke point (`VpnManager`'s published status). The watch
            // channel coalesces bursts, and one consumer keeps them in order;
            // the `seq` in each status lets the UI drop anything stale. Needs
            // no window: emitting with none open is a no-op, and the tray
            // update is Rust's own. What the name watch sees goes the same way.
            {
                let handle = app.handle().clone();
                let mut changes = app.state::<VpnManager>().subscribe_status();
                let mut names = vpn::name_watch::subscribe();
                tauri::async_runtime::spawn(vpn::name_watch::run(handle.clone()));
                tauri::async_runtime::spawn(async move {
                    loop {
                        let status = commands::vpn::build_vpn_status(
                            &handle.state::<VpnManager>(),
                            &handle.state::<crate::vpn::xray::XrayManager>(),
                        )
                        .await;
                        let _ = handle.emit("vpn-status-changed", &status);
                        commands::tray::apply_tray_status(&handle, &status);
                        let open = tokio::select! {
                            changed = changes.changed() => changed.is_ok(),
                            changed = names.changed() => changed.is_ok(),
                        };
                        if !open {
                            break;
                        }
                    }
                });
            }

            // Pin the window to the top-left corner and show it. The window is
            // frameless (decorations:false) and has no drag regions, so it is
            // not movable by the user — we anchor it here once at startup.
            // Honor the "Start Minimized" setting: when enabled the app stays
            // in the tray (the tray click / "Show Window" item restores it).
            // Not while the kill switch's block is up from the last run: the
            // window has to say why there is no internet (MR-3329). Not without
            // a tray icon either: nothing could bring the window up.
            let start_minimized = startup_settings
                .as_ref()
                .map(|s| s.start_minimized)
                .unwrap_or(false);
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_position(LogicalPosition::new(0.0, 0.0));
                if start_minimized && !block_held && has_tray {
                    info!("start_minimized enabled — staying in tray");
                } else {
                    let _ = window.show();
                }
            }

            // Runtime deep links (birdo:// protocol) while the app is running.
            // On Windows these arrive via the single-instance "deep-link" feature
            // forwarding the second-launch argv into this instance.
            let handle = app.handle().clone();
            app.listen("deep-link://new-url", move |event| {
                if let Some(urls) = event
                    .payload()
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                {
                    deliver_deep_link(&handle, urls);
                }
            });

            // Cold start: if the app was launched *by* a birdo:// URL, the runtime
            // listener above never fires (the URL arrives as launch argv, not an
            // event). Capture it and stash it for the frontend to pull on mount —
            // emitting now would be lost since the webview listener isn't attached
            // yet. Fixes deep links that were silently dropped on a cold Windows
            // launch.
            {
                use tauri_plugin_deep_link::DeepLinkExt;
                if let Ok(Some(urls)) = app.deep_link().get_current() {
                    if let Some(first) = urls.into_iter().next() {
                        // P6-CLI-D-03: same treatment as deliver_deep_link.
                        info!("Launch deep link captured");
                        debug!("Launch deep link captured: {}", first);
                        if let Ok(mut g) = app.state::<PendingDeepLink>().0.lock() {
                            *g = Some(first.to_string());
                        }
                    }
                }
            }

            info!("Birdo VPN Client initialized successfully");
            Ok(())
        })
        .on_window_event(|window, event| {
            // Minimize to tray instead of closing
            if let WindowEvent::CloseRequested { api, .. } = event {
                // Without a tray icon nothing brings a hidden window
                // back and nothing else quits the app. So the button quits it,
                // or minimises the window while a session or a block is up.
                #[cfg(target_os = "linux")]
                {
                    let app = window.app_handle();
                    if app.tray_by_id("main").is_none() {
                        api.prevent_close();
                        if commands::tray::close_quits(&app.state::<VpnManager>().published()) {
                            info!("Window closed, and there is no tray icon: quitting");
                            app.exit(0);
                        } else {
                            let _ = window.minimize();
                        }
                        return;
                    }
                }
                // FIX: Use non-panicking hide — window may already be destroyed
                let _ = window.hide();
                // Re-arm the biometric app-lock: closing to tray must not leave the
                // authenticated UI one tray-click away for anyone at the machine.
                let _ = window.emit("app-hidden", ());
                api.prevent_close();
            }
            // MR-2500 / MR-1771 (lead decision 2026-11-19, as Mobile #653): a
            // token refresh that a failed answer left held is retried when the
            // window comes to the foreground, once its hold is over, through
            // the same single flight a 401's refresh takes. Nothing retries
            // it on a timer: an app nobody looks at sends nothing.
            if let WindowEvent::Focused(true) = event {
                if let Some(birdo) = window.try_state::<BirdoApi>() {
                    if birdo.refresh_retry_due() {
                        let birdo = birdo.inner().clone();
                        tauri::async_runtime::spawn(async move {
                            if let Some(Err(_)) = birdo.retry_held_refresh().await {
                                info!(
                                    "The token refresh retried on focus did not renew the session"
                                );
                            }
                        });
                    }
                }
            }
        })
        .invoke_handler(ipc_handler())
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app_handle, event| {
            // MR-1861: on Windows, an exit that skipped the teardown below —
            // Restart Manager's shutdown for an installer (WM_ENDSESSION
            // reaches here with no ExitRequested) — leaves the live session
            // for the next version to resume. Not on macOS, where Cmd+Q and
            // the Dock's Quit come this way too (commands::update_resume).
            if matches!(event, RunEvent::Exit) {
                // MR-1934: macOS's Cmd+Q, the Dock's Quit and logout come
                // here with no ExitRequested before them (tao's
                // applicationWillTerminate), so the teardown below never ran
                // and the pf block and the session's DNS outlived the app
                // (the hazard at the top of this file). Run it now, before
                // the process ends: on a helper thread, on the async runtime
                // that is still alive, and waited for here at most the cap
                // plus its margin, so quitting still never hangs. Not on
                // Windows, where this path is Restart Manager's installer
                // shutdown, whose live session the next version resumes
                // (MR-1861), and the WFP block goes with the process anyway.
                //
                // MR-3350 / MR-3170: a restart is torn down here too, because
                // its request cannot be held open (below). The next start is
                // not trusted to clean up: without administrator rights it can
                // undo neither the name servers nor the blocks of a session
                // that was up.
                //
                // A Quit's teardown that this exit overtook is waited for here:
                // EXIT_TEARDOWN_DONE says when it is over.
                //
                // The order (record, teardown, clear) and its conditions are
                // `utils::end_of_run`, driven in
                // `utils::tests::the_end_of_the_run_records_then_tears_down_then_clears`.
                let app = app_handle.clone();
                let ran = utils::end_of_run(
                    utils::ExitFlags {
                        started: &EXIT_TEARDOWN_STARTED,
                        done: &EXIT_TEARDOWN_DONE,
                        restarting: &EXIT_RESTARTING,
                    },
                    cfg!(not(target_os = "windows")),
                    EXIT_TEARDOWN_CAP + EXIT_FALLBACK_MARGIN,
                    |started| {
                        commands::update_resume::record_if_exit_kept_the_session(
                            app_handle, started,
                        )
                    },
                    move |restarting| {
                        tauri::async_runtime::block_on(exit_teardown(&app, restarting));
                    },
                    // MR-2013: a copied account number whose one-minute clear
                    // has not run yet would outlive the process on the
                    // clipboard.
                    commands::clipboard::clear_on_exit,
                );
                if let Some(finished) = ran {
                    info!(
                        "Exit that was not held open — the teardown ran first (finished: {})",
                        finished
                    );
                }
            }
            if let RunEvent::ExitRequested { code, api, .. } = &event {
                // A restart (`updater::restart_into_update`, after an install
                // on macOS, once the session has ended) cannot be held
                // open — prevent_exit() is a documented no-op for
                // RESTART_EXIT_CODE — and must not be turned into a plain exit.
                // Let it through: off Windows the teardown runs at the end of
                // the run (`RunEvent::Exit`, above), and tauri starts the new
                // program after that. (W1-004: the Windows updater never comes
                // through here — its install calls std::process::exit(0) — which
                // is why install_update ends the session before installing.)
                if *code == Some(tauri::RESTART_EXIT_CODE) {
                    EXIT_RESTARTING.store(true, std::sync::atomic::Ordering::SeqCst);
                    // MR-3329: the user asked for this restart, so it is a
                    // normal end. If the teardown does not get to the block,
                    // the next start removes it, as before, and does not ask.
                    #[cfg(target_os = "macos")]
                    vpn::block_record::set(false);
                    // Windows: the full teardown cannot run. Nothing this build
                    // does to DNS outlives the process (the DNS guard is a
                    // dynamic WFP filter, and routes are journaled), but an
                    // adapter an OLDER build parked and this process adopted
                    // gets its restore attempt now: the relaunched instance
                    // would otherwise start without its resolvers. Takes the
                    // machine-state `std::sync::Mutex`, so the bound on this
                    // thread is one restore pass.
                    #[cfg(target_os = "windows")]
                    {
                        let restored = app_handle.state::<VpnManager>().restore_dns_blocking();
                        info!(
                            "Restart requested — skipping exit teardown (DNS restored: {})",
                            restored
                        );
                    }
                    #[cfg(not(target_os = "windows"))]
                    info!("Restart requested — the teardown runs at the end of the run");
                    return;
                }
                if !EXIT_TEARDOWN_STARTED.swap(true, std::sync::atomic::Ordering::SeqCst) {
                    // First exit request (tray Quit lands here too — app.exit()
                    // raises ExitRequested): hold the exit open, run the
                    // teardown, then re-request the exit.
                    info!("Application exit requested — tearing down VPN + kill switch first");
                    api.prevent_exit();
                    // WIN-FIX-3: the teardown below is a task on the async
                    // runtime, and so is the cap around it. A runtime that
                    // cannot run it (every worker stuck, as in the T5 hang)
                    // held the exit open for good, kill-switch block and all.
                    // This thread needs nothing from the runtime: past the cap
                    // it puts back what an older build parked and exits, and
                    // the WFP block, a dynamic session, goes with the process.
                    //
                    // WIN3-006: and it needs nothing the wedged teardown may
                    // hold. The log line writes birdo.log, the DNS restore
                    // takes the machine-state lock and WFP's engine; either can
                    // be what the teardown is stuck in. They get a few seconds
                    // on a thread of their own, and the exit does not wait for
                    // them past that.
                    let _ = std::thread::Builder::new()
                        .name("birdo-exit-fallback".into())
                        .spawn(|| {
                            std::thread::sleep(EXIT_TEARDOWN_CAP + EXIT_FALLBACK_MARGIN);
                            utils::exit_unless_torn_down(
                                &EXIT_TEARDOWN_DONE,
                                EXIT_FALLBACK_CLEANUP,
                                || {
                                    // Before the log line: the log can be what
                                    // the teardown is stuck in.
                                    #[cfg(not(target_os = "windows"))]
                                    last_exit_step_without_the_runtime();
                                    error!(
                                        "Exit teardown never ran to its end — exiting without it"
                                    );
                                    #[cfg(target_os = "windows")]
                                    {
                                        let _ = vpn::win_machine_state::release_dns_at_exit();
                                    }
                                    // MR-2013: this exit skips `RunEvent::Exit`.
                                    commands::clipboard::clear_on_exit();
                                },
                                || std::process::exit(0),
                            );
                        });
                    let app = app_handle.clone();
                    tauri::async_runtime::spawn(async move {
                        exit_teardown(&app, false).await;
                        EXIT_TEARDOWN_DONE.store(true, std::sync::atomic::Ordering::SeqCst);
                        app.exit(0);
                    });
                } else if !EXIT_TEARDOWN_DONE.load(std::sync::atomic::Ordering::SeqCst) {
                    // Teardown in flight (e.g. an impatient second tray Quit):
                    // keep holding the door. Our own re-exit lands after DONE.
                    api.prevent_exit();
                } else {
                    info!("Exit teardown complete — allowing exit");
                }
            }
        });
}

/// Set up a custom panic hook for crash recovery
///
/// This ensures that:
/// 1. Crashes are logged with full backtraces
/// 2. The VPN tunnel is properly cleaned up on crash
/// 3. Kill switch firewall rules are removed
fn setup_panic_hook() {
    let default_hook = std::panic::take_hook();

    std::panic::set_hook(Box::new(move |panic_info| {
        // Log the panic
        let location = panic_info
            .location()
            .map(|l| format!("{}:{}:{}", l.file(), l.line(), l.column()))
            .unwrap_or_else(|| "unknown".to_string());

        let message = if let Some(s) = panic_info.payload().downcast_ref::<&str>() {
            s.to_string()
        } else if let Some(s) = panic_info.payload().downcast_ref::<String>() {
            s.clone()
        } else {
            "Unknown panic".to_string()
        };

        // SEC-PII: Sanitize panic message before logging and writing to crash file.
        // Panic messages propagated from error chains can contain raw IP addresses,
        // emails, or hostnames. Apply the same PII redaction used for API errors.
        let message = crate::utils::redact::sanitize_error(&message);

        // MR-808: a panic before setup() decided the on-device log (WebView2
        // that will not start, a plugin that fails to initialise) would leave
        // nothing on disk. Decide from settings.json now, so the held lines
        // and the crash file are written when the saved choice is on.
        crate::utils::file_log::decide_from_saved_choice();

        error!("PANIC at {}: {}", location, message);
        error!("Backtrace:\n{:?}", std::backtrace::Backtrace::capture());

        // Clean up VPN and kill switch on crash
        // Use std::process::Command to ensure cleanup even if async runtime is broken
        cleanup_on_crash();

        // Write crash report to file for later analysis
        write_crash_report(&location, &message);

        // Call the default hook (will abort the process)
        default_hook(panic_info);
    }));
}

/// Clean up VPN resources when the app crashes.
///
/// FIX-2-1: WFP kill-switch filters are created with `FWPM_SESSION_FLAG_DYNAMIC`,
/// so Windows automatically removes them when the engine handle (and the
/// process) is closed — even on abnormal termination.  The explicit netsh
/// cleanup is therefore no longer necessary, but we keep a legacy fallback
/// (harmless no-op if no netsh rules exist) for defense-in-depth.
fn cleanup_on_crash() {
    error!("Performing emergency cleanup...");

    #[cfg(target_os = "windows")]
    {
        // WFP filters live in a dynamic session, closed with the process —
        // nothing to remove here. (W1-036: a netsh deletion of the pre-WFP
        // rule names ran here on every panic; it runs once per install now,
        // see `vpn::legacy_firewall`.)

        // What WFP does NOT clean up: the routes this session installed via
        // the physical gateway (W1-041), and any adapter an OLDER build parked
        // on `static none`. Both are in the on-disk journal, which is what this
        // is driven off — the in-memory state is unreachable from here.
        let dns_restored = vpn::dns_journal::reconcile();
        error!(
            "Emergency cleanup completed (WFP dynamic session auto-cleans filters, DNS restored: {})",
            dns_restored
        );
    }

    #[cfg(not(target_os = "windows"))]
    {
        // Beside another copy of the app, what is there now is that copy's.
        #[cfg(target_os = "linux")]
        if !crate::utils::running_copy::is_the_only_copy(std::time::Duration::ZERO) {
            error!("Emergency cleanup left out: another BirdoVPN is running");
            return;
        }

        // MR-3329: if the kill switch's block was up, the next start puts it
        // back and asks. Here it goes down: with no app running, nothing on
        // the screen could say why the Mac is offline, or end it.
        #[cfg(target_os = "macos")]
        vpn::block_record::note_crash();

        let dns_restored = clean_up_the_system();
        error!(
            "Emergency cleanup completed (firewall rules flushed, DNS restored: {})",
            dns_restored
        );
    }
}

/// Take out what a session put into the system, where no teardown does it: the
/// rules of pf or iptables, then the routes and the name servers. After a
/// crash, and when the teardown at exit was cut off ([`last_exit_step`]).
/// Synchronous, and it waits for no lock of the app's. Returns whether name
/// servers were put back.
#[cfg(not(target_os = "windows"))]
fn clean_up_the_system() -> bool {
    #[cfg(target_os = "macos")]
    {
        // F-032: restore pf's MAIN RULESET, not a named anchor.
        //
        // This used to run `pfctl -a com.birdo.vpn.killswitch -F all`, which flushes
        // an anchor that has been inert since #59 moved the kill switch to the main
        // ruleset (macOS's stock /etc/pf.conf never references the anchor, so pf
        // never evaluates it). Meanwhile pf rules loaded with `pfctl -f` live in the
        // kernel and SURVIVE process exit — unlike Windows WFP dynamic sessions,
        // which self-clean. So a panic while the kill switch was blocking left the
        // machine fully firewalled off, and a panic during a normal session left it
        // without IPv6, with no recovery short of a manual pfctl or a reboot.
        //
        // Only revert a ruleset carrying our marker anchor, so a third-party pf
        // configuration (LuLu, Murus, a hand-rolled /etc/pf.conf) is never clobbered.
        let ours = std::process::Command::new("pfctl")
            .args(["-s", "rules"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).contains("com.birdo.vpn"))
            .unwrap_or(false);
        if ours {
            let _ = std::process::Command::new("pfctl")
                .args(["-f", "/etc/pf.conf"])
                .output();
        }
        // Legacy anchor flush — harmless no-op, kept for mixed-upgrade hosts.
        let _ = std::process::Command::new("pfctl")
            .args(["-a", "com.birdo.vpn.killswitch", "-F", "all"])
            .output();
        // N3: and drop our pf reference — XNU keeps it past our exit. If the
        // kill switch's lock is held right now it cannot be taken here; the
        // journalled reference is then released at the next start.
        crate::commands::killswitch::release_pf_reference_now();

        // Restore DNS on every service configure_dns actually touched.
        //
        // This was one hard-coded `networksetup -setdnsservers Wi-Fi empty`,
        // while configure_dns points EVERY enabled service at the tunnel
        // resolvers (that multi-service leak is the reason it does so) and the
        // clean restore already iterates snapshot.all_dns. A Mac on Ethernet, on
        // a dock, with a second Wi-Fi service, or with Wi-Fi renamed was left
        // pointing at a resolver that no longer exists — and `empty` silently
        // discarded any static DNS the user had deliberately set on Wi-Fi. The
        // journal puts each service back to exactly what it had, and only while
        // it still holds the resolvers we installed.
        let dns_restored = vpn::dns_journal::reconcile();
        let _ = std::process::Command::new("dscacheutil")
            .args(["-flushcache"])
            .output();
        dns_restored
    }

    #[cfg(target_os = "linux")]
    {
        // Remove iptables kill switch rules
        vpn::firewall_linux::emergency_cleanup();

        // F-001: and the connect-window IPv6 leak block, which lives in its own
        // chain and is NOT touched by the kill switch's cleanup. ip6tables rules
        // survive process exit, so without this a crash leaves the host with no
        // IPv6 until the next successful connect/disconnect cycle.
        vpn::tunnel_linux::remove_ipv6_leak_block();

        // MR-2135: and a DNS hold, should the app exit mid-switch.
        vpn::tunnel_linux::remove_dns_hold();
        // And the session's DNS guard.
        vpn::tunnel_linux::remove_dns_guard();

        // Restore DNS. `resolvectl revert` is only half of it, despite the old
        // comment's "or": configure_dns OVERWRITES /etc/resolv.conf on every
        // host where the file is not the systemd stub (see
        // resolv_conf_uses_resolved), which is most of them — Ubuntu images with
        // a replaced resolv.conf, Debian resolvconf, NetworkManager dns=default,
        // WSL, containers. Reverting only the link left the file pointing at
        // tunnel resolvers that die with the process. The journal restores the
        // exact pre-connect bytes, and only while the file still carries our
        // marker.
        let _ = std::process::Command::new("resolvectl")
            .args(["revert", "birdo0"])
            .output();
        vpn::dns_journal::reconcile()
    }
}

/// Where crash reports are written.
fn crash_dir() -> crate::utils::safe_fs::OwnedDir {
    crate::utils::file_log::crash_dir_in(
        dirs::data_local_dir().unwrap_or_else(|| std::path::PathBuf::from(".")),
    )
}

/// Write crash report to a file for later analysis
fn write_crash_report(location: &str, message: &str) {
    use std::io::Write;

    // MR-808: a crash file is part of the on-device log, so it is written
    // only while the user keeps that log on, and never while the choice is
    // unknown (the panic hook decides from settings.json first when it can).
    if !crate::utils::file_log::persists() {
        return;
    }

    let crash_dir = crash_dir();

    // R5: created (if absent) inside verified, held parents and held for the
    // write, never by path; a folder that cannot be verified gets no crash
    // file. (`hold_open`, not `ensure_held`: this runs in the panic hook,
    // which must not touch the held set's lock.)
    let Ok(_held) = crash_dir.hold_open() else {
        return;
    };

    // P6-CLI-D-05: crash files used to accumulate forever (a permanent,
    // timestamped on-disk history on a product that claims to retain
    // nothing). The window, and the newest few — one place short of the cap,
    // for the report written below.
    crate::utils::log_retention::prune_crash_reports(
        &crash_dir,
        chrono::Utc::now(),
        crate::utils::log_retention::KEEP_CRASH_REPORTS - 1,
    );

    let timestamp = chrono::Utc::now().format("%Y%m%d_%H%M%S");
    let crash_name = format!("crash_{}.txt", timestamp);
    let crash_file = crash_dir.join(&crash_name);

    // MR-1945 H1 / P6-CLI-D-08: created new through a checked handle (never a
    // raw path a planted link could redirect), owner-only on multi-user Unix
    // hosts, in the crash directory held open for the process lifetime.
    if let Ok(mut file) = crash_dir.create_new(&crash_name) {
        let _ = writeln!(file, "BirdoVPN Crash Report");
        let _ = writeln!(file, "=====================");
        let _ = writeln!(file, "Time: {}", chrono::Utc::now().to_rfc3339());
        let _ = writeln!(file, "Location: {}", location);
        let _ = writeln!(file, "Message: {}", message);
        let _ = writeln!(file);
        let _ = writeln!(file, "Backtrace:");
        // Backtraces can carry PII in path segments (home directory = local
        // username) and panic payload fragments — run them through the same
        // redaction as everything else that reaches disk.
        let backtrace = format!("{:?}", std::backtrace::Backtrace::capture());
        let _ = writeln!(file, "{}", crate::utils::redact::sanitize_error(&backtrace));

        error!("Crash report written to {:?}", crash_file);
    }
}
