//! Auto-update commands
//!
//! P1-dk-updater-unpinned: the update check and the installer download used to
//! run through `@tauri-apps/plugin-updater`'s JavaScript API, which builds its
//! OWN reqwest client inside the plugin. That client is not certificate-pinned,
//! so the ONE network path that decides "are you allowed to keep running this
//! build" was the only path in the app a mis-issued certificate could sit on.
//! That was survivable while being out of date was cosmetic; it is not
//! survivable now that the backend hard-blocks clients below a version floor
//! (see `api::upgrade_gate`) — a forced-update policy whose update channel can
//! be silently suppressed is an attack surface, not a safety feature.
//!
//! So the check/download now run in Rust through
//! `UpdaterBuilder::configure_client`, which lets us hand the plugin the SAME
//! `api::cert_pin` verifier and the SAME pin set every other Birdo client path
//! uses (CA-chain SPKI pinning layered on top of full WebPKI validation).
//! There is no second pinning implementation and no unpinned fallback: if the
//! chain cannot be verified the TLS handshake fails and the check returns an
//! error — FAIL CLOSED, no update rather than an unverified update.
//!
//! The one wrinkle is that the updater's two requests do NOT go to the same
//! host. The manifest check hits `api.birdo.app`, which our pins cover. The
//! installer download goes wherever the manifest points, which today is a
//! GitHub release asset — a host our pins were never going to match, so
//! enforcing them there would fail EVERY install rather than securing any of
//! them. We therefore use `cert_pin::rustls_config_pinning_birdo_hosts_only()`:
//! the check (the leg a MITM would suppress) stays fully pinned, the download
//! gets full WebPKI validation, and the minisign signature on the bundle stays
//! the authority on what is allowed to run. That function's doc comment carries
//! the measured chains and the full reasoning.
//!
//! The webview's direct access to the plugin's own (unpinned) IPC commands is
//! revoked in `capabilities/default.json` — `updater:default` is gone — so the
//! unpinned path cannot be reached from the frontend at all.
//!
//! MR-1824: that GitHub download is also why a kill-switch block holds it on
//! macOS and Linux — see [`download_route`].
//!
//! Both requests look their hosts up through [`UpdaterDns`]: over HTTPS, as
//! the API client does, while a kill-switch block is up and no tunnel carries
//! traffic, and through the system's resolver the rest of the time.
//!
//! MR-1722: on Windows the plugin verifies the signature on the downloaded
//! bytes in memory, then writes the installer to a temporary directory and
//! launches it — elevated, since this app is. That directory was the user's
//! `%TEMP%`, where any process of theirs could swap the verified installer
//! for its own between the write and the launch. It is now a fresh folder in
//! the admin-only `%ProgramData%\BirdoVPN` ([`AdminOnlyTemp`]).

use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager};
use tauri_plugin_updater::UpdaterExt;

use crate::commands::session::{connect_session, end_session, ConnectTarget, EndReason};
use crate::commands::tray::{restore_and_focus, set_tray_visible};
use crate::utils::redact::for_ipc;
use crate::vpn::AutoReconnectService;

/// Event carrying installer download progress to the frontend.
pub const DOWNLOAD_PROGRESS_EVENT: &str = "updater-download-progress";

/// Get current app version
#[tauri::command]
pub fn get_app_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// The forced-version-floor requirement, if the backend has already refused
/// this build (HTTP 426 — see `api::upgrade_gate`).
///
/// The gate normally reaches the UI via the `update-required` event, but a
/// client can be refused before the webview has mounted a listener (the very
/// first `get_auth_state` on launch, for instance), so the frontend also reads
/// this once at startup. Otherwise the wall would only appear after a second,
/// pointless refused request.
#[tauri::command]
pub fn get_required_update() -> Option<crate::api::upgrade_gate::RequiredUpdate> {
    crate::api::upgrade_gate::required_update()
}

/// An available update, as reported to the frontend.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub version: String,
    pub current_version: String,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct DownloadProgress {
    downloaded: u64,
    /// `None` when the server sent no Content-Length.
    content_length: Option<u64>,
}

/// Build an `Updater` whose HTTP client is the pinned one.
///
/// `configure_client` is applied to BOTH requests the plugin makes — the
/// manifest check and the installer download (the closure is carried into the
/// `Update` the check returns, `tauri-plugin-updater` 2.9.0) — so neither can
/// fall back to a client we did not configure. The verifier itself decides
/// which of the two is pin-checked; see the module docs. Errors are returned,
/// never swallowed.
fn pinned_updater(app: &AppHandle) -> Result<tauri_plugin_updater::Updater, String> {
    let exit_app = app.clone();
    let dns_app = app.clone();
    app.updater_builder()
        // W1-004 backstop. On Windows `install()` runs this hook and then
        // `std::process::exit(0)`, so no exit teardown can follow it.
        // `install_update` ends the session BEFORE installing; this only
        // retries DNS an older build left parked, if a teardown timed out.
        //
        // REVIEW-WIN-002: the hook runs BEFORE `ShellExecuteW` launches the
        // installer (tauri-plugin-updater 2.14.0, unchanged since 2.11.0,
        // updater.rs `install_inner`: extract → hook → ShellExecuteW → Err if
        // it failed, else exit(0)), so it must do nothing a failed launch
        // cannot undo. Setting the hook replaces the plugin's own, which is
        // `cleanup_before_exit()` (lib.rs): it DROPS every tray icon and hides
        // every window (tauri 2.12.0 app.rs, as in 2.11.5),
        // and when an antivirus quarantined the installer the process lived
        // on invisible, with the VPN already off. The tray is hidden instead
        // (no ghost icon after a real exit) and `install_update` shows it
        // again on failure; the window stays as it is until the exit.
        .on_before_exit(move || {
            #[cfg(target_os = "windows")]
            {
                let _ = exit_app
                    .state::<crate::vpn::VpnManager>()
                    .restore_dns_blocking();
            }
            set_tray_visible(&exit_app, false);
        })
        // Bound the request so a black-holing middlebox cannot park the UI in
        // "checking" forever; the frontend also races its own timeout.
        .timeout(Duration::from_secs(30))
        .configure_client(move |builder| {
            let app = dns_app.clone();
            let builder = builder
                .dns_resolver(UpdaterDns(move || blocked_without_tunnel(app.clone())))
                // Plaintext HTTP would bypass the pin entirely; refuse it even
                // if a future config ever names an http:// endpoint.
                .https_only(true);
            crate::api::key_exchange::updater_with_tls(
                builder,
                crate::api::cert_pin::rustls_config_pinning_birdo_hosts_only(),
            )
        })
        .build()
        .map_err(|e| format!("Updater unavailable: {e}"))
}

/// How the updater's client finds a host. `.0` says, at each lookup, whether a
/// block is up with no tunnel behind it: port-53 DNS does not leave the
/// machine then, on any platform, and the app's own HTTPS does. So the lookup
/// goes the API client's way (`api::doh_resolver`). Otherwise the system
/// answers, as it would for a client without a resolver of its own.
struct UpdaterDns<B>(B);

impl<B, F> reqwest_updater::dns::Resolve for UpdaterDns<B>
where
    B: Fn() -> F + Send + Sync,
    F: std::future::Future<Output = bool> + Send + 'static,
{
    fn resolve(&self, name: reqwest_updater::dns::Name) -> reqwest_updater::dns::Resolving {
        let blocked = (self.0)();
        Box::pin(async move {
            let host = name.as_str();
            let addrs: Vec<std::net::SocketAddr> = if blocked.await {
                crate::api::doh_resolver::resolve_host(host).await?
            } else {
                // Port 0: the client puts the URL's port in.
                tokio::net::lookup_host((host, 0)).await?.collect()
            };
            Ok(Box::new(addrs.into_iter()) as reqwest_updater::dns::Addrs)
        })
    }
}

/// A kill-switch block is up and no tunnel carries traffic through it.
async fn blocked_without_tunnel(app: AppHandle) -> bool {
    if !crate::commands::killswitch::platform_is_blocking() {
        return false;
    }
    let state = app.state::<crate::vpn::VpnManager>().get_state().await;
    !state.is_tunnel_active()
}

/// Check the pinned update endpoint. `Ok(None)` means "already up to date".
#[tauri::command]
pub async fn check_for_updates(app: AppHandle) -> Result<Option<UpdateInfo>, String> {
    check(&app).await.map_err(for_ipc)
}

async fn check(app: &AppHandle) -> Result<Option<UpdateInfo>, String> {
    let updater = pinned_updater(app)?;
    match updater.check().await {
        Ok(Some(update)) => Ok(Some(UpdateInfo {
            version: update.version.clone(),
            current_version: update.current_version.clone(),
            notes: update.body.clone(),
        })),
        Ok(None) => Ok(None),
        Err(e) => {
            tracing::warn!("Update check failed: {e}");
            Err(format!("Update check failed: {e}"))
        }
    }
}

/// What a failed install does about the VPN session it ended
/// (REVIEW-WIN-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reconnect {
    /// There was no session to put back.
    None,
    /// The UI offers Reconnect.
    Offered,
    /// Always-on: Rust is already reconnecting.
    Automatic,
}

/// `install_update`'s error: which stage failed, so the UI can say the right
/// thing — "could not be downloaded or verified" is false for an installer
/// that was verified and then failed to start.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateFailure {
    /// `check_failed`, `download_failed`, `install_failed`, or
    /// [`HELD_BY_KILL_SWITCH`]: nothing was attempted, the download waits.
    pub code: &'static str,
    pub message: String,
    pub reconnect: Reconnect,
}

impl UpdateFailure {
    fn before_install(code: &'static str, message: String) -> Self {
        Self {
            code,
            message: for_ipc(message),
            reconnect: Reconnect::None,
        }
    }
}

/// `install_update`'s code for a download a kill-switch block holds back
/// (MR-1824). The UI says why it waits; it starts again by itself only once
/// nothing is active (the install ends the session and lifts the block), and
/// once the tunnel is up it is offered again (`session/updater.ts`).
pub const HELD_BY_KILL_SWITCH: &str = "held_by_kill_switch";

/// How the installer download would leave the machine right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DownloadRoute {
    /// No block is up, or the block lets this app's HTTPS through (Windows).
    Open,
    /// A block is up and the tunnel carries the download through it: every
    /// block permits the tunnel's own interface, and the tunnel holds the
    /// default route.
    Tunnel,
    /// A block is up and nothing carries the download: it would be dropped.
    HeldByKillSwitch,
}

/// MR-1824: may the installer download start now?
///
/// The manifest's `url` is a GitHub release asset (github.com, redirected to
/// release-assets.githubusercontent.com — measured 2026-10-08 for
/// darwin-aarch64 and linux-x86_64 1.4.46). The Windows block permits this
/// executable's tcp/443 to any host (`app_permitted`), so it never holds
/// the download. The macOS and Linux blocks let root's tcp/443 reach ONLY
/// the control plane — the API and DoH addresses (`pf_policy`,
/// `iptables_policy`) — and they stay that narrow on purpose: permitting
/// GitHub's front and its CDN would let every root process on the machine
/// reach them from the real address, through exactly the window the kill
/// switch seals. So there the download waits for a tunnel to carry it, or
/// for the block to lift, instead of timing out as "could not be
/// downloaded".
fn download_route(app_permitted: bool, blocking: bool, tunnel_connected: bool) -> DownloadRoute {
    if !blocking || app_permitted {
        DownloadRoute::Open
    } else if tunnel_connected {
        DownloadRoute::Tunnel
    } else {
        DownloadRoute::HeldByKillSwitch
    }
}

/// After a failed install: put the session back automatically only where the
/// user asked never to be unprotected (always-on), offer it otherwise.
fn reconnect_after_failed_install(had_session: bool, always_on: bool) -> Reconnect {
    match (had_session, always_on) {
        (false, _) => Reconnect::None,
        (true, true) => Reconnect::Automatic,
        (true, false) => Reconnect::Offered,
    }
}

/// Whether the user asked never to be unprotected: kill switch and lockdown
/// both on. A settings file that cannot be read gives the defaults' answer
/// (yes, on Windows), as every other Rust read of such a file does (MR-1943).
/// It used to give no, which left the user unprotected after a failed install
/// until they accepted the offered reconnect.
fn is_always_on(loaded: Result<crate::commands::settings::AppSettings, String>) -> bool {
    let settings = loaded.unwrap_or_default();
    settings.killswitch_enabled && settings.lockdown_mode
}

/// The install failed after the session was ended for it. Bring the app back
/// into view and decide about the session (REVIEW-WIN-002).
async fn recover_from_failed_install(
    app: &AppHandle,
    resume: Option<ConnectTarget>,
    error: String,
) -> UpdateFailure {
    set_tray_visible(app, true);
    restore_and_focus(app);
    let always_on = is_always_on(crate::commands::settings::load_settings_off_runtime(app).await);
    let reconnect = reconnect_after_failed_install(resume.is_some(), always_on);
    if let (Reconnect::Automatic, Some(target)) = (reconnect, resume) {
        tracing::info!("Update install failed under always-on — reconnecting");
        let app = app.clone();
        tauri::async_runtime::spawn(async move {
            if let Err(e) = connect_session(&app, target).await {
                tracing::warn!("Reconnect after a failed update install failed: {}", e);
            }
        });
    }
    UpdateFailure {
        code: "install_failed",
        message: for_ipc(format!("Update failed: {error}")),
        reconnect,
    }
}

/// Download and install the available update.
///
/// The re-check that runs first goes to `api.birdo.app` and IS pin-checked. The
/// download that follows is validated by WebPKI plus the plugin's minisign
/// signature check on the downloaded bundle, which is unchanged and remains the
/// authority on what gets executed.
///
/// W1-004: download, END THE SESSION, then install. On Windows the plugin's
/// install launches the installer and calls `std::process::exit(0)`: no
/// `RunEvent::ExitRequested`, so no exit teardown ever ran. Every in-app update
/// while connected left the machine state of the session behind for the
/// whole install, the server peer held, and xray running with its file locked
/// against the installer. The download is verified before anything is torn
/// down, so a failed download leaves the session alone.
///
/// REVIEW-WIN-002: an install that fails after that (an antivirus holding the
/// installer, say) brings the tray and the window back, says it was the
/// install that failed, and offers to reconnect — or, under always-on,
/// reconnects. The process only exits once the installer is running.
///
/// MR-1824: off Windows, while a kill-switch block is up and no tunnel
/// carries the download, nothing is attempted: the error is
/// [`HELD_BY_KILL_SWITCH`] ([`download_route`]).
///
/// MR-1861: the session it ends is recorded first, and the version it
/// installs connects it again at its first start (`update_resume`).
///
/// Emits [`DOWNLOAD_PROGRESS_EVENT`] as bytes arrive. Returns `Ok(false)` if the
/// re-check found nothing to install.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<bool, UpdateFailure> {
    // L4: one install at a time. A second call must not run
    // `fresh_updates_dir` (which would delete the first call's installer) or
    // redirect/restore TMP/TEMP while the first install is mid-flight. The
    // guard resets the flag on every return; a successful Windows install
    // exits the process before it would, which is correct.
    static INSTALLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let Some(_install_guard) = InstallGuard::take(&INSTALLING) else {
        return Err(UpdateFailure::before_install(
            "install_failed",
            "An update install is already in progress".to_string(),
        ));
    };

    let tunnel_connected = app
        .state::<crate::vpn::VpnManager>()
        .get_state()
        .await
        .is_tunnel_active();
    let route = download_route(
        cfg!(target_os = "windows"),
        crate::commands::killswitch::platform_is_blocking(),
        tunnel_connected,
    );
    if route == DownloadRoute::HeldByKillSwitch {
        tracing::info!("Update download held: a kill-switch block is up and no tunnel carries it");
        return Err(UpdateFailure::before_install(
            HELD_BY_KILL_SWITCH,
            "The kill switch is blocking the update download".to_string(),
        ));
    }

    let updater =
        pinned_updater(&app).map_err(|e| UpdateFailure::before_install("check_failed", e))?;
    let update = match updater.check().await {
        Ok(Some(update)) => update,
        Ok(None) => return Ok(false),
        Err(e) => {
            tracing::warn!("Update re-check before install failed: {e}");
            return Err(UpdateFailure::before_install(
                "check_failed",
                format!("Update check failed: {e}"),
            ));
        }
    };

    let progress_app = app.clone();
    let mut downloaded: u64 = 0;
    let bundle = update
        .download(
            move |chunk_len, content_length| {
                downloaded = downloaded.saturating_add(chunk_len as u64);
                let _ = progress_app.emit(
                    DOWNLOAD_PROGRESS_EVENT,
                    DownloadProgress {
                        downloaded,
                        content_length,
                    },
                );
            },
            // The plugin checks the signature after this call.
            || tracing::info!("Update downloaded; checking its signature"),
        )
        .await
        .map_err(|e| {
            tracing::warn!("Update download failed: {e}");
            UpdateFailure::before_install("download_failed", format!("Update failed: {e}"))
        })?;

    // The session the install is about to end, so a failed install can put
    // it back. Present exactly while a session is being kept or recovered.
    // Captured BEFORE the teardown, which clears the live session.
    let resume = app
        .state::<AutoReconnectService>()
        .current_info()
        .await
        .map(|info| ConnectTarget::of(&info));

    // MR-1722: the admin-only folder the installer is written to and launched
    // from, made BEFORE the teardown so a machine where it cannot be made
    // keeps its session; a launch from the user's %TEMP% is never the fallback.
    #[cfg(windows)]
    let updates_dir = match crate::utils::in_place(crate::utils::protected_dir::fresh_updates_dir) {
        Ok(dir) => dir,
        Err(e) => {
            // L6: nothing has been recorded or torn down yet, so there is no
            // resume record to leave stale.
            tracing::warn!("Update not installed: no admin-only folder for the installer ({e})");
            return Err(UpdateFailure::before_install(
                "install_failed",
                format!("Update failed: {e}"),
            ));
        }
    };
    tracing::info!("Update downloaded and verified — ending the session to install");

    // MR-1861 / L6: record the session to resume only once the install is
    // actually going ahead (the installer folder is ready), so an earlier
    // failure never leaves a stale record behind. Windows exits inside
    // `install` below; the new version resumes at its first start.
    let installed = end_session_then_install(
        || {
            if let Some(target) = &resume {
                crate::commands::update_resume::record(target);
            }
        },
        || end_session(&app, EndReason::Update),
        || {
            // L1: redirect TMP/TEMP to the admin-only folder for the duration of
            // `install` ONLY — not the teardown above or any child it spawned —
            // and restore them deterministically when it returns. On Windows a
            // successful `install` exits the process from inside, so the restore
            // runs only on the failure path (and the single-flight guard above
            // keeps a second call from restoring them mid-install).
            //
            // MR-2013: on Windows `install` exits the process from inside, past
            // `RunEvent::Exit`: a copied account number still owed its clear
            // would stay on the clipboard.
            #[cfg(windows)]
            {
                let env = AdminOnlyTemp::to(&updates_dir);
                crate::commands::clipboard::clear_on_exit();
                env
            }
            #[cfg(not(windows))]
            crate::commands::clipboard::clear_on_exit()
        },
        || crate::utils::in_place(|| update.install(bundle)),
    )
    .await;
    if let Err(e) = installed {
        tracing::warn!("Update install failed: {e}");
        // Still this version, still running: nothing for a next start to resume.
        crate::commands::update_resume::discard();
        return Err(recover_from_failed_install(&app, resume, e.to_string()).await);
    }

    Ok(true)
}

/// L4: the single-flight claim on an install. Taken from `flag`; dropping it
/// gives the flag back on every return. Apart from `install_update` so a test
/// can drive it on a flag of its own.
struct InstallGuard<'a>(&'a std::sync::atomic::AtomicBool);

impl<'a> InstallGuard<'a> {
    /// `None` when an install already holds `flag`.
    fn take(flag: &'a std::sync::atomic::AtomicBool) -> Option<Self> {
        if flag.swap(true, std::sync::atomic::Ordering::SeqCst) {
            None
        } else {
            Some(Self(flag))
        }
    }
}

impl Drop for InstallGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, std::sync::atomic::Ordering::SeqCst);
    }
}

/// W1-004 / MR-1861 / L1: what `install_update` does once the bundle is
/// downloaded and verified, in its order, apart from the updater so a test
/// can drive it with fakes: `record` the session to resume, `end` the session
/// (the Windows install exits the process, so it must already be over), then
/// `prepare` the install (the TMP/TEMP redirect and the clipboard clear; what
/// it returns lives until `install` has returned), then `install`.
async fn end_session_then_install<G, T, E, F>(
    record: impl FnOnce(),
    end: impl FnOnce() -> F,
    prepare: impl FnOnce() -> G,
    install: impl FnOnce() -> Result<T, E>,
) -> Result<T, E>
where
    F: std::future::Future,
{
    record();
    end().await;
    let _prepared = prepare();
    install()
}

/// The restart into an installed update: the click on "Restart" in Settings, or
/// on "Restart to finish" on the "Update required" screen, and nothing else.
/// What is up ends first ([`end_session_to_restart`]), and the new version
/// starts only once that is gone. Answers `false` when this version stays
/// instead: the teardown did not run to its end, or something is left
/// ([`left_in_the_system`]). The window then says so.
///
/// macOS only, today: the window offers the restart after an install inside the
/// app, and Linux has no such install. Before Linux gets one, decide anew
/// whether a restart may lift the kill switch's block there.
#[tauri::command]
pub async fn restart_into_update(app: AppHandle) -> bool {
    restart_once_ended(end_session_to_restart(&app), left_in_the_system, || {
        app.request_restart()
    })
    .await
}

/// [`restart_into_update`]'s order, apart from the app so a test can drive it:
/// the `end` of the session, a look at what is `left` of it, then `restart`.
async fn restart_once_ended(
    end: impl std::future::Future<Output = bool>,
    left: impl FnOnce() -> bool,
    restart: impl FnOnce(),
) -> bool {
    if !end.await {
        tracing::error!("Not restarted into the update: the teardown did not run to its end");
        return false;
    }
    if left() {
        tracing::error!(
            "Not restarted into the update: the session's block or its name servers are still there"
        );
        return false;
    }
    restart();
    true
}

/// What a session can leave behind that takes this version's rights to remove:
/// the kill switch's block, and name servers that were not put back.
///
/// On macOS a block that is loaded counts even while pf is off, because it
/// blocks again as soon as pf is switched on. An IPv6 leak block that stayed is
/// not seen here; the teardown logs it.
fn left_in_the_system() -> bool {
    #[cfg(target_os = "macos")]
    let block = crate::commands::killswitch::pf_blocking_active();
    #[cfg(not(target_os = "macos"))]
    let block = crate::commands::killswitch::platform_is_blocking();
    block || !crate::vpn::dns_journal::degradation_report().is_empty()
}

/// MR-3350 / MR-3170: the end of a session at the restart into an installed
/// update. [`restart_into_update`] runs it before it asks for the restart, and
/// `main.rs` once more at the end of the run, for what came up in between.
///
/// `install_update` ended the session of its time, but the old version runs on
/// until the restart and can connect again. That session gets the same
/// teardown, so that no name server, IPv6 block or kill switch block of it
/// outlives the process.
///
/// It is the update that ends this session too, not the user, so the new
/// version puts it back (MR-1861): it goes on record, in place of the one
/// `install_update` put there, and ends with [`EndReason::Update`], the one end
/// that keeps the record. With no session up, the record stays as it is.
///
/// The kill switch's block goes as well. macOS starts the new version, through
/// `open`, and it may not have the rights to lift a block: one left up would
/// keep the Mac offline. The text beside both buttons says so before a click
/// (`RESTART_WORDS` in `session/updater.ts`).
///
/// Answers what [`end_session`] does: whether the teardown ran to its end.
pub async fn end_session_to_restart(app: &AppHandle) -> bool {
    let up = app
        .state::<AutoReconnectService>()
        .current_info()
        .await
        .map(|info| ConnectTarget::of(&info));
    record_then_end(up, crate::commands::update_resume::record, || {
        end_session(app, EndReason::Update)
    })
    .await
}

/// [`end_session_to_restart`], apart from the app so a test can drive it:
/// `record` the session that is `up`, if one is, then `end` it. The end runs
/// either way: a connection attempt or a block without a tunnel is no session
/// on record, and must not outlive the app either. Answers what the end does.
async fn record_then_end<S, F>(
    up: Option<S>,
    record: impl FnOnce(&S),
    end: impl FnOnce() -> F,
) -> F::Output
where
    F: std::future::Future,
{
    if let Some(session) = &up {
        record(session);
    }
    end().await
}

/// MR-1722: this process's temporary directory, pointed at a fresh
/// admin-only folder (`%ProgramData%\BirdoVPN\updates`) for as long as the
/// guard lives.
///
/// WHY THE ENVIRONMENT. tauri-plugin-updater 2.14.0 offers no way to choose
/// where the installer goes, or to launch it ourselves with what `install`
/// passes it: on Windows `Update::install` (which re-verifies the bytes in
/// memory first, since 2.14.0) -> `extract` -> `write_to_temp` ->
/// `make_temp_dir` makes `tempfile::Builder::new().tempdir()`, which is
/// `std::env::temp_dir()` (tempfile 3.27, no override set), which is
/// `GetTempPath2W` — `%TMP%`, then `%TEMP%` — for a process that is not
/// SYSTEM; it writes the installer there and `ShellExecuteW`s it from there.
/// Pointing TMP and TEMP at an admin-only folder puts both the write and the
/// launch out of reach of the user's unelevated processes, with no fork. The
/// folder inherits the protected DACL (SYSTEM and Administrators; owner
/// rights cut to READ_CONTROL), and so does everything the plugin creates in
/// it. The installer inherits the environment, so NSIS's own plugin folder
/// lands there too rather than in the user's %TEMP%.
///
/// `tests::the_installer_temp_dir_is_pinned_to_the_plugin_that_honours_it`
/// fails on any bump of the plugin, so this is re-checked against the new
/// version's `install`, not assumed.
#[cfg(windows)]
struct AdminOnlyTemp {
    tmp: Option<std::ffi::OsString>,
    temp: Option<std::ffi::OsString>,
}

#[cfg(windows)]
impl AdminOnlyTemp {
    fn to(dir: &std::path::Path) -> Self {
        let saved = Self {
            tmp: std::env::var_os("TMP"),
            temp: std::env::var_os("TEMP"),
        };
        // SetEnvironmentVariableW: thread-safe on Windows.
        std::env::set_var("TMP", dir);
        std::env::set_var("TEMP", dir);
        saved
    }
}

#[cfg(windows)]
impl Drop for AdminOnlyTemp {
    fn drop(&mut self) {
        for (name, value) in [("TMP", self.tmp.take()), ("TEMP", self.temp.take())] {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    /// Behind a block with no tunnel a host is found the API client's way,
    /// otherwise by the system. The choice is made at each lookup, so one
    /// client follows a block that comes up or goes away.
    #[tokio::test]
    async fn the_updater_finds_its_hosts_behind_a_block_too() {
        use reqwest_updater::dns::Resolve;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::Arc;

        // Only the API client's cache knows this name and this address.
        let host = "updater-lookup.test.invalid";
        let cached: std::net::SocketAddr = "203.0.113.25:443".parse().unwrap();
        crate::api::doh_resolver::remember_for_test(host, vec![cached]);

        let blocked = Arc::new(AtomicBool::new(false));
        let dns = super::UpdaterDns({
            let blocked = Arc::clone(&blocked);
            move || std::future::ready(blocked.load(Ordering::SeqCst))
        });
        let look_up = |host: &str| {
            let found = dns.resolve(host.parse().unwrap());
            async move { found.await.map(Iterator::collect::<Vec<_>>) }
        };

        assert!(!look_up(host).await.is_ok_and(|found| found == [cached]));
        let system = look_up("localhost").await.expect("the system's answer");
        assert!(!system.is_empty() && system.iter().all(|a| a.ip().is_loopback() && a.port() == 0));
        blocked.store(true, Ordering::SeqCst);
        assert_eq!(look_up(host).await.expect("the cached answer"), [cached]);
        blocked.store(false, Ordering::SeqCst);
        assert!(!look_up(host).await.is_ok_and(|found| found == [cached]));
    }

    /// The updater's client really gets that lookup, and what decides it is
    /// the platform's block and the tunnel.
    #[test]
    fn the_updaters_client_takes_the_lookup_that_follows_the_block() {
        let source = include_str!("updater.rs");
        let body = |signature: &str| {
            let body = &source[source.find(signature).expect(signature)..];
            &body[..body.find("\n}").unwrap()]
        };
        let updater = body("fn pinned_updater(");
        let client = &updater[updater.find(".configure_client(").unwrap()..];
        assert!(client.contains(".dns_resolver(UpdaterDns(move || blocked_without_tunnel("));
        let decides = body("async fn blocked_without_tunnel(");
        assert!(decides.contains("platform_is_blocking()"));
        assert!(decides.contains("!state.is_tunnel_active()"));
    }

    /// W1-004 / MR-1861 / L1 (MA-DESK-013): after the verified download, the
    /// session to resume is recorded, the session is ended, the install is
    /// prepared (TMP/TEMP redirect, clipboard clear) and only then installed,
    /// and what the preparation holds is released after the install returns,
    /// on its failure path too. Driven with fakes through the function
    /// `install_update` calls; breaking the order or the scope fails it.
    #[test]
    fn the_session_ends_before_the_install_and_the_redirect_outlasts_it() {
        use std::sync::{Arc, Mutex};

        struct Restores(Arc<Mutex<Vec<&'static str>>>);
        impl Drop for Restores {
            fn drop(&mut self) {
                self.0.lock().unwrap().push("restore");
            }
        }

        let log = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let step = |name: &'static str| {
            let log = Arc::clone(&log);
            move || log.lock().unwrap().push(name)
        };
        let ended = {
            let log = Arc::clone(&log);
            move || async move {
                // The session's end takes real time: nothing after it may
                // start before it finishes.
                tokio::task::yield_now().await;
                log.lock().unwrap().push("end");
            }
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();

        // A failed install: the error comes back, and the redirect is put
        // back after the install attempt, not before it.
        let installed: Result<(), &str> = runtime.block_on(super::end_session_then_install(
            step("record"),
            ended.clone(),
            {
                let log = Arc::clone(&log);
                move || {
                    log.lock().unwrap().push("prepare");
                    Restores(log)
                }
            },
            {
                let install = step("install");
                move || {
                    install();
                    Err("the installer is held")
                }
            },
        ));
        assert_eq!(installed, Err("the installer is held"));
        assert_eq!(
            *log.lock().unwrap(),
            ["record", "end", "prepare", "install", "restore"]
        );

        // A successful one returns what the install returned.
        log.lock().unwrap().clear();
        let installed: Result<u8, &str> = runtime.block_on(super::end_session_then_install(
            step("record"),
            ended,
            step("prepare"),
            || Ok(7),
        ));
        assert_eq!(installed, Ok(7));
        assert_eq!(*log.lock().unwrap(), ["record", "end", "prepare"]);
    }

    /// W1-004 / MR-1722 / L6: what the behavioural test above cannot see is
    /// which calls `install_update` hands that function, and what comes before
    /// it: the download, then the admin-only installer folder, before the
    /// session is recorded or ended; never a combined download-and-install.
    #[test]
    fn install_update_wires_the_real_steps_after_the_download_and_the_folder() {
        let source = include_str!("updater.rs");
        let body = &source[source.find("pub async fn install_update(").unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        let download = body.find(".download(").expect("download");
        let folder = body
            .find("protected_dir::fresh_updates_dir")
            .expect("fresh_updates_dir");
        let sequence = body
            .find("end_session_then_install(")
            .expect("the install sequence");
        assert!(download < folder && folder < sequence);
        // MR-659: the log says "verified" once the download has returned, which
        // is after the plugin's signature check, and not in its callback; and
        // "ending the session" once nothing can stop the install any more.
        let returned = download + body[download..].find(".await").expect("its end");
        let verified = body
            .find("Update downloaded and verified")
            .expect("the log line");
        assert!(returned < verified && folder < verified && verified < sequence);
        let sequence = &body[sequence..];
        for wired in [
            "update_resume::record(target)",
            "end_session(&app, EndReason::Update)",
            "AdminOnlyTemp::to(&updates_dir)",
            "clipboard::clear_on_exit()",
            "update.install(bundle)",
        ] {
            assert!(sequence.contains(wired), "`{wired}` is not in the sequence");
        }
        assert!(!body.contains(&["download", "_and_install"].concat()));
    }

    /// MR-3350 / MR-3170: at the restart into an installed update the session
    /// that is up goes on record and is then ended. With none up nothing is
    /// recorded, so the session `install_update` put on record stays, and the
    /// teardown runs all the same. Driven with fakes through the function
    /// `end_session_to_restart` calls.
    #[tokio::test]
    async fn a_restart_records_the_session_that_is_up_and_then_ends_it() {
        for (up, wanted) in [
            (Some("node-7"), vec!["record node-7", "end"]),
            (None, vec!["end"]),
        ] {
            let log = std::sync::Mutex::new(Vec::<String>::new());
            super::record_then_end(
                up,
                |session| log.lock().unwrap().push(format!("record {session}")),
                || async {
                    tokio::task::yield_now().await;
                    log.lock().unwrap().push("end".into());
                },
            )
            .await;
            assert_eq!(*log.lock().unwrap(), wanted);
        }
    }

    /// What the test above cannot see: which session, which record and which
    /// end `end_session_to_restart` hands that function. Only an update's end
    /// keeps the record (`update_resume`, `session::end_session`).
    #[test]
    fn a_restart_ends_the_session_as_the_update_does() {
        let source = include_str!("updater.rs");
        let body = &source[source.find("pub async fn end_session_to_restart(").unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        for wired in [
            ".current_info()",
            "record_then_end(up, crate::commands::update_resume::record,",
            "end_session(app, EndReason::Update)",
        ] {
            assert!(body.contains(wired), "`{wired}` is not wired");
        }
    }

    /// The new version starts only once the old session has ended and nothing
    /// of it is left, and only after both. Otherwise this version stays, and
    /// the window hears that. Driven with fakes through the function
    /// `restart_into_update` calls.
    #[tokio::test]
    async fn the_new_version_starts_only_once_the_old_session_is_gone() {
        for (ended, left, wanted) in [
            (true, false, vec!["end", "look", "restart"]),
            (true, true, vec!["end", "look"]),
            (false, false, vec!["end"]),
            (false, true, vec!["end"]),
        ] {
            let log = std::sync::Mutex::new(Vec::new());
            let step = |name| log.lock().unwrap().push(name);
            let restarted = super::restart_once_ended(
                async {
                    tokio::task::yield_now().await;
                    step("end");
                    ended
                },
                || {
                    step("look");
                    left
                },
                || step("restart"),
            )
            .await;
            assert_eq!(*log.lock().unwrap(), wanted, "ended {ended}, left {left}");
            assert_eq!(restarted, wanted.contains(&"restart"));
        }
    }

    /// What the test above cannot see: what `restart_into_update` hands that
    /// function, and that neither this file nor `main.rs` restarts the app in
    /// another place. (The window cannot either: `ipc-contracts.test.ts`.)
    #[test]
    fn the_app_restarts_in_one_place_and_after_the_real_teardown() {
        let source = include_str!("updater.rs");
        let body = |head: &str| {
            let (_, body) = source.split_once(head).expect(head);
            &body[..body.find("\n}").unwrap()]
        };
        let command = body("\npub async fn restart_into_update(");
        for wired in [
            "restart_once_ended(end_session_to_restart(&app), left_in_the_system, || {",
            "app.request_restart()",
        ] {
            assert!(command.contains(wired), "`{wired}` is not wired");
        }
        let left = body("\nfn left_in_the_system(");
        for asked in [
            // macOS: loaded, not only in force.
            "killswitch::pf_blocking_active()",
            "killswitch::platform_is_blocking()",
            "dns_journal::degradation_report()",
        ] {
            assert!(left.contains(asked), "`{asked}` is not asked");
        }
        let (code, _) = source.split_once("\n#[cfg(test)]").unwrap();
        for (call, times) in [(".request_restart()", 1), (".restart()", 0)] {
            assert_eq!(code.matches(call).count(), times, "{call}");
            assert!(!include_str!("../main.rs").contains(call), "{call}");
        }
    }

    /// L4 (MA-DESK-013): a second concurrent install is refused while the
    /// first holds the flag, whatever way the first returns frees it, and
    /// the claim is not shared between flags.
    #[test]
    fn install_update_is_single_flight() {
        use super::InstallGuard;
        use std::sync::atomic::AtomicBool;

        let flag = AtomicBool::new(false);
        let first = InstallGuard::take(&flag).expect("the first install");
        assert!(
            InstallGuard::take(&flag).is_none(),
            "a second install ran beside the first"
        );
        // The refused call must not free the first one's claim.
        assert!(InstallGuard::take(&flag).is_none());
        drop(first);
        let again = InstallGuard::take(&flag);
        assert!(again.is_some(), "the claim outlived its install");
        drop(again);

        // An early return (`?`, an error arm) drops the guard.
        let attempt = |flag: &AtomicBool| -> Result<(), ()> {
            let _guard = InstallGuard::take(flag).ok_or(())?;
            Err(())
        };
        assert!(attempt(&flag).is_err());
        assert!(InstallGuard::take(&flag).is_some());
    }

    /// L4: the flag is taken before the installer folder is made, which would
    /// delete the first install's installer.
    #[test]
    fn the_single_flight_claim_comes_before_the_installer_folder() {
        let source = include_str!("updater.rs");
        let body = &source[source.find("pub async fn install_update(").unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        let claim = body
            .find("InstallGuard::take(&INSTALLING)")
            .expect("the single-flight claim");
        let folder = body
            .find("protected_dir::fresh_updates_dir")
            .expect("fresh_updates_dir");
        assert!(
            claim < folder,
            "the flag is taken before the installer folder"
        );
    }

    /// MR-1722: what the plugin calls to place the installer
    /// (`tempfile::Builder::new().prefix(..).tempdir()`) lands in the folder
    /// `AdminOnlyTemp` points TMP and TEMP at, and both are put back.
    ///
    /// The redirect is process-wide while it lasts, so the folder is one that
    /// outlives the test: a temp dir another test makes in that instant must
    /// not be deleted under it.
    #[cfg(windows)]
    #[test]
    fn the_installer_temp_dir_follows_the_redirect() {
        let target = std::env::temp_dir().join("birdo-mr1722-redirect-test");
        std::fs::create_dir_all(&target).unwrap();
        let (tmp, temp) = (std::env::var_os("TMP"), std::env::var_os("TEMP"));
        let made = {
            let _guard = super::AdminOnlyTemp::to(&target);
            tempfile::Builder::new()
                .prefix("BirdoVPN-9.9.9-updater-")
                .tempdir()
                .unwrap()
        };
        assert_eq!(
            (std::env::var_os("TMP"), std::env::var_os("TEMP")),
            (tmp, temp)
        );
        let made_in = made.path().parent().unwrap().canonicalize().unwrap();
        assert_eq!(made_in, target.canonicalize().unwrap());
    }

    /// MR-1722 depends on how tauri-plugin-updater 2.14.1 places the
    /// installer (see `AdminOnlyTemp`). A different version must be checked
    /// again before it ships: confirm its Windows `install` still writes the
    /// installer under `std::env::temp_dir()` (or now offers a directory, or
    /// a launch of our own), then update the version here.
    #[test]
    fn the_installer_temp_dir_is_pinned_to_the_plugin_that_honours_it() {
        let lock = include_str!("../../Cargo.lock").replace('\r', "");
        let entry = &lock[lock
            .find("name = \"tauri-plugin-updater\"\n")
            .expect("tauri-plugin-updater in Cargo.lock")..];
        let version = entry.lines().nth(1).unwrap();
        assert_eq!(
            version, "version = \"2.14.1\"",
            "tauri-plugin-updater moved: re-verify MR-1722 (AdminOnlyTemp) against its Windows install"
        );
    }

    /// REVIEW-WIN-002: the exit hook runs before the installer is launched, so
    /// it must not do what a failed launch cannot undo: Tauri's
    /// `cleanup_before_exit` drops the tray and hides the window.
    #[test]
    fn the_exit_hook_only_does_what_a_failed_install_can_undo() {
        let source = include_str!("updater.rs");
        let hook = &source[source.find(".on_before_exit(move || {").unwrap()..];
        let hook = &hook[..hook.find("        })").unwrap()];
        assert!(
            !hook.contains(&["cleanup", "_before_exit()"].concat()),
            "the hook drops the tray again"
        );
        assert!(!hook.contains(".hide()"), "the hook hides the window");
        assert!(hook.contains("set_tray_visible(&exit_app, false)"));
        assert!(hook.contains("restore_dns_blocking()"));
    }

    /// REVIEW-WIN-002: a failed install brings the app back into view before
    /// it reports, and is reported as an INSTALL failure.
    #[test]
    fn a_failed_install_restores_the_app_and_says_so() {
        let source = include_str!("updater.rs");
        let body = &source[source
            .find("async fn recover_from_failed_install(")
            .unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        let shown = body.find("set_tray_visible(app, true)").expect("tray back");
        let focused = body.find("restore_and_focus(app)").expect("window back");
        let code = body.find("\"install_failed\"").expect("install_failed");
        assert!(shown < code && focused < code);

        let install = &source[source.find("pub async fn install_update(").unwrap()..];
        assert!(install.contains("recover_from_failed_install(&app, resume"));
    }

    /// MR-1943: after a failed install, a settings file that cannot be read
    /// decides the reconnect the way the defaults would (automatic where
    /// lockdown defaults on, Windows), never as "not always-on".
    #[test]
    fn an_unreadable_settings_file_reconnects_as_the_defaults_would() {
        use super::{is_always_on, reconnect_after_failed_install, Reconnect};
        use crate::commands::settings::AppSettings;
        let defaults = AppSettings::default();
        let unreadable = || Err("Failed to read settings: busy (os error 32)".to_string());
        assert_eq!(
            is_always_on(unreadable()),
            defaults.killswitch_enabled && defaults.lockdown_mode
        );
        assert_eq!(is_always_on(unreadable()), cfg!(target_os = "windows"));
        let expected = if cfg!(target_os = "windows") {
            Reconnect::Automatic
        } else {
            Reconnect::Offered
        };
        assert_eq!(
            reconnect_after_failed_install(true, is_always_on(unreadable())),
            expected
        );

        // A file that was read answers for itself.
        let saved = |killswitch_enabled, lockdown_mode| {
            Ok(AppSettings {
                killswitch_enabled,
                lockdown_mode,
                ..AppSettings::default()
            })
        };
        assert!(is_always_on(saved(true, true)));
        assert!(!is_always_on(saved(true, false)));
        assert!(!is_always_on(saved(false, true)));

        let source = include_str!("updater.rs");
        let body = &source[source
            .find("async fn recover_from_failed_install(")
            .unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        assert!(body.contains(
            "is_always_on(crate::commands::settings::load_settings_off_runtime(app).await)"
        ));
        assert!(!body.contains("unwrap_or(false)"));
    }

    /// MR-1824: off Windows a block holds the download unless the tunnel
    /// carries it; Windows (which permits the app) and no block never hold it.
    #[test]
    fn a_kill_switch_block_holds_the_download_until_a_tunnel_carries_it() {
        use super::{download_route, DownloadRoute::*};
        // (app permitted through the block, blocking, tunnel connected)
        let unix = false;
        assert_eq!(download_route(unix, true, false), HeldByKillSwitch);
        assert_eq!(download_route(unix, true, true), Tunnel);
        assert_eq!(download_route(unix, false, false), Open);
        assert_eq!(download_route(unix, false, true), Open);
        let windows = true;
        for (blocking, tunnel) in [(true, false), (true, true), (false, false), (false, true)] {
            assert_eq!(download_route(windows, blocking, tunnel), Open);
        }
    }

    /// MR-1824: the hold is decided before anything goes on the wire, from
    /// the platform's block and the tunnel, and reported as its own stage.
    #[test]
    fn the_hold_comes_before_the_re_check_and_the_download() {
        let source = include_str!("updater.rs");
        let body = &source[source.find("pub async fn install_update(").unwrap()..];
        let body = &body[..body.find("\n}").unwrap()];
        let route = body.find("download_route(").expect("route");
        let held = body.find("HELD_BY_KILL_SWITCH").expect("held");
        let check = body.find("updater.check()").expect("re-check");
        let download = body.find(".download(").expect("download");
        assert!(route < held && held < check && check < download);
        assert!(body.contains("cfg!(target_os = \"windows\")"));
        assert!(body.contains("platform_is_blocking()"));
        assert!(body.contains(".is_tunnel_active()"));
        assert_eq!(super::HELD_BY_KILL_SWITCH, "held_by_kill_switch");
    }

    /// REVIEW-WIN-002: what a failed install does about the session it ended.
    #[test]
    fn a_failed_install_puts_the_session_back_as_the_user_asked() {
        use super::{reconnect_after_failed_install, Reconnect};
        assert_eq!(
            reconnect_after_failed_install(false, false),
            Reconnect::None
        );
        assert_eq!(reconnect_after_failed_install(false, true), Reconnect::None);
        assert_eq!(
            reconnect_after_failed_install(true, false),
            Reconnect::Offered
        );
        assert_eq!(
            reconnect_after_failed_install(true, true),
            Reconnect::Automatic
        );
    }

    /// The wire shape the UI parses (`session/updater.ts`).
    #[test]
    fn an_update_failure_serializes_its_stage_and_reconnect() {
        let failure = super::UpdateFailure {
            code: "install_failed",
            message: "Update failed: x".into(),
            reconnect: super::Reconnect::Offered,
        };
        assert_eq!(
            serde_json::to_value(&failure).unwrap(),
            serde_json::json!({
                "code": "install_failed",
                "message": "Update failed: x",
                "reconnect": "offered"
            })
        );
    }

    /// W1-038: the updater plugin (v2) reads only endpoints, pubkey, windows,
    /// the dangerous_* switches and, in 2.14.0, allowDowngrades and
    /// requireSignedVersion. The v1 `active` / `dialog` keys did nothing,
    /// while suggesting an update dialog that does not exist.
    #[test]
    fn the_updater_config_carries_only_keys_the_plugin_reads() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../../tauri.conf.json")).expect("tauri.conf.json");
        let updater = conf["plugins"]["updater"]
            .as_object()
            .expect("plugins.updater");
        let mut keys: Vec<&str> = updater.keys().map(String::as_str).collect();
        keys.sort_unstable();
        assert_eq!(keys, vec!["endpoints", "pubkey", "requireSignedVersion"]);
    }

    /// The update endpoint's response is not signed, only the artifact is. With
    /// `requireSignedVersion` the plugin also requires the signature's trusted
    /// comment, which the signature covers, to name the version the endpoint
    /// announced, so a forged response cannot pair a higher version number
    /// with an older, genuinely signed release. Without the flag a signature
    /// that names no version (every release up to 1.4.45) skips that check.
    ///
    /// The flag is enforced by the RUNNING app on the update it downloads
    /// (tauri-plugin-updater 2.14.0: `Update::download`, and `Update::install`
    /// again, call `Update::verify` -> `verify_signature` with the announced
    /// version), and this app takes only a strictly newer
    /// release: no custom version comparator, allowDowngrades off. So every
    /// update a build with the flag can take is a release signed by
    /// @tauri-apps/cli 2.12 or later, which writes `version:<x.y.z>` (the
    /// v1.4.46 signatures carry `version:1.4.46`; the v1.4.45 ones, CLI
    /// 2.11.4, carry none).
    ///
    /// Read through the plugin's own Config, so a misspelt key, which the
    /// plugin ignores without a word, fails here; and the CLI that signs the
    /// releases must be one that writes the version, or every update would be
    /// signed in a form this flag rejects.
    #[test]
    fn updates_must_carry_a_signature_bound_to_their_version() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../../tauri.conf.json")).expect("tauri.conf.json");
        let updater: tauri_plugin_updater::Config =
            serde_json::from_value(conf["plugins"]["updater"].clone())
                .expect("plugins.updater is a valid updater config");
        assert!(
            updater.require_signed_version,
            "plugins.updater.requireSignedVersion must be true"
        );
        assert!(
            !updater.allow_downgrades,
            "allowDowngrades lets an older release be installed, which is what the signed version guards against"
        );
        // No custom version comparator anywhere in the crate (review of #256:
        // only main.rs and this file were read, and the updater builder can
        // be reached from any module).
        fn rust_sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let entries = std::fs::read_dir(dir)
                .unwrap_or_else(|e| panic!("could not list {}: {e}", dir.display()));
            for entry in entries {
                let path = entry.expect("directory entry").path();
                if path.is_dir() {
                    rust_sources(&path, out);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        let mut sources = Vec::new();
        rust_sources(
            &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            &mut sources,
        );
        assert!(
            sources.iter().any(|p| p.ends_with("main.rs"))
                && sources.iter().any(|p| p.ends_with("updater.rs")),
            "the source walk missed main.rs or updater.rs: {sources:?}"
        );
        let comparator = ["version", "_comparator"].concat();
        let with_comparator: Vec<_> = sources
            .iter()
            .filter(|path| {
                std::fs::read_to_string(path)
                    .unwrap_or_else(|e| panic!("could not read {}: {e}", path.display()))
                    .contains(&comparator)
            })
            .collect();
        assert!(
            with_comparator.is_empty(),
            "a custom version comparator can take a release that is not strictly newer, and the signed version is then no guard: {with_comparator:?}"
        );

        let lock: serde_json::Value =
            serde_json::from_str(include_str!("../../../package-lock.json"))
                .expect("package-lock.json");
        let cli = lock["packages"]["node_modules/@tauri-apps/cli"]["version"]
            .as_str()
            .expect("@tauri-apps/cli in package-lock.json");
        let cli_version: Vec<u64> = cli
            .split(['.', '-', '+'])
            .take(3)
            .map(|part| part.parse().expect("numeric @tauri-apps/cli version"))
            .collect();
        assert!(
            cli_version >= vec![2, 12, 0],
            "@tauri-apps/cli {cli} signs updates without `version:`; requireSignedVersion would reject every one"
        );
    }
}
