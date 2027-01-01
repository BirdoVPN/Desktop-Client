//! Xray Reality Stealth Tunnel Manager
//!
//! Wraps WireGuard UDP traffic inside VLESS + XTLS-Reality over TLS 1.3,
//! making VPN traffic appear as normal HTTPS to deep packet inspection.
//!
//! Flow:
//!   WireGuard ←→ 127.0.0.1:{local_port} (dokodemo-door, UDP)
//!       ←→ Xray VLESS client (TCP/TLS 1.3 Reality)
//!           ←→ Server:8443 [appears as HTTPS to www.microsoft.com]
//!
//! The Xray binary (xray.exe) is bundled in src-tauri/resources/ and
//! extracted to the app data directory at runtime.

use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::net::{TcpListener, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::sync::watch;
use tokio::sync::Mutex;

/// Default local UDP port for the dokodemo-door inbound
const DEFAULT_LOCAL_PORT: u16 = 51821;

/// AUDIT-N4: Expected SHA-256 of the bundled xray binary.
///
/// The xray binary terminates the entire VPN traffic stream (WireGuard wrapped
/// inside VLESS+Reality TLS 1.3). A tampered binary could:
///   - exfil the VLESS UUID, Reality public key, and server endpoint;
///   - silently downgrade Reality to plain TLS, defeating the
///     censorship-resistance / DPI-evasion property we market;
///   - forward traffic through an attacker-controlled relay.
///
/// This constant must be updated in a reviewable PR every time the bundled
/// xray binary is upgraded. The build pipeline writes the per-target SHA into
/// XRAY_BINARY_SHA256 at compile time when available; the placeholder below
/// is the empty-string sentinel that triggers a hard-fail at runtime if the
/// build pipeline did not populate it (fail-closed — never run an
/// un-attested binary in production).
// One un-gated definition: the debug/release distinction lives in
// `verify_xray_integrity` (release hard-fails when unset, debug warns), not in
// how the constant is sourced. The previous cfg-gated pair was byte-identical
// and only invited a future edit to change one arm and not the other.
const XRAY_BINARY_SHA256: Option<&str> = option_env!("XRAY_BINARY_SHA256");

/// AUDIT-N4: verify the xray binary on disk against XRAY_BINARY_SHA256
/// before exec'ing it. Returns Ok(()) on match, error string on mismatch or
/// when the constant is unset in a release build.
///
/// OPEN-WORK F4: this check refused xray on EVERY signed Windows release
/// (v1.4.40, v1.4.41 measured): release.yml captured XRAY_BINARY_SHA256
/// from the freshly downloaded xray.exe and tauri-bundler then Authenticode-
/// signed the same file in place, so the shipped bytes never matched. The
/// check itself was right; the pipeline now hashes the SIGNED file and gates
/// the produced installer on it (scripts/ci/verify-bundled-xray-hash.ps1).
fn verify_xray_integrity(path: &std::path::Path) -> Result<(), String> {
    verify_xray_integrity_against(path, XRAY_BINARY_SHA256)
}

/// The comparison behind `verify_xray_integrity`, with the expected digest as
/// a parameter so the mismatch and unset arms are unit-testable (the constant
/// is fixed at compile time; a test cannot vary it).
fn verify_xray_integrity_against(
    path: &std::path::Path,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("Failed to read xray binary for integrity check: {}", e))?;
    // hex::encode, not `format!("{:x}")`: digest 0.11's Output is a
    // hybrid_array::Array, which has no LowerHex impl. Lowercase hex, as
    // before; the eq_ignore_ascii_case below covers what the pipeline exports.
    let actual = hex::encode(Sha256::digest(&bytes));

    match expected_sha256 {
        Some(expected) if !expected.is_empty() => {
            if actual.eq_ignore_ascii_case(expected) {
                tracing::info!(
                    "xray binary integrity verified (SHA-256 matches) at {:?}",
                    path
                );
                Ok(())
            } else {
                tracing::error!(
                    "xray binary integrity check FAILED at {:?}: expected {}, got {}",
                    path,
                    expected,
                    actual
                );
                Err(format!(
                    "xray binary integrity verification failed. \
                     The binary may have been tampered with. \
                     Expected SHA-256: {}, Got: {}",
                    expected, actual
                ))
            }
        }
        _ => {
            // Build pipeline did not set XRAY_BINARY_SHA256.
            // In release builds this is a hard fail (fail-closed). In debug
            // builds we log and continue so developers can iterate without
            // having to recompute the hash on every rebuild.
            #[cfg(not(debug_assertions))]
            {
                tracing::error!(
                    "XRAY_BINARY_SHA256 unset in release build — refusing to exec xray (sha was {})",
                    actual
                );
                return Err("XRAY_BINARY_SHA256 unset in release build. \
                     The build pipeline must export this env var with the \
                     SHA-256 of the bundled xray binary."
                    .to_string());
            }
            #[cfg(debug_assertions)]
            {
                tracing::warn!(
                    "XRAY_BINARY_SHA256 unset (debug build) — skipping integrity check (actual sha: {})",
                    actual
                );
                Ok(())
            }
        }
    }
}

/// Xray Reality tunnel configuration from server ConnectResponse
#[derive(Debug, Clone)]
pub struct XrayConfig {
    /// Server endpoint for Reality (e.g., "144.172.110.131:8443")
    pub endpoint: String,
    /// VLESS UUID for authentication
    pub uuid: String,
    /// Reality X25519 public key
    pub public_key: String,
    /// Reality short ID (hex)
    pub short_id: String,
    /// TLS SNI domain (e.g., "www.microsoft.com")
    pub sni: String,
    /// Flow control (e.g., "xtls-rprx-vision")
    pub flow: String,
    /// The host of the server's WireGuard endpoint, which the Stealth server is
    /// asked to reach (MR-826). An address, never a name (MR-2135).
    pub wg_host: std::net::Ipv4Addr,
    /// The port of the server's WireGuard endpoint (typically 51820)
    pub wg_port: u16,
}

/// How often the health monitor checks that xray is still alive. An exit is
/// reported to the reconnect engine at the next check (W1-005), so this bounds
/// how long a stealth session can sit dead under a "Protected" UI.
const HEALTH_CHECK_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// The xray in the slot, reachable without the slot's async lock (MR-849).
///
/// `Drop` cannot await that lock, and losing its `try_lock` used to mean a
/// warning while xray ran on: macOS and Linux had nothing, so it was orphaned
/// holding the loopback port and a live Reality session, and on Windows it ran
/// until the kill-on-close job ended it with the app. The record lets `Drop`
/// kill it anyway, and only it:
///
/// - macOS/Linux, by PID. A PID may only be signalled while its process is
///   un-reaped (once reaped, the kernel can hand the number to an unrelated
///   process). Every reap of xray (`try_wait`/`wait`) therefore happens with
///   this record locked, or after the record was cleared, so a PID read from
///   the locked record is xray's and cannot have been recycled.
/// - Windows, through a handle of the record's own to xray's process,
///   duplicated from the `Child`'s at spawn. A handle names one process object
///   for as long as it is open, so it can never reach another process,
///   whatever has become of the PID.
///
/// Only ever locked around non-blocking work, so `Drop` may block on it.
type PidRecord = std::sync::Mutex<Option<RecordedXray>>;

/// What [`PidRecord`] holds while xray is in the slot.
struct RecordedXray {
    pid: u32,
    /// `None` only if the handle could not be duplicated (logged at spawn);
    /// `Drop` then leaves xray to the kill-on-close job, as before.
    #[cfg(target_os = "windows")]
    process: Option<std::os::windows::io::OwnedHandle>,
}

impl RecordedXray {
    fn of(child: &Child) -> Self {
        Self {
            pid: child.id(),
            #[cfg(target_os = "windows")]
            process: {
                use std::os::windows::io::AsHandle;
                child
                    .as_handle()
                    .try_clone_to_owned()
                    .inspect_err(|e| {
                        tracing::warn!(
                            "Could not keep a handle to xray (PID {}) for Drop: {}",
                            child.id(),
                            e
                        )
                    })
                    .ok()
            },
        }
    }
}

/// How often `Drop` retries the slot before it falls back to the recorded PID,
/// and how long it waits between tries. While the manager is being dropped the
/// only other holder is the health monitor's check — a `try_wait`, held for
/// microseconds — so the exact path, through the `Child`, is the one that runs.
const DROP_LOCK_ATTEMPTS: u32 = 20;
const DROP_LOCK_RETRY: std::time::Duration = std::time::Duration::from_millis(5);

/// Between `Drop`'s SIGTERM and its SIGKILL on the PID fallback.
#[cfg(any(target_os = "linux", target_os = "macos"))]
const XRAY_TERM_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// The exit code `Drop`'s Windows fallback terminates xray with: the one
/// `Child::kill` uses.
#[cfg(target_os = "windows")]
const XRAY_KILLED_EXIT_CODE: u32 = 1;

/// Lock the PID record, riding out poisoning: a panic elsewhere must not stop
/// xray from being reaped or killed.
fn lock_pid(record: &PidRecord) -> std::sync::MutexGuard<'_, Option<RecordedXray>> {
    record
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// `Child::try_wait` — which reaps an exited process — with the PID record
/// held, clearing it in the same critical section (MR-849).
fn try_wait_recorded(
    child: &mut Child,
    record: &PidRecord,
) -> std::io::Result<Option<std::process::ExitStatus>> {
    let mut pid = lock_pid(record);
    let status = child.try_wait();
    if matches!(status, Ok(Some(_))) {
        *pid = None;
    }
    status
}

/// Take xray out of the slot and its PID out of the record together (MR-849):
/// whoever holds the `Child` now kills and reaps it, so the PID is no longer
/// `Drop`'s to signal.
fn vacate(slot: &mut Option<Child>, record: &PidRecord) -> Option<Child> {
    let mut pid = lock_pid(record);
    let child = slot.take();
    if child.is_some() {
        *pid = None;
    }
    child
}

/// MR-849: `Drop`'s fallback when the slot stays locked — kill the recorded
/// xray by PID, SIGTERM first and SIGKILL after a short grace. Each signal is
/// sent with the record locked: no reap can run then, so the PID in it is
/// still xray's (see [`PidRecord`]). Returns whether a PID was recorded.
///
/// The killed xray stays a zombie until this process exits (its `Child` is in
/// the slot nobody could lock); a zombie holds no port and no session.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn kill_recorded_xray(record: &PidRecord) -> bool {
    let signal = |sig: libc::c_int| -> bool {
        let recorded = lock_pid(record);
        let Some(pid) = recorded.as_ref().map(|xray| xray.pid) else {
            return false;
        };
        // Never 0 or negative: those address process GROUPS, ours included.
        if let Ok(pid) = libc::pid_t::try_from(pid) {
            if pid > 0 {
                // SAFETY: plain kill(2) on a positive PID held un-reaped by
                // the lock above.
                unsafe { libc::kill(pid, sig) };
            }
        }
        true
    };
    if !signal(libc::SIGTERM) {
        return false;
    }
    std::thread::sleep(XRAY_TERM_GRACE);
    signal(libc::SIGKILL);
    true
}

/// MR-849, Windows: `Drop`'s fallback when the slot stays locked — terminate
/// the recorded xray through the record's own handle to it (see
/// [`PidRecord`]), as `Child::kill` would. `TerminateProcess` returns at once
/// (the kernel finishes the exit), so nothing here waits. `None` when no xray
/// is recorded: it already left the slot, and whoever took it kills it.
///
/// The killed xray's `Child` stays in the slot nobody could lock, and is
/// closed with it; a terminated process holds no port and no session.
#[cfg(target_os = "windows")]
fn kill_recorded_xray(record: &PidRecord) -> Option<Result<(), String>> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0};
    use windows::Win32::System::Threading::{TerminateProcess, WaitForSingleObject};

    let recorded = lock_pid(record);
    let xray = recorded.as_ref()?;
    let Some(process) = &xray.process else {
        return Some(Err(format!(
            "no handle to xray (PID {}) was kept",
            xray.pid
        )));
    };
    let handle = HANDLE(process.as_raw_handle());
    // SAFETY: `handle` is the record's own duplicate, open until the record
    // drops it, which cannot happen while `recorded` is held.
    let terminated = unsafe { TerminateProcess(handle, XRAY_KILLED_EXIT_CODE) };
    Some(match terminated {
        Ok(()) => Ok(()),
        // An xray that exited on its own refuses termination; it is gone all
        // the same. SAFETY: as above; a zero timeout only asks.
        Err(_) if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 => Ok(()),
        Err(e) => Err(format!("TerminateProcess (PID {}): {}", xray.pid, e)),
    })
}

/// Manages the lifecycle of an Xray Reality stealth tunnel process
pub struct XrayManager {
    process: Arc<Mutex<Option<Child>>>,
    /// The PID of the process in `process`, outside its lock (MR-849).
    recorded_pid: Arc<PidRecord>,
    health_cancel: Arc<Mutex<Option<watch::Sender<bool>>>>,
    /// Bumped each time xray exits WITHOUT being asked to (a crash, End task).
    /// An intentional `stop()` cancels the monitor first, so it never counts.
    exits: watch::Sender<u64>,
    /// Bumped each time a process leaves the slot for ANY reason — stopped,
    /// restarted, or found dead. A connect compares it against the value it
    /// saw at the start to learn whether the transport carrying the OLD
    /// session is still the one running (REVIEW-WIN-010).
    ended: Arc<AtomicU64>,
    /// What the slot held at the last look: the answer `is_running_now` gives
    /// while a start or stop holds the slot.
    seen_running: Arc<AtomicBool>,
}

impl Default for XrayManager {
    fn default() -> Self {
        Self::new()
    }
}

impl XrayManager {
    pub fn new() -> Self {
        Self {
            process: Arc::new(Mutex::new(None)),
            recorded_pid: Arc::new(std::sync::Mutex::new(None)),
            health_cancel: Arc::new(Mutex::new(None)),
            exits: watch::channel(0).0,
            ended: Arc::new(AtomicU64::new(0)),
            seen_running: Arc::new(AtomicBool::new(false)),
        }
    }

    /// How many xray processes have left the slot so far. See the `ended`
    /// field.
    pub fn ended_count(&self) -> u64 {
        self.ended.load(Ordering::SeqCst)
    }

    /// Put `child` in the slot as if `start()` had spawned it, PID record
    /// included.
    #[cfg(test)]
    pub(crate) async fn adopt_for_test(&self, child: Child) {
        let recorded = RecordedXray::of(&child);
        let mut slot = self.process.lock().await;
        *lock_pid(&self.recorded_pid) = Some(recorded);
        *slot = Some(child);
    }

    /// Hold the slot as a `stop()` waiting for the process to exit does.
    #[cfg(test)]
    pub(crate) async fn hold_slot_for_test(&self) -> tokio::sync::MutexGuard<'_, Option<Child>> {
        self.process.lock().await
    }

    /// Wakes when xray dies under a session. The reconnect engine treats that
    /// as a dead data plane and re-dials at once, instead of waiting for the
    /// handshake to go stale (W1-005).
    pub fn subscribe_exits(&self) -> watch::Receiver<u64> {
        self.exits.subscribe()
    }

    /// Start the Xray Reality tunnel. Returns the local port to use as WireGuard endpoint.
    pub async fn start(
        &self,
        app_data_dir: &std::path::Path,
        config: &XrayConfig,
    ) -> Result<u16, String> {
        // Stop any existing instance
        self.stop().await;

        // Find an available local port
        let local_port = find_available_port(DEFAULT_LOCAL_PORT)
            .ok_or("No available local ports for Xray tunnel")?;

        // Parse server endpoint
        let (server_host, server_port) = parse_endpoint(&config.endpoint)?;
        // MR-2135: the address xray dials, never a name it would look up
        // itself. xray resolves an outbound address lazily, at its first dial,
        // which comes from WireGuard's handshake inside the manager's connect.
        // During a server switch that is inside Linux's DNS hold, and xray's
        // lookup goes through the system resolver on port 53. The backend
        // sends `<node ip>:8443`, but nothing here guaranteed it. DoH first;
        // `resolve_via_doh` fails CLOSED when every provider is refused, so on a
        // network that blocks DoH (Stealth's own use case) the system resolver
        // is the fallback, as xray's own lookup used to be. This runs in
        // prepare_tunnel, before the manager's connect, so before any hold.
        let server_host = relay_address(&server_host, |host| async move {
            doh_then_system(
                &host,
                |h| async move { super::doh::resolve_via_doh(&h).await },
                |h| async move { system_ipv4(&h).await },
            )
            .await
        })
        .await?;

        // Generate Xray config JSON
        let xray_config = build_xray_config(
            local_port,
            &server_host,
            server_port,
            config.wg_host,
            config.wg_port,
            &config.uuid,
            &config.public_key,
            &config.short_id,
            &config.sni,
            &config.flow,
        );

        // Serialize config JSON for stdin delivery
        let config_json = serde_json::to_string_pretty(&xray_config)
            .map_err(|e| format!("Failed to serialize Xray config: {}", e))?;

        // Find the bundled xray binary (resources dir only; never PATH, MR-1724)
        let xray_binary = find_xray_binary(app_data_dir)?;

        // AUDIT-N4: verify SHA-256 BEFORE exec. Without this, an attacker who
        // can plant a binary in any of the lookup paths (or who tampers with
        // an installed binary) gets execution under the same privileges as
        // the VPN client — typically admin/root for tunnel setup. The xray
        // process also handles the entire VPN payload, so a malicious build
        // can silently downgrade Reality to plain TLS without the user noticing.
        // It reads and hashes the whole program: not on an async worker.
        crate::utils::in_place(|| verify_xray_integrity(&xray_binary))?;

        // Kill switch: xray is the process that carries the tunnel in stealth
        // mode, and the own-process permit does not cover it (see
        // wfp::STEALTH_HELPER_EXE). Registered AFTER the integrity check so
        // only a verified binary can ever be permitted.
        #[cfg(target_os = "windows")]
        crate::vpn::wfp::set_stealth_helper_exe(xray_binary.to_str().map(String::from)).await;

        // LOG-001: the server host is the chosen VPN node — redact it (and the
        // SNI camouflage domain) so birdo.log carries no connection history.
        tracing::info!(
            "Starting Xray Reality tunnel: {} → 127.0.0.1:{} → {}:{}",
            crate::utils::redact::redact_hostname(&config.sni),
            local_port,
            crate::utils::redact::redact_hostname(&server_host),
            server_port
        );

        // Start Xray process — pipe config via stdin to avoid writing secrets to disk
        let mut cmd = helper_command(&xray_binary, &["run", "-c", "stdin:"]);

        // CREATE_NO_WINDOW on Windows to hide console
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x08000000);
        }

        let mut child = crate::utils::in_place(|| cmd.spawn()).map_err(|e| {
            format!(
                "Failed to start Xray process: {}. Binary: {:?}",
                e, xray_binary
            )
        })?;

        // W1-005: tie xray's lifetime to ours. stop() and Drop only run on a
        // clean exit; a crash, End task or the updater's process::exit(0)
        // skipped both and left xray running with a live Reality session and
        // the file locked against the installer. The job's only handle closes
        // when this process does, whatever the reason, and the OS then kills
        // everything in it. A failure is logged, not fatal: an orphaned xray
        // talks only to the relay, so it is a leftover, not a leak.
        #[cfg(target_os = "windows")]
        if let Err(e) = kill_on_close_job::adopt(&child) {
            tracing::warn!("Could not tie xray to the app's lifetime: {}", e);
        }

        // P1-dk-xray-orphan-on-early-return: take the pipes and store the Child
        // BEFORE any fallible post-spawn work, so every error path below can
        // reap the process via stop() instead of orphaning a live xray holding
        // the loopback port and an open Reality session.
        let stdin_pipe = child.stdin.take();
        let stdout_pipe = child.stdout.take();
        let stderr_pipe = child.stderr.take();
        let pid = child.id();
        {
            // MR-849: xray goes on record with the Child (its PID, and on
            // Windows a handle of its own), so `Drop` can still kill it when
            // it cannot take the slot.
            let recorded = RecordedXray::of(&child);
            let mut slot = self.process.lock().await;
            *lock_pid(&self.recorded_pid) = Some(recorded);
            *slot = Some(child);
        }

        let setup_result: Result<(), String> = (|| {
            // Pipe config JSON to stdin and close to signal EOF
            if let Some(mut stdin) = stdin_pipe {
                stdin
                    .write_all(config_json.as_bytes())
                    .map_err(|e| format!("Failed to write Xray config to stdin: {}", e))?;
                // stdin dropped here → EOF sent → Xray parses config
            }

            tracing::info!("Xray process started (PID: {})", pid);

            // P1-12: Drain stdout and stderr asynchronously to prevent pipe buffer
            // deadlock and capture crash indicators.
            if let Some(stdout) = stdout_pipe {
                let stdout_async = tokio::process::ChildStdout::from_std(stdout)
                    .map_err(|e| format!("Failed to create async stdout: {}", e))?;
                tokio::spawn(async move {
                    let reader = BufReader::new(stdout_async);
                    let mut lines = reader.lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        tracing::debug!(target: "xray::stdout", "{}", line);
                    }
                });
            }
            if let Some(stderr) = stderr_pipe {
                let stderr_async = tokio::process::ChildStderr::from_std(stderr)
                    .map_err(|e| format!("Failed to create async stderr: {}", e))?;
                tokio::spawn(async move {
                    let reader = BufReader::new(stderr_async);
                    let mut lines = reader.lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let (crashed, safe) = xray_stderr_line(&line);
                        if crashed {
                            tracing::error!(target: "xray::stderr", "CRASH: {}", safe);
                        } else {
                            tracing::warn!(target: "xray::stderr", "{}", safe);
                        }
                    }
                });
            }
            Ok(())
        })();
        if let Err(e) = setup_result {
            self.stop().await;
            return Err(e);
        }

        // Give Xray time to bind the port
        tokio::time::sleep(std::time::Duration::from_millis(800)).await;

        // Verify the process is still alive
        let mut proc = self.process.lock().await;
        if let Some(ref mut child) = *proc {
            match try_wait_recorded(child, &self.recorded_pid) {
                Ok(Some(status)) => {
                    let _ = vacate(&mut proc, &self.recorded_pid); // Clean up
                    self.ended.fetch_add(1, Ordering::SeqCst);
                    return Err(format!(
                        "Xray process exited immediately with status: {}",
                        status
                    ));
                }
                Ok(None) => { /* Still running — good */ }
                Err(e) => {
                    tracing::warn!("Could not check Xray process status: {}", e);
                }
            }
        }

        tracing::info!("Xray Reality tunnel active on 127.0.0.1:{}", local_port);

        // Start background health monitor
        self.start_health_monitor(local_port).await;

        Ok(local_port)
    }

    /// Stop the Xray Reality tunnel
    pub async fn stop(&self) {
        // Cancel health monitor
        if let Some(tx) = self.health_cancel.lock().await.take() {
            let _ = tx.send(true);
        }

        #[cfg(target_os = "windows")]
        crate::vpn::wfp::set_stealth_helper_exe(None).await;

        let mut proc = self.process.lock().await;
        if let Some(mut child) = vacate(&mut proc, &self.recorded_pid) {
            self.ended.fetch_add(1, Ordering::SeqCst);
            tracing::info!("Stopping Xray Reality tunnel (PID: {})", child.id());
            // Try graceful kill first, then force
            let _ = child.kill();
            let _ = child.wait(); // Reap the zombie
        }
    }

    /// Start a background task that periodically checks Xray process health
    async fn start_health_monitor(&self, port: u16) {
        // Cancel any existing monitor
        if let Some(tx) = self.health_cancel.lock().await.take() {
            let _ = tx.send(true);
        }

        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        *self.health_cancel.lock().await = Some(cancel_tx);

        let process = Arc::clone(&self.process);
        let recorded_pid = Arc::clone(&self.recorded_pid);
        let exits = self.exits.clone();
        let ended = Arc::clone(&self.ended);

        tokio::spawn(async move {
            let mut consecutive_failures: u32 = 0;
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(HEALTH_CHECK_INTERVAL) => {}
                    _ = cancel_rx.changed() => break,
                }

                // Check 1: Is the process still alive? Decided UNDER the
                // process lock, cancellation included (REVIEW-WIN-004).
                // `stop()` signals the cancel BEFORE it takes this lock, so
                // whatever a cancelled monitor finds in the slot — nothing, or
                // the next session's process — is not its business. Reading
                // the cancel before the lock, as this did, let a monitor pass
                // the check, lose the lock to an intentional `stop()`, find
                // the slot empty and report the stop as a crash: the loop then
                // tore down the healthy session a stealth re-dial had just
                // built, and counted the drop toward the breaker.
                let step = {
                    let mut proc = process.lock().await;
                    let slot = match proc
                        .as_mut()
                        .map(|child| try_wait_recorded(child, &recorded_pid))
                    {
                        None => Slot::Empty,
                        Some(Ok(None)) => Slot::Running,
                        Some(Ok(Some(status))) => Slot::Exited(status.to_string()),
                        Some(Err(e)) => Slot::Unreadable(e.to_string()),
                    };
                    let step = monitor_step(*cancel_rx.borrow(), &slot);
                    if step == MonitorStep::ReportExit {
                        match &slot {
                            Slot::Exited(status) => {
                                tracing::error!("Xray process exited unexpectedly: {}", status);
                                vacate(&mut proc, &recorded_pid);
                                ended.fetch_add(1, Ordering::SeqCst);
                            }
                            Slot::Unreadable(e) => {
                                tracing::warn!("Failed to check Xray process: {}", e);
                            }
                            // Empty: a status read (`is_running`) reaped the
                            // dead process before this check came round. Still
                            // a crash, because no cancel was signalled.
                            Slot::Empty | Slot::Running => {}
                        }
                    }
                    step
                };

                match step {
                    MonitorStep::Stop => break,
                    MonitorStep::ReportExit => {
                        // W1-005: this used to stop the monitor and say nothing,
                        // so WireGuard kept sending into a dead loopback port
                        // with the UI reading Connected until the watchdog
                        // noticed.
                        tracing::error!(
                            "Xray exited under the session — reporting a dead transport"
                        );
                        exits.send_modify(|n| *n = n.wrapping_add(1));
                        break;
                    }
                    MonitorStep::Continue => {}
                }

                // Check 2: is the dokodemo-door inbound still bound? It is a UDP
                // listener, so a TCP connect (what this used to do) is refused
                // by design and reported "port not responding" every 15 s for
                // the whole session — 25 consecutive false failures on the
                // 2026-09-17 device run. Probe by trying to bind the same UDP
                // address: AddrInUse means xray holds it.
                let port_open = udp_port_held(port);

                if port_open {
                    if consecutive_failures > 0 {
                        tracing::info!(
                            "Xray health recovered after {} failures",
                            consecutive_failures
                        );
                    }
                    consecutive_failures = 0;
                } else {
                    consecutive_failures += 1;
                    tracing::warn!(
                        "Xray health check failed: port {} not responding (failure #{})",
                        port,
                        consecutive_failures
                    );
                }
            }
        });
    }

    /// Check if Xray process is currently running
    pub async fn is_running(&self) -> bool {
        let mut proc = self.process.lock().await;
        self.look(&mut proc)
    }

    /// [`is_running`](Self::is_running) for the status choke point, which
    /// must never wait (WIN-FIX-3): `stop()` holds the slot while the process
    /// exits, and a start while it comes up. Then the last look answers.
    pub fn is_running_now(&self) -> bool {
        match self.process.try_lock() {
            Ok(mut proc) => self.look(&mut proc),
            Err(_) => self.seen_running.load(Ordering::SeqCst),
        }
    }

    /// Whether the slot holds a live process, reaping one that exited.
    fn look(&self, proc: &mut Option<Child>) -> bool {
        let running = match proc
            .as_mut()
            .map(|child| try_wait_recorded(child, &self.recorded_pid))
        {
            Some(Ok(None)) => true,
            Some(Ok(Some(_))) => {
                // Process has exited
                vacate(proc, &self.recorded_pid);
                self.ended.fetch_add(1, Ordering::SeqCst);
                false
            }
            Some(Err(_)) | None => false,
        };
        self.seen_running.store(running, Ordering::SeqCst);
        running
    }
}

/// What the health monitor found in the process slot, under its lock.
#[derive(Debug)]
enum Slot {
    Empty,
    Running,
    Exited(String),
    Unreadable(String),
}

#[derive(Debug, PartialEq, Eq)]
enum MonitorStep {
    Continue,
    /// This monitor was cancelled: someone stopped or replaced xray on
    /// purpose. Say nothing.
    Stop,
    /// Xray died under the session: report a dead transport.
    ReportExit,
}

/// One health check's verdict (REVIEW-WIN-004). `cancelled` must be read under
/// the same process lock as `slot`; see `start_health_monitor`.
fn monitor_step(cancelled: bool, slot: &Slot) -> MonitorStep {
    if cancelled {
        return MonitorStep::Stop;
    }
    match slot {
        Slot::Running => MonitorStep::Continue,
        Slot::Empty | Slot::Exited(_) | Slot::Unreadable(_) => MonitorStep::ReportExit,
    }
}

impl Drop for XrayManager {
    fn drop(&mut self) {
        // Synchronous cleanup — kill process if still running.
        //
        // P1-dk-xray-drop-trylock-orphan / MR-849: one lost `try_lock` used to
        // leave xray running. Retry briefly first (see DROP_LOCK_ATTEMPTS) so
        // the kill goes through the Child, which cannot be a stranger.
        for _ in 0..DROP_LOCK_ATTEMPTS {
            if let Ok(mut proc) = self.process.try_lock() {
                if let Some(mut child) = vacate(&mut proc, &self.recorded_pid) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                return;
            }
            std::thread::sleep(DROP_LOCK_RETRY);
        }

        // Still held: kill xray by its recorded PID (macOS/Linux).
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        {
            if kill_recorded_xray(&self.recorded_pid) {
                tracing::warn!(
                    "XrayManager dropped while the process lock was held — killed xray by its \
                     recorded PID"
                );
            }
        }
        // Windows: terminate it through the record's own handle. Should that
        // fail, the kill-on-close job (W1-005) still ends it with this process.
        #[cfg(target_os = "windows")]
        match kill_recorded_xray(&self.recorded_pid) {
            Some(Ok(())) => tracing::warn!(
                "XrayManager dropped while the process lock was held — terminated xray through \
                 its recorded handle"
            ),
            Some(Err(e)) => tracing::warn!(
                "XrayManager dropped while the process lock was held and xray could not be \
                 terminated ({}) — it runs until the app exits (the kill-on-close job ends it \
                 then)",
                e
            ),
            None => {}
        }
    }
}

/// A Job Object with KILL_ON_JOB_CLOSE that xray is placed in (W1-005).
///
/// Its one handle is held in a static and never closed, so it lives exactly as
/// long as this process; when the process ends — for any reason — the OS
/// closes the handle and terminates every process in the job.
#[cfg(target_os = "windows")]
mod kill_on_close_job {
    use std::os::windows::io::AsRawHandle;
    use std::sync::OnceLock;

    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };

    pub(super) struct Job(HANDLE);

    // SAFETY: a job handle is a kernel object handle, usable from any thread.
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        pub(super) fn new() -> Result<Self, String> {
            // SAFETY: no security attributes, no name; the handle is owned by
            // the returned Job.
            let handle = unsafe { CreateJobObjectW(None, PCWSTR::null()) }
                .map_err(|e| format!("CreateJobObjectW: {e}"))?;
            let job = Job(handle);
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            // SAFETY: `info` is a valid JOBOBJECT_EXTENDED_LIMIT_INFORMATION and
            // the length passed is its exact size.
            unsafe {
                SetInformationJobObject(
                    job.0,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const core::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
                )
            }
            .map_err(|e| format!("SetInformationJobObject: {e}"))?;
            Ok(job)
        }

        pub(super) fn assign(&self, child: &std::process::Child) -> Result<(), String> {
            // SAFETY: both handles are valid for the call: the job is owned by
            // `self`, the process handle by `child`.
            unsafe { AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle())) }
                .map_err(|e| format!("AssignProcessToJobObject: {e}"))
        }
    }

    impl Drop for Job {
        fn drop(&mut self) {
            // SAFETY: the handle is owned by this Job and closed exactly once.
            let _ = unsafe { CloseHandle(self.0) };
        }
    }

    static PROCESS_JOB: OnceLock<Result<Job, String>> = OnceLock::new();

    /// Put `child` in the process-lifetime job.
    pub(super) fn adopt(child: &std::process::Child) -> Result<(), String> {
        match PROCESS_JOB.get_or_init(Job::new) {
            Ok(job) => job.assign(child),
            Err(e) => Err(e.clone()),
        }
    }
}

/// Find an available TCP/UDP port starting from the given port.
///
/// The dokodemo-door inbound binds the chosen port for UDP, so a port that is
/// only free for TCP would still fail at runtime. Require the port to be
/// bindable for BOTH TCP and UDP before selecting it. Probe sockets are dropped
/// immediately, so the port is released before Xray binds it (best-effort, same
/// as the prior TCP-only check).
fn find_available_port(start: u16) -> Option<u16> {
    let end = start.saturating_add(100);
    for port in start..=end {
        let tcp_ok = TcpListener::bind(("127.0.0.1", port)).is_ok();
        let udp_ok = UdpSocket::bind(("127.0.0.1", port)).is_ok();
        if tcp_ok && udp_ok {
            return Some(port);
        }
    }
    None
}

/// One line of xray's stderr as it may reach the persistent log (W1-020):
/// `(is it a crash, the redacted line)`.
///
/// xray's warnings name what it was dialling — the relay's address, and in
/// some failures the VLESS user id — and these lines are written at WARN, which
/// release builds persist. Everything else that can name the relay is redacted
/// (LOG-001), so this is too, ALWAYS: `sanitize_always`, not `sanitize_error`,
/// because a debug build's log is still a file a user may send.
fn xray_stderr_line(line: &str) -> (bool, String) {
    let crashed = line.contains("panic") || line.contains("fatal") || line.contains("FATAL");
    (crashed, crate::utils::redact::sanitize_always(line))
}

/// Parse "host:port" endpoint string
/// MR-2135: `host` as an address. An IP literal (IPv6 in brackets included)
/// is returned as it is; a name is resolved through `resolve`, which is DoH
/// in production, as `wireguard_new` resolves a hostname endpoint (L-7). It
/// runs before the manager's connect, so before any DNS hold.
async fn relay_address<F, Fut>(host: &str, resolve: F) -> Result<String, String>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<std::net::Ipv4Addr, String>>,
{
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if bare.parse::<std::net::IpAddr>().is_ok() {
        return Ok(host.to_string());
    }
    // P6-CLI-D-03: this Err string reaches release-level loggers verbatim.
    let ip = resolve(host.to_string()).await.map_err(|e| {
        format!(
            "Could not resolve the Stealth relay {} over DoH: {}",
            crate::utils::redact::redact_hostname(host),
            e
        )
    })?;
    Ok(ip.to_string())
}

/// MR-2135: `host` through `doh`, and through `system` only when DoH fails.
/// Both errors are kept, so a relay that resolves nowhere says why.
async fn doh_then_system<D, DFut, S, SFut>(
    host: &str,
    doh: D,
    system: S,
) -> Result<std::net::Ipv4Addr, String>
where
    D: FnOnce(String) -> DFut,
    DFut: std::future::Future<Output = Result<std::net::Ipv4Addr, String>>,
    S: FnOnce(String) -> SFut,
    SFut: std::future::Future<Output = Result<std::net::Ipv4Addr, String>>,
{
    match doh(host.to_string()).await {
        Ok(ip) => Ok(ip),
        Err(doh_err) => {
            tracing::warn!(
                "Stealth relay {}: DoH failed ({}); using the system resolver",
                crate::utils::redact::redact_hostname(host),
                doh_err
            );
            system(host.to_string())
                .await
                .map_err(|sys_err| format!("DoH: {doh_err}; system resolver: {sys_err}"))
        }
    }
}

/// The first IPv4 address the system resolver gives for `host` (the relays
/// are IPv4-only).
async fn system_ipv4(host: &str) -> Result<std::net::Ipv4Addr, String> {
    tokio::net::lookup_host((host, 0))
        .await
        .map_err(|e| e.to_string())?
        .find_map(|a| match a.ip() {
            std::net::IpAddr::V4(v4) => Some(v4),
            std::net::IpAddr::V6(_) => None,
        })
        .ok_or_else(|| "no IPv4 address".to_string())
}

fn parse_endpoint(endpoint: &str) -> Result<(String, u16), String> {
    // P6-CLI-D-03: these Err strings reach release-level catch-all loggers verbatim.
    let parts: Vec<&str> = endpoint.rsplitn(2, ':').collect();
    if parts.len() != 2 {
        return Err(format!(
            "Invalid endpoint format: {}",
            crate::utils::redact_endpoint(endpoint)
        ));
    }
    let port = parts[0].parse::<u16>().map_err(|_| {
        format!(
            "Invalid port in endpoint: {}",
            crate::utils::redact_endpoint(endpoint)
        )
    })?;
    Ok((parts[1].to_string(), port))
}

/// Build the Xray JSON configuration
#[allow(clippy::too_many_arguments)] // flat REALITY parameter set; a struct would be built and destructured once
fn build_xray_config(
    local_port: u16,
    server_host: &str,
    server_port: u16,
    wg_host: std::net::Ipv4Addr,
    wg_port: u16,
    uuid: &str,
    public_key: &str,
    short_id: &str,
    sni: &str,
    flow: &str,
) -> serde_json::Value {
    json!({
        "log": {
            "loglevel": "warning"
        },
        "inbounds": [{
            "tag": "wireguard-in",
            "listen": "127.0.0.1",
            "port": local_port,
            "protocol": "dokodemo-door",
            "settings": {
                "address": wg_host,
                "port": wg_port,
                "network": "udp"
            },
            "sniffing": {
                "enabled": false
            }
        }],
        "outbounds": [{
            "tag": "vless-reality",
            "protocol": "vless",
            "settings": {
                "vnext": [{
                    "address": server_host,
                    "port": server_port,
                    "users": [{
                        "id": uuid,
                        "encryption": "none",
                        "flow": flow
                    }]
                }]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "fingerprint": "chrome",
                    "serverName": sni,
                    "publicKey": public_key,
                    "shortId": short_id
                }
            }
        }]
    })
}

/// The address that a session's host route is for. Without Stealth that is
/// the WireGuard endpoint, the relay. With Stealth the endpoint is Xray's port
/// on this computer, and the address is the one of the relay that Xray dials
/// (`relay_endpoint`, `host:port`).
///
/// `Err` when Xray's relay is no IPv4 address: there is no host route to set
/// then (`prepare_tunnel` refuses such a relay before anything starts for it).
pub(crate) fn address_outside_the_tunnel(
    endpoint: std::net::IpAddr,
    relay_endpoint: &str,
) -> Result<std::net::IpAddr, String> {
    if !endpoint.is_loopback() {
        return Ok(endpoint);
    }
    match relay_endpoint.parse::<std::net::SocketAddrV4>() {
        Ok(relay) if !relay.ip().is_loopback() => Ok((*relay.ip()).into()),
        _ => Err(
            "The relay of this Stealth session has no address to keep outside the tunnel"
                .to_string(),
        ),
    }
}

/// True when something already holds 127.0.0.1:{port}/udp — the Xray
/// dokodemo-door inbound, in the only place this is called. A bind that
/// SUCCEEDS proves nobody is listening (the probe socket is dropped at once);
/// any other error is treated as "held" so a transient OS error cannot
/// masquerade as a dead proxy. Rust's UdpSocket::bind sets no SO_REUSEADDR,
/// so on Windows and Linux the collision surfaces as AddrInUse.
fn udp_port_held(port: u16) -> bool {
    match UdpSocket::bind(("127.0.0.1", port)) {
        Ok(_probe) => false,
        Err(e) => {
            e.kind() == std::io::ErrorKind::AddrInUse || {
                tracing::debug!("udp_port_held({}): non-AddrInUse bind error {}", port, e);
                true
            }
        }
    }
}

/// The helper's command line. Its configuration goes over stdin and nowhere
/// else, so it gets no environment.
fn helper_command(program: &std::path::Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    crate::utils::environment::without_environment(&mut cmd);
    cmd
}

/// Find the bundled xray binary: next to the app executable, in its
/// resources, or where the macOS / Linux packages stage them. Nowhere else.
///
/// AUDIT-N4: the previous lookup order included `app_data_dir/xray/<bin>`
/// (typically %APPDATA% on Windows, ~/.local/share on Linux), which is
/// USER-WRITABLE without admin. Combined with the fact that this Tauri app
/// requests admin elevation for tunnel setup, that path was a privilege-
/// escalation primitive: any unprivileged code running as the same user
/// could plant a fake xray binary there and have it auto-executed with
/// elevated rights. We now refuse user-writable lookup paths entirely.
///
/// MR-1724: PATH went the same way. It was the last fallback, on the theory
/// that PATH is administrator-controlled, which a user's own PATH entries
/// make untrue. Every release bundles xray (the #223 packaging gate), so the
/// fallback only ever ran on a broken install, and then ran whatever the
/// user's PATH offered first, with only the hash check standing in the way.
fn find_xray_binary(_app_data_dir: &std::path::Path) -> Result<PathBuf, String> {
    #[cfg(target_os = "windows")]
    const XRAY_BIN: &str = "xray.exe";
    #[cfg(not(target_os = "windows"))]
    const XRAY_BIN: &str = "xray";

    // Check alongside the main executable (Program Files install — admin-only writable).
    if let Ok(exe_path) = std::env::current_exe() {
        if let Some(exe_dir) = exe_path.parent() {
            let sibling = exe_dir.join(XRAY_BIN);
            if sibling.exists() {
                return Ok(sibling);
            }
            // Also check resources subdirectory (Tauri standard install layout).
            let resources = exe_dir.join("resources").join(XRAY_BIN);
            if resources.exists() {
                return Ok(resources);
            }

            // macOS .app bundle: the executable sits in Contents/MacOS, and
            // Tauri stages resources in Contents/Resources — a SIBLING of the
            // exe's directory, not a child. `exe_dir/resources` resolves to
            // Contents/MacOS/resources, which never exists, so the bundled
            // binary was unreachable and stealth fell through to PATH (where a
            // user normally has no xray at all).
            #[cfg(target_os = "macos")]
            if let Some(contents) = exe_dir.parent() {
                // tauri.conf.json bundles with the GLOB "resources/*", and Tauri
                // keeps the pattern's relative path — so the staged layout is
                // Contents/Resources/resources/xray, NOT Contents/Resources/xray.
                // Probing only the latter (the first attempt at this fix) still
                // missed the bundled binary on every Mac.
                for bundled in [
                    contents.join("Resources").join("resources").join(XRAY_BIN),
                    contents.join("Resources").join(XRAY_BIN),
                ] {
                    if bundled.exists() {
                        return Ok(bundled);
                    }
                }
            }

            // Linux .deb (and an AppImage up to 1.4.50, inside its mount):
            // the exe is installed to /usr/bin while resources land under
            // /usr/lib/<app>/. Same failure mode as macOS — `exe_dir/resources`
            // would be /usr/bin/resources.
            #[cfg(target_os = "linux")]
            {
                if let Some(prefix) = exe_dir.parent() {
                    // The runtime resource dir is /usr/lib/<productName>, i.e.
                    // /usr/lib/BirdoVPN — NOT the crate/binary name
                    // (birdo-vpn-desktop), which is what the first attempt at
                    // this fix used. The shipped .deb has usr/bin/<crate> and
                    // usr/lib/BirdoVPN/resources/xray, so that probe never hit.
                    // productName first, crate name kept as a fallback in case
                    // mainBinaryName is ever set to match.
                    let exe_name = exe_path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let app_dirs = ["BirdoVPN".to_string(), exe_name];
                    let mut candidates: Vec<std::path::PathBuf> = Vec::new();
                    for dir in &app_dirs {
                        candidates.push(
                            prefix
                                .join("lib")
                                .join(dir)
                                .join("resources")
                                .join(XRAY_BIN),
                        );
                        candidates.push(prefix.join("lib").join(dir).join(XRAY_BIN));
                    }
                    for candidate in candidates {
                        if candidate.exists() {
                            return Ok(candidate);
                        }
                    }
                }
            }
        }
    }

    // No PATH fallback (MR-1724): a missing bundled binary is a broken
    // install, and the error says so.
    Err(format!(
        "Xray binary not found. The app bundles {} in its resources folder; \
         reinstall BirdoVPN to restore it. PATH and user-writable locations \
         are never searched (AUDIT-N4, MR-1724).",
        XRAY_BIN
    ))
}

#[cfg(test)]
mod stderr_tests {
    use super::xray_stderr_line;

    /// W1-020: a failed dial names the relay; the log line must not.
    #[test]
    fn a_dial_failure_reaches_the_log_without_the_relay_address() {
        let (crashed, line) = xray_stderr_line(
            "2026/09/30 12:00:01 [Warning] failed to dial tcp 203.0.113.7:8443: i/o timeout",
        );
        assert!(!crashed);
        assert!(!line.contains("203.0.113.7"), "{line}");
        assert!(line.contains("i/o timeout"), "{line}");
    }

    #[test]
    fn the_user_id_and_a_hostname_are_redacted_too() {
        let (_, line) = xray_stderr_line(
            "[Error] invalid user 123e4567-e89b-12d3-a456-426614174000 at relay-ams-3.birdo.app",
        );
        assert!(
            !line.contains("123e4567-e89b-12d3-a456-426614174000"),
            "{line}"
        );
        assert!(!line.contains("birdo.app"), "{line}");
    }

    #[test]
    fn a_crash_is_still_recognised() {
        let (crashed, line) = xray_stderr_line("panic: runtime error: index out of range");
        assert!(crashed);
        assert!(line.contains("panic"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The WireGuard endpoint's host, in these tests.
    const WG_HOST: std::net::Ipv4Addr = std::net::Ipv4Addr::new(203, 0, 113, 1);

    /// The route to pin is the relay's, whoever dials it.
    #[test]
    fn the_address_outside_the_tunnel_is_the_relays() {
        let pin = |endpoint: &str, relay: &str| {
            address_outside_the_tunnel(endpoint.parse().unwrap(), relay).map(|ip| ip.to_string())
        };
        // Without Stealth the WireGuard endpoint is the relay.
        assert_eq!(
            pin("203.0.113.7", "203.0.113.7:51820").as_deref(),
            Ok("203.0.113.7")
        );
        // With Stealth it is Xray's local port, and Xray dials the relay.
        assert_eq!(
            pin("127.0.0.1", "203.0.113.7:443").as_deref(),
            Ok("203.0.113.7")
        );
        // No address, no host route: the start stops.
        for relay in ["relay.example.com:443", "127.0.0.1:443", "203.0.113.7", ""] {
            assert!(pin("127.0.0.1", relay).is_err(), "{relay:?}");
        }
    }

    fn never_resolved(host: String) -> Result<std::net::Ipv4Addr, String> {
        panic!("{host} was resolved")
    }

    /// MR-2135: an address passes through untouched, and nothing is resolved.
    #[tokio::test]
    async fn an_ip_relay_is_used_as_it_is() {
        for host in ["203.0.113.9", "[2001:db8::9]", "2001:db8::9"] {
            let got = relay_address(host, |h| async move { never_resolved(h) })
                .await
                .expect("an address");
            assert_eq!(got, host);
        }
    }

    /// MR-2135: a name is resolved through the given resolver (DoH in
    /// production), and xray gets the address, so it never looks the name
    /// up itself through the system resolver, which a switch's DNS hold
    /// drops on Linux.
    #[tokio::test]
    async fn a_hostname_relay_is_resolved_before_xray_sees_it() {
        let got = relay_address("relay.example.net", |host| async move {
            assert_eq!(host, "relay.example.net");
            Ok(std::net::Ipv4Addr::new(203, 0, 113, 9))
        })
        .await
        .expect("resolved");
        assert_eq!(got, "203.0.113.9");

        let config = build_xray_config(10808, &got, 8443, WG_HOST, 51820, "u", "k", "s", "sni", "");
        let json = config.to_string();
        assert!(
            !json.contains("relay.example.net"),
            "a name reached xray: {json}"
        );
        assert_eq!(
            config["outbounds"][0]["settings"]["vnext"][0]["address"],
            "203.0.113.9"
        );
    }

    /// MR-826: xray connects to the Stealth server (outbound) and asks it for
    /// the WireGuard host and port (inbound), not for itself.
    #[test]
    fn the_target_is_the_wireguard_host() {
        let config = build_xray_config(
            10808,
            "203.0.113.9",
            8443,
            WG_HOST,
            41820,
            "u",
            "k",
            "s",
            "sni",
            "",
        );
        let target = &config["inbounds"][0]["settings"];
        assert_eq!(target["address"], "203.0.113.1");
        assert_eq!(target["port"], 41820);
        let server = &config["outbounds"][0]["settings"]["vnext"][0];
        assert_eq!(server["address"], "203.0.113.9");
        assert_eq!(server["port"], 8443);
    }

    #[tokio::test]
    async fn a_relay_that_does_not_resolve_fails_the_start() {
        let err = relay_address("relay.example.net", |_| async {
            Err("no answer".to_string())
        })
        .await
        .expect_err("an unresolvable relay");
        assert!(err.contains("no answer"), "{err}");
    }

    /// MR-2135: DoH is used when it answers; the system resolver only when
    /// it does not (a network blocking DoH, Stealth's own use case), as
    /// xray's own lookup used to resolve; both failing keeps both reasons.
    #[tokio::test]
    async fn the_system_resolver_is_the_fallback_only_when_doh_fails() {
        let doh_ok = doh_then_system(
            "relay.example.net",
            |_| async { Ok(std::net::Ipv4Addr::new(203, 0, 113, 9)) },
            |h| async move { never_resolved(h) },
        )
        .await;
        assert_eq!(doh_ok, Ok(std::net::Ipv4Addr::new(203, 0, 113, 9)));

        let fell_back = doh_then_system(
            "relay.example.net",
            |_| async { Err("every provider refused".to_string()) },
            |_| async { Ok(std::net::Ipv4Addr::new(198, 51, 100, 9)) },
        )
        .await;
        assert_eq!(fell_back, Ok(std::net::Ipv4Addr::new(198, 51, 100, 9)));

        let neither = doh_then_system(
            "relay.example.net",
            |_| async { Err("doh down".to_string()) },
            |_| async { Err("nxdomain".to_string()) },
        )
        .await
        .expect_err("nothing resolved");
        assert!(
            neither.contains("doh down") && neither.contains("nxdomain"),
            "{neither}"
        );
    }

    /// MR-2135: start() resolves before it builds the config xray reads.
    #[test]
    fn start_resolves_the_relay_before_building_the_config() {
        let source = include_str!("xray.rs").replace('\r', "");
        let start = source.find("    pub async fn start(").expect("start()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let resolved = body
            .find("relay_address(&server_host")
            .expect("the resolve");
        let built = body.find("build_xray_config(").expect("the config");
        assert!(
            resolved < built,
            "xray's config is built before the relay is resolved"
        );
    }

    /// The helper is started with no environment. The program in its place
    /// here prints the one it got.
    #[test]
    fn the_helper_gets_no_environment() {
        assert!(std::env::vars_os().next().is_some(), "nothing to hold back");
        #[cfg(unix)]
        let mut cmd = helper_command(std::path::Path::new("/usr/bin/env"), &[]);
        #[cfg(windows)]
        let mut cmd = helper_command(
            &crate::utils::environment::windows_program("cmd.exe"),
            &["/d", "/c", "set"],
        );
        let out = cmd.output().unwrap();
        assert!(out.status.success(), "{:?}", out.status);
        // What it printed stays out of the message: it would be the
        // environment of whoever runs the tests.
        #[cfg(unix)]
        assert!(out.stdout.is_empty(), "{} bytes", out.stdout.len());
        // cmd.exe adds a few variables of its own.
        #[cfg(windows)]
        {
            let said = String::from_utf8_lossy(&out.stdout).to_uppercase();
            assert!(said.contains("SYSTEMROOT="), "without %SystemRoot%");
            assert!(!said.contains("USERPROFILE="), "with the user's variables");
        }

        let source = include_str!("xray.rs").replace('\r', "");
        let start = &source[source.find("    pub async fn start(").expect("start()")..];
        let start = &start[..start.find("\n    }\n").expect("its end")];
        let started = "let mut cmd = helper_command(&xray_binary, &[\"run\", \"-c\", \"stdin:\"]);";
        assert!(start.contains(started));
        assert!(!start.contains("Command::new(") && !start.contains(".env"));
    }

    /// MR-1724: the lookup never consults PATH. It used to fall back to
    /// `which::which("xray")`, which runs whatever a user's own PATH entry
    /// offers first. Read from the source, like the repo's other guards: a
    /// behavioural test would have to rewrite PATH under every other test
    /// running in this process.
    #[test]
    fn the_xray_lookup_never_consults_path() {
        let source = include_str!("xray.rs");
        let start = source.find("fn find_xray_binary(").expect("the lookup");
        let end = start + source[start..].find("\n}").expect("its end");
        let lookup = &source[start..end];
        assert!(lookup.contains("current_exe()"), "this is the lookup");
        for path_search in ["which::", "\"PATH\"", "env::var", "split_paths"] {
            assert!(
                !lookup.contains(path_search),
                "find_xray_binary uses {path_search}"
            );
        }
    }

    /// F4: the shipped-file/compiled-hash mismatch is exactly what every
    /// signed Windows release hit. A one-byte rewrite after hashing (what an
    /// Authenticode signature does, at larger scale) must yield Err, and the
    /// message must name both digests so the log is actionable.
    #[test]
    fn integrity_mismatch_is_refused_and_names_both_digests() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("xray.exe");
        std::fs::write(&bin, b"not really xray").unwrap();
        let good = hex::encode(Sha256::digest(b"not really xray"));

        assert_eq!(verify_xray_integrity_against(&bin, Some(&good)), Ok(()));
        // GITHUB_ENV carries lower-case hex, Get-FileHash emits upper-case:
        // the comparison must not depend on which one the pipeline exported.
        assert_eq!(
            verify_xray_integrity_against(&bin, Some(&good.to_uppercase())),
            Ok(())
        );

        std::fs::write(&bin, b"not really xray+sig").unwrap();
        let err = verify_xray_integrity_against(&bin, Some(&good)).unwrap_err();
        assert!(err.contains("integrity verification failed"), "{err}");
        assert!(err.contains(&good), "expected digest missing from {err}");
        let rewritten = hex::encode(Sha256::digest(b"not really xray+sig"));
        assert!(err.contains(&rewritten), "actual digest missing from {err}");
    }

    /// W1-005: closing the job kills what is in it. This is the property that
    /// takes xray down with the app on a crash, End task or an update's
    /// process::exit — the static job's handle is closed by the OS then. The
    /// child only pings loopback; nothing leaves the machine.
    #[cfg(target_os = "windows")]
    #[test]
    fn closing_the_job_kills_its_processes() {
        let job = kill_on_close_job::Job::new().expect("job object");
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 30 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn a long-running child");
        job.assign(&child).expect("assign to job");
        assert!(child.try_wait().unwrap().is_none(), "child is running");

        drop(job);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let exited = loop {
            if child.try_wait().unwrap().is_some() {
                break true;
            }
            if std::time::Instant::now() > deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        };
        if !exited {
            let _ = child.kill();
        }
        assert!(exited, "closing the job must terminate its processes");
    }

    /// FIPS 180-4 "abc" vector, compared against what the release pipeline
    /// exports (`Get-FileHash` / `sha256sum` -> GITHUB_ENV -> compiled in).
    /// The test above is round-trip only; this one pins that the string we
    /// build from the on-disk bytes is the same lowercase SHA-256 hex any
    /// external tool produces — the digest 0.11 move changed how that string
    /// is rendered, and a rendering drift would refuse every shipped xray.
    #[test]
    fn integrity_accepts_the_published_sha256_of_known_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("xray.exe");
        std::fs::write(&bin, b"abc").unwrap();
        let published = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert_eq!(verify_xray_integrity_against(&bin, Some(published)), Ok(()));
        assert_eq!(
            verify_xray_integrity_against(&bin, Some(&published.to_uppercase())),
            Ok(())
        );
    }

    /// The health monitor's port probe must answer for a UDP listener — the
    /// old TCP connect could not, and reported the live proxy dead forever.
    #[test]
    fn udp_port_held_sees_a_udp_listener_and_its_absence() {
        let held = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = held.local_addr().unwrap().port();
        assert!(udp_port_held(port), "a bound UDP socket must read as held");
        // and the probe itself must not have stolen or kept the port
        assert!(udp_port_held(port), "second probe still sees it held");
        // Absence: where no socket holds the port, the probe reads it free.
        // Not `port` after `drop(held)`: from then on that port is the host's,
        // not this test's. Any other socket may take it, and it can even still
        // be bound: a child process that a parallel test is spawning has a copy
        // of every open socket until it execs. Probing it there failed on macOS
        // runners three times (runs 39518488935, 48904522545 and 49025107847)
        // with nothing wrong in the probe. Port 0 has the kernel choose, inside
        // the probe's own bind, a port that no socket holds, so no other
        // socket, and no socket still closing, can make it read held.
        assert!(
            !udp_port_held(0),
            "where no socket holds the port, the probe reads it free"
        );
        drop(held);
        // a TCP listener on the same port is NOT the proxy: UDP stays free.
        // The probe is asked while the test's own TCP listener holds the port,
        // and ONE port that reads free there proves it: a probe that a TCP
        // listener could fool would read held on every try. A port that reads
        // held proves nothing (its UDP side may be someone else's, reserved, or
        // still closing, as above), so the next one is tried.
        // The port must be usable by BOTH protocols, which one bind cannot
        // promise: Hyper-V reserves separate TCP and UDP blocks (~100 ports
        // each) inside the dynamic range, and landing in one failed the setup
        // — not the probe under test. Ephemeral ports are handed out nearly
        // sequentially, so 50 UDP-first tries could all fall inside ONE
        // reserved TCP block (release dry run 37652906051 did). Mix three
        // sources so no single block can swallow every try: an ephemeral UDP
        // port, an ephemeral TCP port, and a random port across 20000-59999.
        let random_port = |i: usize| -> u16 {
            use std::hash::{BuildHasher, Hasher};
            let mut h = std::collections::hash_map::RandomState::new().build_hasher();
            h.write_usize(i);
            20_000 + (h.finish() % 40_000) as u16
        };
        let reads_free = (0..300).find_map(|i| {
            let port = match i % 3 {
                0 => UdpSocket::bind(("127.0.0.1", 0))
                    .ok()?
                    .local_addr()
                    .ok()?
                    .port(),
                1 => TcpListener::bind(("127.0.0.1", 0))
                    .ok()?
                    .local_addr()
                    .ok()?
                    .port(),
                _ => random_port(i),
            };
            let _tcp = TcpListener::bind(("127.0.0.1", port)).ok()?;
            (!udp_port_held(port) && !udp_port_held(port)).then_some(port)
        });
        assert!(
            reads_free.is_some(),
            "no port read free beside a TCP listener (300 tries, 3 sources)"
        );
    }

    /// An EMPTY compiled-in value is the "pipeline never exported it" case
    /// and must behave like unset: refused in release, tolerated in debug.
    #[test]
    fn integrity_empty_expectation_is_treated_as_unset() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("xray.exe");
        std::fs::write(&bin, b"x").unwrap();
        let r = verify_xray_integrity_against(&bin, Some(""));
        assert_eq!(verify_xray_integrity_against(&bin, None), r);
        if cfg!(debug_assertions) {
            assert_eq!(r, Ok(()));
        } else {
            assert!(r.unwrap_err().contains("unset in release build"));
        }
    }

    #[test]
    fn integrity_unreadable_path_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err =
            verify_xray_integrity_against(&dir.path().join("missing"), Some("00")).unwrap_err();
        assert!(err.contains("Failed to read xray binary"), "{err}");
    }

    #[test]
    fn test_parse_endpoint() {
        let (host, port) = parse_endpoint("144.172.110.131:8443").unwrap();
        assert_eq!(host, "144.172.110.131");
        assert_eq!(port, 8443);
    }

    #[test]
    fn test_build_xray_config_structure() {
        let config = build_xray_config(
            51821,
            "1.2.3.4",
            8443,
            WG_HOST,
            51820,
            "test-uuid",
            "test-pubkey",
            "abcdef01",
            "www.example.com",
            "xtls-rprx-vision",
        );
        assert_eq!(config["inbounds"][0]["port"], 51821);
        assert_eq!(config["outbounds"][0]["protocol"], "vless");
        assert_eq!(
            config["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"],
            "www.example.com"
        );
    }

    /// P6-CLI-D-10: the generated config must produce no per-connection
    /// destination data client-side — the `log` object is EXACTLY
    /// `{"loglevel": "warning"}` (an `access` path is Xray's per-connection
    /// destination log), and every inbound has sniffing explicitly disabled.
    /// Runs in CI (`cargo test` dies at exe load on dev Windows hosts —
    /// 0xC0000139); its source-scan twin lives in tests/privacy_pins.rs and
    /// runs everywhere.
    #[test]
    fn xray_config_has_no_access_log_and_sniffing_stays_disabled() {
        let config = build_xray_config(
            51821,
            "1.2.3.4",
            8443,
            WG_HOST,
            51820,
            "test-uuid",
            "test-pubkey",
            "abcdef01",
            "www.example.com",
            "xtls-rprx-vision",
        );

        let log = config["log"].as_object().expect("log object present");
        assert_eq!(
            log.keys().collect::<Vec<_>>(),
            vec!["loglevel"],
            "P6-CLI-D-10 broken: the log object grew a key beyond loglevel — \
             an `access` path is a per-connection destination log on the \
             customer's machine"
        );
        assert_eq!(log["loglevel"], "warning");

        let inbounds = config["inbounds"].as_array().expect("inbounds array");
        assert!(!inbounds.is_empty(), "vacuity guard: no inbounds generated");
        for inbound in inbounds {
            assert_eq!(
                inbound["sniffing"]["enabled"],
                serde_json::Value::Bool(false),
                "P6-CLI-D-10 broken: inbound {:?} no longer disables sniffing — \
                 sniffing makes Xray parse and expose destination domains",
                inbound["tag"]
            );
        }
    }

    /// REVIEW-WIN-004: an intentional stop must never read as a crash. A
    /// cancelled monitor stops quietly whatever it finds in the slot — empty
    /// (the stop took the process) or occupied (the next session's xray); only
    /// an UNcancelled monitor reports, including for a slot a status read
    /// reaped after a real crash.
    #[test]
    fn only_an_uncancelled_monitor_reports_an_exit() {
        let exited = Slot::Exited("exit code: 1".into());
        for slot in [Slot::Empty, Slot::Running, exited] {
            assert_eq!(monitor_step(true, &slot), MonitorStep::Stop, "{slot:?}");
        }
        assert_eq!(monitor_step(false, &Slot::Running), MonitorStep::Continue);
        assert_eq!(monitor_step(false, &Slot::Empty), MonitorStep::ReportExit);
        assert_eq!(
            monitor_step(false, &Slot::Exited("exit code: 1".into())),
            MonitorStep::ReportExit
        );
        assert_eq!(
            monitor_step(false, &Slot::Unreadable("denied".into())),
            MonitorStep::ReportExit
        );
    }

    /// The monitor reads its cancel flag under the process lock, after
    /// `stop()` could have signalled it — never before taking the lock.
    #[test]
    fn the_monitor_reads_its_cancel_under_the_process_lock() {
        let source = include_str!("xray.rs");
        let body = &source[source.find("async fn start_health_monitor(").unwrap()..];
        let lock = body.find("process.lock().await").expect("lock");
        let verdict = body
            .find("monitor_step(*cancel_rx.borrow()")
            .expect("verdict under the lock");
        assert!(lock < verdict);
        assert!(
            !body[..lock].contains("*cancel_rx.borrow()"),
            "the cancel is read before the lock again"
        );
    }

    /// REVIEW-WIN-010: `ended_count` moves exactly when a process leaves the
    /// slot, so a connect can tell whether the OLD session's transport was
    /// really stopped. The child only pings loopback; nothing leaves the
    /// machine.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn ended_count_moves_only_when_a_process_is_stopped() {
        let xray = XrayManager::new();
        xray.stop().await;
        assert_eq!(xray.ended_count(), 0, "stopping nothing ended something");

        let child = std::process::Command::new("cmd.exe")
            .args(["/c", "ping -n 30 127.0.0.1 >nul"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn a long-running child");
        xray.adopt_for_test(child).await;
        assert!(xray.is_running().await);
        let mark = xray.ended_count();

        xray.stop().await;
        assert_eq!(xray.ended_count(), mark + 1);
        assert!(!xray.is_running().await);
    }

    /// A child that outlives every test below. Windows pings loopback, the
    /// others sleep; nothing leaves the machine.
    fn long_running_child() -> Child {
        #[cfg(target_os = "windows")]
        let mut cmd = {
            let mut cmd = Command::new("cmd.exe");
            cmd.args(["/c", "ping -n 30 127.0.0.1 >nul"]);
            cmd
        };
        #[cfg(not(target_os = "windows"))]
        let mut cmd = {
            let mut cmd = Command::new("sleep");
            cmd.arg("30");
            cmd
        };
        cmd.stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn a long-running child")
    }

    fn recorded(record: &PidRecord) -> Option<u32> {
        lock_pid(record).as_ref().map(|xray| xray.pid)
    }

    /// MR-849: the PID is on record exactly while xray is in the slot — a
    /// stopped xray is the stop's to reap, not Drop's to signal.
    #[tokio::test]
    async fn the_pid_is_on_record_exactly_while_xray_is_in_the_slot() {
        let xray = XrayManager::new();
        assert_eq!(recorded(&xray.recorded_pid), None);

        let child = long_running_child();
        let pid = child.id();
        xray.adopt_for_test(child).await;
        assert_eq!(recorded(&xray.recorded_pid), Some(pid));

        xray.stop().await;
        assert_eq!(
            recorded(&xray.recorded_pid),
            None,
            "a stopped xray left its PID on record"
        );
    }

    /// MR-849: reaping is what frees a PID for reuse, so the look that finds
    /// xray dead (and reaps it) takes its PID off record in the same step.
    #[tokio::test]
    async fn the_reap_that_finds_xray_dead_clears_its_pid() {
        let xray = XrayManager::new();
        let mut child = long_running_child();
        child.kill().expect("kill the child");
        xray.adopt_for_test(child).await;
        assert!(recorded(&xray.recorded_pid).is_some());

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while xray.is_running().await {
            assert!(std::time::Instant::now() < deadline, "the child never died");
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            recorded(&xray.recorded_pid),
            None,
            "a reaped PID stayed on record"
        );
    }

    /// Dropped with the slot free, xray leaves through its Child (the exact
    /// path) and nothing stays on record.
    #[tokio::test]
    async fn dropped_with_the_slot_free_xray_leaves_through_its_child() {
        let xray = XrayManager::new();
        xray.adopt_for_test(long_running_child()).await;
        let record = Arc::clone(&xray.recorded_pid);
        drop(xray);
        assert_eq!(recorded(&record), None);
    }

    /// MR-849, the finding itself: dropped while the slot is held (what a
    /// health check mid-`try_wait` holds), xray used to be left running on
    /// macOS/Linux. It is SIGTERMed by its recorded PID now. Unix-only, so
    /// the Linux and macOS legs of tests.yml run it (`xray::tests` in their
    /// FILTER); the Windows job compiles it out and runs its twin below.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn dropped_with_the_slot_held_xray_is_killed_by_its_recorded_pid() {
        use std::os::unix::process::ExitStatusExt;

        let xray = XrayManager::new();
        xray.adopt_for_test(long_running_child()).await;
        let slot = Arc::clone(&xray.process);
        let mut held = slot.lock().await;

        let started = std::time::Instant::now();
        drop(xray);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));

        let child = held.as_mut().expect("the child is still in the held slot");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "xray outlived its manager"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(status.signal(), Some(libc::SIGTERM));
    }

    /// One that takes no notice of SIGTERM gets the SIGKILL. The answer says
    /// whether there was one on record at all.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn an_xray_that_ignores_the_first_signal_is_killed() {
        use std::io::BufRead;
        use std::os::unix::process::ExitStatusExt;

        assert!(!kill_recorded_xray(&PidRecord::new(None)), "nothing there");

        // What a shell ignores, the program it becomes ignores too.
        let mut child = Command::new("sh")
            .args(["-c", "trap '' TERM; echo ready; exec sleep 30"])
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn a child that ignores SIGTERM");
        let mut line = String::new();
        std::io::BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "ready\n");

        let record = PidRecord::new(Some(RecordedXray::of(&child)));
        assert!(kill_recorded_xray(&record));
        assert_eq!(child.wait().unwrap().signal(), Some(libc::SIGKILL));
    }

    /// MR-849 on Windows: dropped while the slot is held, xray used to run on
    /// until the app exited (the kill-on-close job ended it then). It is
    /// terminated through the record's own handle now, at once, with the exit
    /// code `Child::kill` gives (1, [`XRAY_KILLED_EXIT_CODE`]). The Windows
    /// job (`cargo test --lib`) runs it.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn dropped_with_the_slot_held_xray_is_terminated_through_its_recorded_handle() {
        let xray = XrayManager::new();
        xray.adopt_for_test(long_running_child()).await;
        let slot = Arc::clone(&xray.process);
        let mut held = slot.lock().await;

        let started = std::time::Instant::now();
        drop(xray);
        assert!(started.elapsed() < std::time::Duration::from_secs(2));

        let child = held.as_mut().expect("the child is still in the held slot");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait().expect("try_wait") {
                break status;
            }
            if std::time::Instant::now() > deadline {
                let _ = child.kill();
                panic!("xray outlived its manager");
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        };
        assert_eq!(status.code(), Some(1), "terminated as Child::kill would");
    }

    /// MR-849, Windows: the record's handle is xray's own process — what lets
    /// the fallback kill it and nothing else, whatever becomes of the PID — an
    /// xray that already exited is gone, not a failure, and nothing on record
    /// is nothing to kill.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn the_recorded_handle_names_xrays_own_process() {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::Foundation::HANDLE;
        use windows::Win32::System::Threading::GetProcessId;

        let xray = XrayManager::new();
        let mut child = long_running_child();
        let pid = child.id();
        child.kill().expect("kill the child");
        child.wait().expect("reap the child");
        xray.adopt_for_test(child).await;
        {
            let recorded = lock_pid(&xray.recorded_pid);
            let process = recorded
                .as_ref()
                .and_then(|xray| xray.process.as_ref())
                .expect("a handle is kept");
            // SAFETY: the record's own handle, open while `recorded` is held.
            assert_eq!(
                unsafe { GetProcessId(HANDLE(process.as_raw_handle())) },
                pid
            );
        }
        assert_eq!(kill_recorded_xray(&xray.recorded_pid), Some(Ok(())));

        xray.stop().await;
        assert_eq!(kill_recorded_xray(&xray.recorded_pid), None);
    }

    /// One that is over and reaped, so that the first look finds it dead.
    fn dead_child() -> Child {
        let mut child = long_running_child();
        child.kill().expect("kill the child");
        child.wait().expect("reap the child");
        child
    }

    /// W1-005: an xray that dies under the session is reported once, to the
    /// loop that waits for it and in the count a connect compares, and leaves
    /// the slot. Unreported, the app reads Connected with a dead transport.
    #[tokio::test(start_paused = true)]
    async fn an_xray_that_dies_under_the_session_is_reported_once() {
        let xray = XrayManager::new();
        xray.adopt_for_test(dead_child()).await;
        let exits = xray.exits.subscribe();
        xray.start_health_monitor(0).await;
        tokio::time::sleep(HEALTH_CHECK_INTERVAL * 4).await;
        assert_eq!(*exits.borrow(), 1);
        assert_eq!(xray.ended_count(), 1);
        assert_eq!(recorded(&xray.recorded_pid), None);
        assert!(xray.process.lock().await.is_none(), "still in the slot");
    }

    /// REVIEW-WIN-004, driven: a stop, or a new monitor, that comes while the
    /// old one waits for the slot has cancelled it. It says nothing: read as a
    /// crash, a stop on purpose would tear down the next session.
    #[tokio::test(start_paused = true)]
    async fn a_monitor_cancelled_during_its_check_reports_nothing() {
        let xray = XrayManager::new();
        xray.adopt_for_test(dead_child()).await;
        let exits = xray.exits.subscribe();
        xray.start_health_monitor(0).await;

        let slot = Arc::clone(&xray.process);
        let held = slot.lock().await;
        tokio::time::sleep(HEALTH_CHECK_INTERVAL * 2).await;
        // The second monitor's own check comes an interval later.
        xray.start_health_monitor(0).await;
        drop(held);
        tokio::time::sleep(HEALTH_CHECK_INTERVAL / 2).await;
        assert_eq!(*exits.borrow(), 0, "replaced");

        let held = slot.lock().await;
        tokio::time::sleep(HEALTH_CHECK_INTERVAL * 2).await;
        tokio::join!(xray.stop(), async { drop(held) });
        tokio::time::sleep(HEALTH_CHECK_INTERVAL * 2).await;
        assert_eq!(*exits.borrow(), 0, "stopped");
        assert_eq!(xray.ended_count(), 1, "by the stop alone");
    }

    /// A status read that finds the slot taken gives the last look's answer,
    /// and a look at a running xray leaves its PID on record for `Drop`.
    #[tokio::test]
    async fn the_last_look_answers_while_the_slot_is_held() {
        let xray = XrayManager::new();
        assert!(!xray.is_running().await, "none was started");

        let child = long_running_child();
        let pid = child.id();
        xray.adopt_for_test(child).await;
        assert!(xray.is_running().await);
        assert_eq!(recorded(&xray.recorded_pid), Some(pid));
        let held = xray.hold_slot_for_test().await;
        assert!(xray.is_running_now());
        drop(held);

        xray.stop().await;
        assert_eq!(xray.ended_count(), 1);
        assert!(!xray.is_running_now());
        let _held = xray.hold_slot_for_test().await;
        assert!(!xray.is_running_now());
    }

    /// An xray found dead by a status read has ended once, however many reads
    /// follow.
    #[tokio::test]
    async fn an_xray_found_dead_by_a_look_has_ended_once() {
        let xray = XrayManager::new();
        xray.adopt_for_test(dead_child()).await;
        for _ in 0..2 {
            assert!(!xray.is_running().await);
            assert_eq!(xray.ended_count(), 1);
        }
    }

    /// The port given to xray is free for TCP and for UDP. One that something
    /// holds for either is passed over: xray would fail on it, and with it
    /// every connect with Stealth Mode.
    #[test]
    fn a_port_held_for_either_protocol_is_passed_over() {
        let local = ("127.0.0.1", 0u16);
        // The next free port can be someone else's by the time it is tried,
        // so one good answer in twenty is enough; the held port is never one.
        let passed_over = |held: u16| {
            let port = find_available_port(held);
            assert_ne!(port, Some(held));
            port.is_some_and(|port| {
                TcpListener::bind(("127.0.0.1", port)).is_ok()
                    && UdpSocket::bind(("127.0.0.1", port)).is_ok()
            })
        };
        assert!((0..20).any(|_| {
            let udp = UdpSocket::bind(local).unwrap();
            passed_over(udp.local_addr().unwrap().port())
        }));
        assert!((0..20).any(|_| {
            let tcp = TcpListener::bind(local).unwrap();
            passed_over(tcp.local_addr().unwrap().port())
        }));
    }

    /// The relay's endpoint comes from the server. One without a host is an
    /// error: a port alone used as if there were a host in front of it would
    /// end the app (`panic = "abort"`).
    #[test]
    fn a_relay_endpoint_without_a_host_is_an_error() {
        for endpoint in ["", "8443", "relay", "relay:", "relay:port", "relay:65536"] {
            assert!(parse_endpoint(endpoint).is_err(), "{endpoint:?}");
        }
    }

    /// Each word xray uses for its own end marks the line as a crash.
    #[test]
    fn every_word_for_a_crash_marks_the_line() {
        for line in ["panic: a", "fatal error: b", "[FATAL] c"] {
            assert!(xray_stderr_line(line).0, "{line}");
        }
    }

    /// P1-dk-xray-orphan-on-early-return: xray is on record and in the slot
    /// before anything can fail, and a start that fails then stops it. Left
    /// running, it holds the port and a session with the relay, and no stop
    /// finds it. (A start needs the real xray: a source check.)
    #[test]
    fn a_start_that_fails_leaves_no_xray_running() {
        let source = include_str!("xray.rs").replace('\r', "");
        let start = &source[source.find("    pub async fn start(").unwrap()..];
        let mut rest = &start[..start.find("\n    }\n").unwrap()];
        for step in [
            "let recorded = RecordedXray::of(&child);",
            "*lock_pid(&self.recorded_pid) = Some(recorded);",
            "*slot = Some(child);",
            "let setup_result: Result<(), String> =",
            "if let Err(e) = setup_result {",
            "self.stop().await;",
            "return Err(e);",
            "self.start_health_monitor(local_port).await;",
        ] {
            let at = rest.find(step).unwrap_or_else(|| panic!("{step}"));
            rest = &rest[at + step.len()..];
        }
    }
}
