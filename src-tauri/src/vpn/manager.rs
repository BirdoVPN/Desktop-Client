//! VPN Manager
//!
//! High-level VPN connection management with deadlock prevention (SM-002).
//!
//! # Security Notes
//! - Uses timeout-based lock acquisition to prevent deadlocks
//! - State transitions are validated to prevent illegal states
//! - Operation lock prevents concurrent connect/disconnect races
//!
//! # The state choke point (IPC contract v2, §1)
//! Every write of [`ConnectionState`] goes through `write_state_with`, which
//! PUBLISHES the new status: it recomputes the derived fields
//! (`kill_switch_blocking`, the phase), bumps `seq` when anything the UI can
//! see changed, and wakes the `vpn-status-changed` emitter (`main.rs`), which
//! also drives the tray. The UI therefore learns about a drop, a reconnect or a
//! give-up without polling and without any window being open (W1-023).
//!
//! # Cancellation (W1-021)
//! A connect attempt carries the EPOCH it started under. `begin_attempt` (a
//! newer user connect) and `cancel_in_flight` (disconnect, logout, exit, session
//! expiry) bump it, and an attempt whose epoch is no longer current stops at its
//! next await — including mid-tunnel-build, where it unwinds exactly like the
//! CONNECT_TIMEOUT path already does.
//!
//! ## How long "its next await" can be (REVIEW-WIN-013)
//! Usually well under a second, but the tunnel build also has SYNCHRONOUS
//! steps, and neither the cancellation `select!` in `connect` nor
//! `CONNECT_TIMEOUT` can fire during one: the Wintun adapter open/create, the
//! route installs (inside `block_in_place`, run to completion on purpose: an
//! added route must be recorded, I10), the DNS guard and the tunnel DNS. On
//! the native-API path each takes milliseconds. Where a native call fails and
//! the `route.exe` / `netsh` fallback runs instead, one such call has been
//! measured at 10-25 s on AV-heavy machines, and a cancel waits for it.
//!
//! What the user sees: `end_session` cancels, then its `disconnect()` queues
//! on the operation lock the build holds. That wait is capped by
//! `OPERATION_LOCK_TIMEOUT` (30 s); past it the session is ended and
//! published as `disconnected` anyway, and the build, when its step returns,
//! finds its epoch superseded and tears its own tunnel down. A switch adds the
//! backend notify for the old session in front (capped at 3 s). So a
//! Disconnect during a connect lands in about a second on the native path,
//! after the current synchronous step otherwise, and in no case later than
//! about 35 s.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
use std::sync::Arc;
use std::time::Duration;

use serde::Serialize;
use tokio::sync::{watch, Mutex as TokioMutex, MutexGuard, RwLock};
use tokio::time::{timeout, Instant};

// Platform-specific tunnel implementation
#[cfg(target_os = "windows")]
use super::tunnel::WintunTunnel as PlatformTunnel;
#[cfg(target_os = "linux")]
use super::tunnel_linux::LinuxTunnel as PlatformTunnel;
#[cfg(target_os = "macos")]
use super::tunnel_macos::UtunTunnel as PlatformTunnel;

use super::wireguard_new::RELAY_SILENT;
use super::WgPrivateKey;
use crate::api::connections::{NetworkPath, NETWORK_PATH};
use crate::api::types::VpnConfig;
use crate::commands::ipc_error::{IpcError, IpcErrorCode};

/// SM-002: Timeout for state lock acquisition to prevent deadlocks
const STATE_LOCK_TIMEOUT: Duration = Duration::from_secs(5);

/// SM-002: Timeout for operation lock to prevent concurrent operations hanging
const OPERATION_LOCK_TIMEOUT: Duration = Duration::from_secs(30);

/// CONNECT-FIX: Maximum time allowed for the entire connect operation
/// If tunnel creation + start exceeds this, we force-fail to prevent hanging.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// Why a build ran out of its `limit`. The relay, when the last whole attempt
/// at the handshake had gone unanswered: three of those need 16.5 s, and on a
/// slow computer the setup leaves a switch less. That is the failure the
/// Stealth Mode retry and the move to another server are for, as when the
/// handshake gives up by itself. Otherwise the setup (netsh, AV, the driver).
pub(crate) fn build_timed_out(limit: Duration, relay_silent: bool) -> IpcError {
    if relay_silent {
        return IpcError::from_tunnel_failure(super::ERR_HANDSHAKE_NO_RESPONSE);
    }
    IpcError::new(
        IpcErrorCode::AdapterFailed,
        format!(
            "Setting up the VPN adapter timed out after {}s.",
            limit.as_secs()
        ),
    )
}

/// The connection state. Every variant is set by some path (W1-034 removed the
/// three that nothing ever wrote: Authenticating, StealthConnecting and
/// KillSwitchActive — their detail now lives in [`ConnectPhase`] and in
/// `kill_switch_blocking`).
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Disconnecting,
    /// Auto-reconnect is recovering a session that dropped. `last_error` is the
    /// most recent failed attempt, shown beside the attempt counter.
    Reconnecting {
        attempt: u32,
        last_error: Option<IpcError>,
    },
    /// A live server switch or settings reapply is rebuilding the tunnel.
    Switching,
    Error(IpcError),
}

impl ConnectionState {
    /// Check if traffic can flow in this state
    pub fn is_tunnel_active(&self) -> bool {
        matches!(self, ConnectionState::Connected)
    }

    /// Check if a new connection can be initiated
    /// STATE-FIX: Also allow connecting from Reconnecting state, which is set
    /// by auto-reconnect before calling connect(). Without this, reconnect fails silently.
    /// `Switching` is the pre-state of a live rebuild whose old tunnel is gone.
    pub fn can_connect(&self) -> bool {
        matches!(
            self,
            ConnectionState::Disconnected
                | ConnectionState::Error(_)
                | ConnectionState::Reconnecting { .. }
                | ConnectionState::Switching
        )
    }

    /// Check if disconnect is meaningful in this state
    pub fn can_disconnect(&self) -> bool {
        !matches!(
            self,
            ConnectionState::Disconnected | ConnectionState::Disconnecting
        )
    }

    /// A tunnel is being built for this state; `phase` is only meaningful here.
    pub fn is_in_progress(&self) -> bool {
        matches!(
            self,
            ConnectionState::Connecting
                | ConnectionState::Reconnecting { .. }
                | ConnectionState::Switching
        )
    }

    /// The `state` string of the IPC contract.
    pub fn wire_name(&self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "disconnected",
            ConnectionState::Connecting => "connecting",
            ConnectionState::Connected => "connected",
            ConnectionState::Disconnecting => "disconnecting",
            ConnectionState::Reconnecting { .. } => "reconnecting",
            ConnectionState::Switching => "switching",
            ConnectionState::Error(_) => "error",
        }
    }
}

/// Optional detail while connecting / reconnecting / switching (contract §1).
///
/// The contract's `configuring` is never emitted: route and DNS setup happen
/// inside the tunnel build, after the handshake, with no point at which the
/// manager could report them separately. `phase` is optional detail, so the
/// build reads as `handshaking` until it finishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectPhase {
    Authenticating,
    NegotiatingPq,
    StartingStealth,
    Handshaking,
}

/// The confirmed Multi-Hop route of the live session (contract §1 `multiHop`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MultiHopStatus {
    pub entry_id: String,
    pub entry_name: String,
    pub exit_id: String,
    pub exit_name: String,
}

/// Auto-reconnect gave up (contract §1 `gaveUp`, REVIEW-WIN-009).
///
/// Set only on the `error` status that ENDS a recovery — the budget spent, the
/// circuit breaker, a hard refusal — and cleared with that state. The UI used
/// to infer a give-up from seeing `reconnecting` turn into `error`, but the
/// emitter publishes the latest snapshot behind a `watch`, so a breaker trip
/// (TearDown and GiveUp back to back) can reach it as `connected → error`: no
/// "stopped reconnecting" copy, and a generic error notification instead.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GaveUp {
    /// Re-dials spent in the episode that gave up (0 for a breaker trip,
    /// which gives up before dialling).
    pub attempts: u32,
}

/// What a session is on, published together with the Connected state so a
/// status can never show one server's state with another's name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLabel {
    pub server_name: String,
    /// The server the tunnel is on — for Multi-Hop, the EXIT.
    pub server_id: String,
    pub multi_hop: Option<MultiHopStatus>,
    /// Who chose that server (MR-2569). Published with it, so the UI records
    /// a server Rust moved the session to (a drain, a deletion, the retry
    /// after no handshake) under the session's own origin, never as the
    /// client's pick when the user chose the location.
    pub origin: crate::vpn::relay_retry::SelectionOrigin,
    /// This tunnel was asked for with Stealth Mode and runs without it, for
    /// the plan (`commands::vpn::stealth_not_in_plan`). What the server
    /// answered THIS dial, so each dial sets it anew.
    pub stealth_not_in_plan: bool,
}

/// The state part of `VpnStatus`, as last published. Read as ONE snapshot so
/// a status can never pair a new state with an old `seq` (or the reverse),
/// which is what let a stale poll flip the UI back (W2-009).
#[derive(Debug, Clone, PartialEq)]
pub struct PublishedStatus {
    pub seq: u64,
    pub state: ConnectionState,
    pub phase: Option<ConnectPhase>,
    pub reconnect_max: Option<u32>,
    pub kill_switch_blocking: bool,
    /// MR-3622: the session has ended in this `Error` and takes the kill
    /// switch's block with it. Nobody pressed Disconnect, so the UI says it.
    pub block_end: Option<BlockEnd>,
    /// The block stays up while the session is connected
    /// ([`BlockProbe::holds_block_while_connected`]): on Windows the always-on
    /// mode as the session has it, which the saved switch may be ahead of.
    pub kill_switch_always_on: bool,
    /// MR-2070: a failed connect kept its tunnel in place of the block the
    /// kill switch could not put up ([`VpnManager::keep_tunnel_in_error`]).
    /// Its routes hold the traffic as the block would, so the status reads
    /// as blocked (`kill_switch_blocking`), with Disconnect as the way out.
    /// Dropped with the `Error` state or the tunnel, whichever goes first.
    pub tunnel_kept: bool,
    /// MR-3329: that block is the one this start put back after a run that did
    /// not end normally, and no connection has taken it over: the UI asks.
    pub kill_switch_held_over: bool,
    pub server_id: Option<String>,
    /// Who chose `server_id` (MR-2569, [`SessionLabel::origin`]).
    pub server_origin: Option<crate::vpn::relay_retry::SelectionOrigin>,
    pub multi_hop: Option<MultiHopStatus>,
    /// [`SessionLabel::stealth_not_in_plan`] of the session.
    pub stealth_not_in_plan: bool,
    /// The session goes through the Stealth helper ([`RelayTarget::stealth`]).
    /// That a helper runs does not say so: the one of the session before can
    /// still run beside a session that goes direct.
    pub over_stealth: bool,
    pub gave_up: Option<GaveUp>,
}

/// The kill-switch facts `kill_switch_blocking` is derived from. A function
/// pointer rather than direct calls so unit tests are not at the mercy of the
/// process-global WFP flags other tests toggle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BlockProbe {
    /// The platform block-all is engaged (WFP / pf / iptables).
    pub blocking: bool,
    /// The block stays up for a healthy session and the tunnel interface is
    /// permitted through it (Windows lockdown; macOS/Linux whenever armed).
    pub holds_block_while_connected: bool,
    /// The block that is up now permits the tunnel interface. On Windows the
    /// two differ while a session moves: its new mode is in force at once, and
    /// the block it held stays as it is until the new relay replaces it.
    pub permits_tunnel: bool,
    /// The block is one this start put back (macOS, MR-3329).
    pub held_over: bool,
}

fn platform_block_probe() -> BlockProbe {
    BlockProbe {
        blocking: crate::commands::killswitch::platform_is_blocking(),
        holds_block_while_connected: crate::commands::killswitch::holds_block_while_connected(),
        permits_tunnel: crate::commands::killswitch::block_permits_tunnel(),
        held_over: crate::commands::killswitch::block_held_over(),
    }
}

/// `kill_switch_blocking` (contract §1): the block-all is engaged AND traffic
/// cannot flow through a tunnel. A healthy Connected session never qualifies
/// (lockdown carries its traffic through the tunnel-interface permit), and
/// neither does a switch whose OLD tunnel is still up under a block that
/// permits it. Everything else with the block engaged — reconnecting, a
/// failed switch, the lockdown give-up, always-on with no tunnel — does. So
/// does a tunnel a failed connect kept in place of a block that could not go
/// up (`PublishedStatus::tunnel_kept`, added in by `StatusBus::publish`).
pub fn kill_switch_blocking(
    probe: BlockProbe,
    state: &ConnectionState,
    tunnel_present: bool,
) -> bool {
    if !probe.blocking {
        return false;
    }
    let tunnel_carries_traffic = match state {
        ConnectionState::Connected => true,
        ConnectionState::Switching => tunnel_present && probe.permits_tunnel,
        _ => false,
    };
    !tunnel_carries_traffic
}

/// How far a block is that goes with a session that has ended (MR-3622,
/// [`VpnManager::block_goes_with_the_session`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockEnd {
    /// The `Error` is out. The tunnel stops, and the lift is not over yet.
    Going,
    /// The lift is over, and the block is still in force.
    Stayed,
    /// The probe finds it no longer in force. The platforms clear that only
    /// after a lift that has landed.
    Gone,
}

impl BlockEnd {
    /// For the status that follows `before`. `goes`: a [`BlockGoes`] is held.
    /// Only a block that was in force when the session ended is told as gone,
    /// and only for as long as the `Error` that ended it stands.
    fn after(before: &PublishedStatus, now: &PublishedStatus, goes: bool) -> Option<Self> {
        if !matches!(now.state, ConnectionState::Error(_)) {
            return None;
        }
        if goes && now.kill_switch_blocking {
            return Some(Self::Going);
        }
        let known = before.block_end.is_some() && before.state == now.state;
        known.then_some(if now.kill_switch_blocking {
            Self::Stayed
        } else {
            Self::Gone
        })
    }
}

struct StatusBus {
    published: std::sync::Mutex<PublishedStatus>,
    tx: watch::Sender<u64>,
    probe: fn() -> BlockProbe,
    /// Mirrors `VpnManager::tunnel.is_some()` for the synchronous derivation
    /// of `kill_switch_blocking` (the Option itself sits behind an async lock).
    tunnel_present: AtomicBool,
    /// A [`BlockGoes`] is held.
    block_goes: AtomicBool,
}

impl StatusBus {
    fn new(probe: fn() -> BlockProbe) -> Self {
        let (tx, _rx) = watch::channel(0);
        Self {
            published: std::sync::Mutex::new(PublishedStatus {
                seq: 0,
                state: ConnectionState::Disconnected,
                phase: None,
                reconnect_max: None,
                kill_switch_blocking: false,
                block_end: None,
                kill_switch_always_on: false,
                tunnel_kept: false,
                kill_switch_held_over: false,
                server_id: None,
                server_origin: None,
                multi_hop: None,
                stealth_not_in_plan: false,
                over_stealth: false,
                gave_up: None,
            }),
            tx,
            probe,
            tunnel_present: AtomicBool::new(false),
            block_goes: AtomicBool::new(false),
        }
    }

    /// Apply `f`, re-derive, and bump `seq` iff anything visible changed.
    fn publish(&self, f: impl FnOnce(&mut PublishedStatus)) {
        let probe = (self.probe)();
        let tunnel_present = self.tunnel_present.load(AtomicOrdering::SeqCst);
        let mut p = self.published.lock().unwrap_or_else(|e| e.into_inner());
        let before = p.clone();
        f(&mut p);
        if !p.state.is_in_progress() {
            p.phase = None;
        }
        if !matches!(p.state, ConnectionState::Reconnecting { .. }) {
            p.reconnect_max = None;
        }
        if !matches!(p.state, ConnectionState::Error(_)) {
            p.gave_up = None;
        }
        // Only the kept tunnel itself: a teardown that ends in `Error`
        // publishes that state while its tunnel is still held, and must not
        // flash "blocked" on the way.
        if !matches!(p.state, ConnectionState::Error(_)) || !tunnel_present {
            p.tunnel_kept = false;
        }
        p.kill_switch_blocking =
            p.tunnel_kept || kill_switch_blocking(probe, &p.state, tunnel_present);
        let goes = self.block_goes.load(AtomicOrdering::SeqCst);
        p.block_end = BlockEnd::after(&before, &p, goes);
        p.kill_switch_always_on = probe.holds_block_while_connected;
        // Not once a tunnel carries traffic: Connected is published a moment
        // before its arm takes the block over.
        p.kill_switch_held_over = probe.held_over && p.kill_switch_blocking;
        p.seq = before.seq;
        if *p != before {
            p.seq = before.seq.wrapping_add(1);
            self.tx.send_replace(p.seq);
        }
    }
}

/// See [`VpnManager::block_goes_with_the_session`].
#[must_use]
pub struct BlockGoes(Arc<StatusBus>);

impl Drop for BlockGoes {
    fn drop(&mut self) {
        self.0.block_goes.store(false, AtomicOrdering::SeqCst);
        self.0.publish(|_| {});
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionStats {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub packets_sent: u64,
    pub packets_received: u64,
    /// Last MEASURED round-trip latency, ms. `None` until a real probe has run
    /// this session — consumers must treat `None` as "unmeasured", never as 0.
    pub latency_ms: Option<u32>,
    // P6-CLI-X-01: the `latency_samples` ring buffer is GONE. Its only reader
    // was `jitter_ms()`, whose only reader was the 60-second quality report, so
    // once that went it was a 20-entry buffer being maintained for nobody.
    pub connected_at: Option<chrono::DateTime<chrono::Utc>>,
    pub server_id: Option<String>,
    pub key_id: Option<String>,
    pub server_name: Option<String>,
}

impl ConnectionStats {
    fn empty() -> Self {
        Self {
            bytes_sent: 0,
            bytes_received: 0,
            packets_sent: 0,
            packets_received: 0,
            latency_ms: None,
            connected_at: None,
            server_id: None,
            key_id: None,
            server_name: None,
        }
    }

    // P6-CLI-X-01: `jitter_ms()` is GONE. Jitter was computed for one consumer
    // only — the 60-second quality report — and nothing else ever read it.

    // P1-dk-fabricated-quality-telemetry: `packet_loss_percent()` (TX packet
    // delta vs RX packet delta) and its `prev_packets_*` snapshot machinery were
    // removed. The two directions are independent counters, so a normal
    // upload-heavy minute reported a large invented "loss" — the quality report
    // now derives loss from probe outcomes in auto_reconnect.rs instead.

    // P6-CLI-X-01: `push_latency_sample()` is GONE with `latency_samples`.
}

/// Which session a connect dials for, and under which epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DialFor {
    /// The session on record, dialled again by the reconnect loop. The kill
    /// switch is armed and the loop runs since its first connect, so the new
    /// tunnel is that session as it comes up.
    SessionOnRecord { epoch: u64 },
    /// A user's connect. Its tunnel is a session only once the caller has
    /// committed it ([`VpnManager::commit_tunnel`]). `over_session`: it
    /// replaces a session that protected the user. `up_by`: the new tunnel is
    /// up by then, or the connect fails; a server switch has such a deadline.
    NewSession {
        epoch: u64,
        over_session: bool,
        up_by: Option<Instant>,
    },
}

impl DialFor {
    fn epoch(self) -> u64 {
        match self {
            DialFor::SessionOnRecord { epoch } | DialFor::NewSession { epoch, .. } => epoch,
        }
    }

    /// How long the new tunnel's build may take from now on.
    fn build_limit(self) -> Duration {
        match self {
            DialFor::NewSession {
                up_by: Some(by), ..
            } => by
                .saturating_duration_since(Instant::now())
                .min(CONNECT_TIMEOUT),
            _ => CONNECT_TIMEOUT,
        }
    }
}

/// What the tunnel held by the manager is ([`VpnManager::held_tunnel`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeldTunnel {
    None,
    /// A session's, alive or dead (the [`ConnectionState`] says which).
    Session,
    /// Up, and its connect has yet to commit it: arm the kill switch, put it
    /// on record, start the reconnect loop. A newer connect that begins before
    /// that supersedes the commit, so it finds a tunnel that is no session and
    /// never becomes one. `over_session`: see [`DialFor`].
    Uncommitted {
        over_session: bool,
    },
}

impl HeldTunnel {
    /// Whether the user was protected when this tunnel came up, so that it
    /// goes only behind the kill switch's block. Not for the uncommitted
    /// tunnel of a first connect: nothing was protected before it.
    pub fn protects(self) -> bool {
        match self {
            HeldTunnel::None => false,
            HeldTunnel::Session => true,
            HeldTunnel::Uncommitted { over_session } => over_session,
        }
    }
}

/// The relay a connect reaches, as `prepare_tunnel` hands it over.
#[derive(Clone, Copy)]
pub struct RelayTarget<'a> {
    /// `host:port` (`PreparedTunnel::relay_endpoint`).
    pub endpoint: &'a str,
    /// Xray dials it over TCP (Stealth), not our own socket over UDP.
    pub stealth: bool,
}

/// A relay as the kill switch's block permits it: on Windows by address, port
/// and transport, elsewhere by address. Its `Debug` names none of them: the
/// relay is the record of which server a customer chose.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct PermittedRelay(
    #[cfg(target_os = "windows")] pub(crate) crate::vpn::wfp_policy::Relay,
    #[cfg(not(target_os = "windows"))] pub(crate) std::net::Ipv4Addr,
);

impl PermittedRelay {
    /// `None` for an endpoint the block has no permit for (a host name), which
    /// no connect gets past (`session::apply_relay_permit`).
    pub(crate) fn of(relay: RelayTarget<'_>) -> Option<Self> {
        #[cfg(target_os = "windows")]
        {
            use crate::vpn::wfp_policy::{parse_relay, RelayTransport};
            let transport = if relay.stealth {
                RelayTransport::StealthTcp
            } else {
                RelayTransport::WireGuardUdp
            };
            parse_relay(relay.endpoint, transport).map(Self)
        }
        #[cfg(not(target_os = "windows"))]
        {
            let _ = relay.stealth; // by address alone, whatever dials it
            crate::commands::vpn::parse_endpoint_ip(relay.endpoint).map(Self)
        }
    }
}

impl std::fmt::Debug for PermittedRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PermittedRelay(..)")
    }
}

#[derive(Clone)]
pub struct VpnManager {
    state: Arc<RwLock<ConnectionState>>,
    pub(crate) stats: Arc<RwLock<ConnectionStats>>,
    tunnel: Arc<RwLock<Option<PlatformTunnel>>>,
    /// `over_session` of the tunnel held, until its connect commits it
    /// ([`HeldTunnel::Uncommitted`]); `None` for a session's. Written with
    /// `tunnel`, under its lock. Means nothing while no tunnel is held.
    uncommitted: Arc<parking_lot::Mutex<Option<bool>>>,
    /// The relay the tunnel held reaches ([`held_relay`](Self::held_relay)).
    /// Written with `tunnel`, under its lock. Means nothing while no tunnel
    /// is held.
    relay: Arc<parking_lot::Mutex<Option<PermittedRelay>>>,
    // MR-822: `current_config` is gone. It held a clone of every session's
    // config with the key "scrubbed" (overwritten in place), and nothing ever
    // read it. The tunnel owns its config now, and the key never was its to
    // keep. Reconnects re-dial from `auto_reconnect::ReconnectInfo`.
    /// SM-002: Operation lock to prevent concurrent connect/disconnect
    /// Only one connect or disconnect operation can run at a time
    operation_lock: Arc<TokioMutex<()>>,
    status: Arc<StatusBus>,
    /// W1-021: the cancellation epoch. See the module docs.
    epoch: Arc<watch::Sender<u64>>,
    /// Serialises a connect's COMMIT (arm the kill switch, start
    /// auto-reconnect) against `end_session`, so a disconnect that lands while
    /// a tunnel is coming up can never be followed by an `arm()` that
    /// re-installs a block nobody will remove.
    commit_lock: Arc<TokioMutex<()>>,
    /// The emergency cleanups a dropped tunnel hands to a thread of its own
    /// (MR-823, MR-2039), which a failed build and a disconnect wait for
    /// (MR-2036). Always the platform's (`vpn::emergency_teardowns`) outside
    /// tests.
    emergency_teardowns: crate::vpn::emergency_teardown::InFlight,
    /// What the app's own HTTP clients start over with. Always
    /// [`NETWORK_PATH`] outside tests.
    network_path: &'static NetworkPath,
}

/// SM-002: Error type for VPN operations
#[derive(Debug, Clone)]
pub enum VpnError {
    /// Lock acquisition timed out - possible deadlock
    LockTimeout(String),
    /// Invalid state transition attempted
    InvalidStateTransition { from: String, to: String },
    /// Operation already in progress
    OperationInProgress,
}

impl std::fmt::Display for VpnError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VpnError::LockTimeout(msg) => write!(f, "Lock timeout: {}", msg),
            VpnError::InvalidStateTransition { from, to } => {
                write!(f, "Invalid state transition from {} to {}", from, to)
            }
            VpnError::OperationInProgress => write!(f, "Another operation is already in progress"),
        }
    }
}

impl std::error::Error for VpnError {}

impl VpnManager {
    /// Release the machine state's DNS side synchronously, for exit paths that
    /// cannot await.
    ///
    /// WHY THIS EXISTS. Two exits cannot run the async teardown:
    ///   * `RunEvent::ExitRequested` with `RESTART_EXIT_CODE`
    ///     (`updater::restart_into_update`) returns before `teardown_for_exit`,
    ///     because a restart cannot be held open — `prevent_exit()` is a
    ///     documented no-op for it;
    ///   * the Windows updater's `on_before_exit` hook, which runs immediately
    ///     before the plugin calls `std::process::exit(0)` (W1-004).
    ///
    /// `install_update` now performs the full `end_session` teardown BEFORE it
    /// installs, so on the normal update path this finds nothing held; it is
    /// the backstop for a teardown that timed out. Nothing the current build
    /// does to DNS outlives the process (the DNS guard is a dynamic WFP
    /// filter), but an adapter an OLDER build parked and this process adopted
    /// gets one more restore attempt here.
    ///
    /// Goes straight to the machine-state owner rather than through
    /// `self.tunnel`: a reconnect empties that Option for the whole create +
    /// handshake window, so an exit landing in that window would find `None`.
    ///
    /// Synchronous and lock-free of any async lock, so it can never wedge an
    /// exit that must not be held open.
    #[cfg(target_os = "windows")]
    pub fn restore_dns_blocking(&self) -> bool {
        crate::vpn::win_machine_state::release_dns_at_exit()
    }

    /// Create a new VPN manager
    pub fn new() -> Self {
        Self::with_block_probe(platform_block_probe)
    }

    /// A manager whose `kill_switch_blocking` derivation reads `probe`
    /// instead of the process-global firewall flags. Production uses
    /// [`VpnManager::new`]; tests pin the probe to stay deterministic.
    pub fn with_block_probe(probe: fn() -> BlockProbe) -> Self {
        let (epoch, _rx) = watch::channel(0u64);
        Self {
            state: Arc::new(RwLock::new(ConnectionState::Disconnected)),
            stats: Arc::new(RwLock::new(ConnectionStats::empty())),
            tunnel: Arc::new(RwLock::new(None)),
            uncommitted: Arc::new(parking_lot::Mutex::new(None)),
            relay: Arc::new(parking_lot::Mutex::new(None)),
            operation_lock: Arc::new(TokioMutex::new(())),
            status: Arc::new(StatusBus::new(probe)),
            epoch: Arc::new(epoch),
            commit_lock: Arc::new(TokioMutex::new(())),
            emergency_teardowns: crate::vpn::emergency_teardowns(),
            network_path: &NETWORK_PATH,
        }
    }

    // ── Status publication ──────────────────────────────────────────────

    /// The last published status. See [`PublishedStatus`].
    pub fn published(&self) -> PublishedStatus {
        self.status
            .published
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Wakes on every `seq` bump. The emitter in `main.rs` is the consumer.
    pub fn subscribe_status(&self) -> watch::Receiver<u64> {
        self.status.tx.subscribe()
    }

    /// Re-derive the published status after something OUTSIDE the state
    /// changed — the kill switch engaging or releasing (contract §1: emit when
    /// `kill_switch_blocking` changes without a state change). Wired to
    /// `killswitch::set_blocking_observer` at startup.
    pub fn refresh_status(&self) {
        self.status.publish(|_| {});
    }

    /// The session is about to end in `Error`, and the kill switch's block is
    /// lifted once its tunnel is down. While the returned guard is held, that
    /// `Error` says of a block in force that it is on its way out
    /// ([`BlockEnd::Going`]). Drop the guard after the lift: a block that is
    /// still up then, because the lift failed or the caller was stopped before
    /// it, is told as one that stayed.
    pub fn block_goes_with_the_session(&self) -> BlockGoes {
        self.status.block_goes.store(true, AtomicOrdering::SeqCst);
        BlockGoes(Arc::clone(&self.status))
    }

    /// Record the connect phase; ignored unless a tunnel is being built.
    pub fn set_phase(&self, phase: ConnectPhase) {
        self.status.publish(|p| p.phase = Some(phase));
    }

    fn set_tunnel_present(&self, present: bool) {
        self.status
            .tunnel_present
            .store(present, AtomicOrdering::SeqCst);
    }

    // ── Cancellation epoch ──────────────────────────────────────────────

    fn bump_epoch(&self) -> u64 {
        let mut next = 0;
        self.epoch.send_modify(|e| {
            *e = e.wrapping_add(1);
            next = *e;
        });
        next
    }

    /// Start a new USER-initiated connect: supersedes (cancels) any attempt or
    /// auto-reconnect dial still in flight, and returns this attempt's epoch.
    pub fn begin_attempt(&self) -> u64 {
        self.bump_epoch()
    }

    /// [`begin_attempt`](Self::begin_attempt) for a connect that FOLLOWS UP
    /// the attempt of epoch `of`: it begins only while that epoch is still
    /// current. `None`: something superseded it, and nothing began.
    ///
    /// WIN3-002: the settings revert reconnects after its rebuild failed, and
    /// the failure is published first — which is when the user presses
    /// Disconnect, or picks another server. Both move the epoch. A revert that
    /// took a fresh one regardless brought the tunnel and the block back
    /// after the Disconnect, or dragged the user back to the old server. The
    /// check and the bump are one step, under the commit lock at the caller.
    pub fn begin_follow_up(&self, of: u64) -> Option<u64> {
        let mut began = None;
        self.epoch.send_if_modified(|e| {
            if *e != of {
                return false;
            }
            *e = e.wrapping_add(1);
            began = Some(*e);
            true
        });
        began
    }

    /// Cancel whatever connect or re-dial is in flight (disconnect, logout,
    /// exit, session expiry). The cancelled attempt resolves with `cancelled`.
    pub fn cancel_in_flight(&self) {
        self.bump_epoch();
    }

    /// The epoch an auto-reconnect dial runs under (it does not supersede).
    pub fn current_epoch(&self) -> u64 {
        *self.epoch.borrow()
    }

    pub fn is_current(&self, epoch: u64) -> bool {
        self.current_epoch() == epoch
    }

    /// Resolves once `epoch` is no longer current.
    pub async fn cancelled(&self, epoch: u64) {
        let mut rx = self.epoch.subscribe();
        loop {
            if *rx.borrow_and_update() != epoch {
                return;
            }
            if rx.changed().await.is_err() {
                // The sender lives as long as this manager; unreachable, but
                // never report a cancellation that did not happen.
                std::future::pending::<()>().await;
            }
        }
    }

    /// Run `fut` unless `epoch` is superseded first, in which case the attempt
    /// resolves with `cancelled` and `fut` is dropped at its current await.
    pub async fn run_cancellable<F: Future>(
        &self,
        epoch: u64,
        fut: F,
    ) -> Result<F::Output, IpcError> {
        tokio::select! {
            out = fut => Ok(out),
            _ = self.cancelled(epoch) => Err(IpcError::cancelled()),
        }
    }

    /// Run `step` under the commit lock, for the attempt `epoch` and only
    /// while it is the current one. A newer connect or a disconnect begins
    /// under the same lock, so it finds all of what `step` did, or none of
    /// it. Superseded: `cancelled`, and nothing of `step` has run.
    ///
    /// The wait for the lock ends with the attempt: a newer connect holds the
    /// lock while it stops the reconnect loop, whose re-dial may be the one
    /// waiting here. Once `step` runs, it runs to its end.
    pub(crate) async fn commit_step<F: Future>(
        &self,
        epoch: u64,
        step: F,
    ) -> Result<F::Output, IpcError> {
        let _commit = self.run_cancellable(epoch, self.lock_commit()).await?;
        if !self.is_current(epoch) {
            return Err(IpcError::cancelled());
        }
        Ok(step.await)
    }

    /// See the `commit_lock` field.
    pub async fn lock_commit(&self) -> MutexGuard<'_, ()> {
        self.commit_lock.lock().await
    }

    /// The commit lock for a TEARDOWN (`end_session`): cancel whatever is in
    /// flight, wait for the lock, then cancel AGAIN.
    ///
    /// The first cancel interrupts an attempt that is mid-build and holds no
    /// lock. The second is the one REVIEW-WIN-003 found missing: a connect
    /// begins its attempt only once it holds this same lock, and tokio's mutex
    /// is FIFO, so a connect that queued on the lock before the teardown did
    /// acquires first and takes a FRESH epoch the first cancel never saw. Its
    /// tunnel then came up after the user's Disconnect, armed the kill switch
    /// and started auto-reconnect. Cancelling once more under the lock
    /// supersedes it at its next await.
    pub async fn lock_commit_for_teardown(&self) -> MutexGuard<'_, ()> {
        self.cancel_in_flight();
        let guard = self.commit_lock.lock().await;
        self.cancel_in_flight();
        guard
    }

    // ── State ───────────────────────────────────────────────────────────

    /// SM-002: Acquire state read lock with timeout to prevent deadlock
    async fn read_state_with_timeout(&self) -> Result<ConnectionState, VpnError> {
        match timeout(STATE_LOCK_TIMEOUT, self.state.read()).await {
            Ok(guard) => Ok(guard.clone()),
            Err(_) => {
                tracing::error!("State read lock timeout - possible deadlock");
                Err(VpnError::LockTimeout("state read lock".into()))
            }
        }
    }

    /// SM-002: Acquire state write lock with timeout to prevent deadlock.
    /// THE choke point: every state write publishes (see the module docs).
    async fn write_state_with(
        &self,
        new_state: ConnectionState,
        extra: impl FnOnce(&mut PublishedStatus),
    ) -> Result<ConnectionState, VpnError> {
        match timeout(STATE_LOCK_TIMEOUT, self.state.write()).await {
            Ok(mut guard) => {
                let old_state = std::mem::replace(&mut *guard, new_state.clone());
                tracing::debug!(
                    old_state = old_state.wire_name(),
                    new_state = new_state.wire_name(),
                    "State transition"
                );
                self.status.publish(|p| {
                    p.state = new_state;
                    extra(p);
                });
                Ok(old_state)
            }
            Err(_) => {
                tracing::error!("State write lock timeout - possible deadlock");
                Err(VpnError::LockTimeout("state write lock".into()))
            }
        }
    }

    async fn write_state_with_timeout(
        &self,
        new_state: ConnectionState,
    ) -> Result<ConnectionState, VpnError> {
        self.write_state_with(new_state, |_| {}).await
    }

    /// Get current connection state
    pub async fn get_state(&self) -> ConnectionState {
        self.read_state_with_timeout().await.unwrap_or_else(|_| {
            ConnectionState::Error(IpcError::unknown("Internal error reading the VPN state."))
        })
    }

    /// Set connection state (used by auto-reconnect to set Reconnecting state)
    pub async fn set_state(&self, new_state: ConnectionState) -> Result<(), String> {
        self.write_state_with_timeout(new_state)
            .await
            .map_err(|e| format!("Failed to set state: {}", e))?;
        Ok(())
    }

    /// Enter (or advance) `Reconnecting`, publishing the retry budget with it.
    pub async fn set_reconnecting(
        &self,
        attempt: u32,
        last_error: Option<IpcError>,
        reconnect_max: Option<u32>,
    ) {
        let _ = self
            .write_state_with(
                ConnectionState::Reconnecting {
                    attempt,
                    last_error,
                },
                |p| p.reconnect_max = reconnect_max,
            )
            .await;
    }

    /// Get current connection stats
    pub async fn get_stats(&self) -> ConnectionStats {
        match timeout(STATE_LOCK_TIMEOUT, self.stats.read()).await {
            Ok(guard) => guard.clone(),
            Err(_) => {
                tracing::error!("Stats read lock timeout");
                ConnectionStats::empty()
            }
        }
    }

    /// SM-002: Acquire operation lock with timeout
    async fn acquire_operation_lock(&self) -> Result<tokio::sync::MutexGuard<'_, ()>, VpnError> {
        match timeout(OPERATION_LOCK_TIMEOUT, self.operation_lock.lock()).await {
            Ok(guard) => Ok(guard),
            Err(_) => {
                tracing::error!("Operation lock timeout - another operation may be stuck");
                Err(VpnError::OperationInProgress)
            }
        }
    }

    /// Connect to a VPN server under `epoch` (see [`VpnManager::begin_attempt`]).
    ///
    /// On failure the state is left IN PROGRESS (`Connecting`, `Switching` or
    /// `Reconnecting`) and the caller writes the outcome: a user connect ends
    /// in `Error` (or reverts a switch whose old tunnel survived), an
    /// auto-reconnect dial stays `Reconnecting` with the failure as its
    /// `last_error`. Writing `Error` here made every failed re-dial flash an
    /// error at the UI and the tray between attempts. A cancelled attempt
    /// writes nothing: whoever cancelled it owns the state.
    ///
    /// MR-822: `config` moves into the new tunnel (it is no longer cloned), and
    /// `private_key` into its WireGuard session as it starts. The key moves as
    /// a `Box`, so only a pointer is copied; the one heap copy is wiped on
    /// drop. A connect that fails or is cancelled drops the key, which wipes
    /// it. (The short synchronous stack temporaries are listed at
    /// `WgPrivateKey`.)
    ///
    /// `relay`: the relay this session reaches. Its endpoint is
    /// `config.endpoint` except in Stealth, where `config.endpoint` is the
    /// local Xray proxy (`127.0.0.1:<port>`) and this is the upstream relay
    /// Xray dials. A server switch's hold lets this relay out (MR-2255): Xray
    /// dials it lazily, at the new start()'s handshake, inside the hold. And
    /// it is recorded with the tunnel ([`held_relay`](Self::held_relay)). The
    /// tunnel sets its host route.
    ///
    /// `dial`: the session this is for. A user's connect publishes its tunnel
    /// here and commits it afterwards, so the tunnel stays
    /// [`HeldTunnel::Uncommitted`] until it has. For a server switch it also
    /// says when the new tunnel has to be up.
    ///
    /// SM-002: Uses operation lock to prevent concurrent connect/disconnect
    pub async fn connect(
        &self,
        config: VpnConfig,
        private_key: WgPrivateKey,
        label: SessionLabel,
        relay: RelayTarget<'_>,
        local_network_sharing: bool,
        dial: DialFor,
    ) -> Result<(), IpcError> {
        let epoch = dial.epoch();
        // LOG-001: the chosen node is connection history — keep the name out
        // of the release log (info reaches birdo.log); debug is dev-only.
        tracing::info!("VpnManager::connect called");
        tracing::debug!(
            "VpnManager::connect called for server: {}",
            label.server_name
        );

        // SM-002: Acquire operation lock first to prevent concurrent operations.
        // A disconnect must not queue behind a connect it is cancelling, so the
        // wait itself is cancellable.
        let _operation_guard = tokio::select! {
            guard = self.acquire_operation_lock() => guard.map_err(|e| {
                IpcError::unknown(format!("Failed to acquire operation lock: {}", e))
            })?,
            _ = self.cancelled(epoch) => return Err(IpcError::cancelled()),
        };
        if !self.is_current(epoch) {
            return Err(IpcError::cancelled());
        }

        // Check current state with timeout
        let current_state = self
            .read_state_with_timeout()
            .await
            .map_err(|e| IpcError::unknown(format!("Failed to read state: {}", e)))?;

        tracing::debug!("Current VPN state: {}", current_state.wire_name());

        // What the UI sees while the tunnel is (re)built. A switch and a
        // re-dial keep their own label for the whole window; before this, the
        // teardown wrote Disconnecting and then Connecting, so a server switch
        // read as a disconnect followed by a fresh connect.
        let in_progress = match &current_state {
            ConnectionState::Switching => ConnectionState::Switching,
            ConnectionState::Reconnecting { .. } => current_state.clone(),
            _ => ConnectionState::Connecting,
        };

        // I2 NO ORPHANS. The teardown used to be gated on `Connected |
        // Connecting`, and `can_connect()` admits `Disconnected`, `Error`,
        // `KillSwitchActive` and `Reconnecting` — so on EVERY auto-reconnect
        // path (the only `connect()` call site there always runs with state
        // `Reconnecting{n}`) the gate never fired and the live tunnel in
        // `self.tunnel` was simply overwritten. Dropping it there ran its
        // emergency unwind against machine state a NEW tunnel had since taken
        // over: physical adapters un-parked, split-default routes deleted, IPv6
        // block lifted, UI showing Connected. That is issue #98.
        //
        // `ConnectionState` is a UI-facing claim written independently of the
        // tunnel, so it cannot be the input to a disposal decision (I3). The
        // Option is the record of tunnel existence; take it, dispose of it, and
        // do that from ANY state.
        //
        // NOT #105's "refuse to connect while `self.tunnel.is_some()`": combined
        // with `disconnect()`'s early return — `can_disconnect()` is false in
        // `Disconnected` / `Disconnecting`, so it returns Ok(()) without taking
        // the tunnel — that would turn the orphan from a leak into a permanent
        // lockout where Connect refuses, Disconnect no-ops and only quitting
        // the app recovers. The correct form is: dispose unconditionally.
        let displaced = match timeout(STATE_LOCK_TIMEOUT, self.tunnel.write()).await {
            Ok(mut guard) => guard.take(),
            Err(_) => {
                tracing::error!(
                    "Tunnel lock timeout before connect — cannot safely create a new tunnel \
                     while an old one may still be live"
                );
                return Err(IpcError::unknown(
                    "Tunnel lock timeout during teardown — please try again",
                ));
            }
        };
        if displaced.is_some() {
            self.set_tunnel_present(false);
            // The server of a tunnel that never became a session is not shown
            // any longer. A session's stays until the next one is up.
            let uncommitted = self.uncommitted.lock().take();
            if uncommitted.is_some() {
                self.clear_session_stats().await;
                self.status.publish(|p| {
                    p.server_id = None;
                    p.server_origin = None;
                    p.multi_hop = None;
                });
            }
        }

        // The machine state (the DNS guard + installed routes) is deliberately
        // NOT released between the outgoing tunnel and the incoming one. Moving
        // it to a generation the manager holds means the old tunnel's
        // stop()/Drop cannot lift or delete anything on its way out, and the
        // new tunnel ADOPTS it — so DNS cannot leave on the physical NICs during
        // the multi-second create + handshake window. Every failure arm below
        // hands this generation back with `release_machine_state_after_failed_connect`,
        // so a connect that never produces a tunnel cannot strand it.
        #[cfg(target_os = "windows")]
        let transition_gen = crate::vpn::win_machine_state::begin_transition();

        // MR-2135: the Unix twins of the DNS guard held above, for a switch
        // only. Taken in the teardown below, before the old stop() restores
        // the physical resolvers, and released once the new tunnel's build is
        // over (its start() has configured its own), or by any early return.
        #[cfg(target_os = "linux")]
        let mut dns_hold: Option<crate::vpn::tunnel_linux::DnsHold> = None;
        #[cfg(target_os = "macos")]
        let mut dns_hold: Option<crate::commands::killswitch::DnsHold> = None;

        if displaced.is_some()
            || matches!(
                current_state,
                ConnectionState::Connected | ConnectionState::Connecting
            )
        {
            tracing::info!(
                "Tearing down the existing tunnel before connecting (state {}, tunnel present: \
                 {})",
                current_state.wire_name(),
                displaced.is_some()
            );
            let _ = self.write_state_with_timeout(in_progress.clone()).await;

            // LEAK-2: this is a server switch — a new tunnel is already committed.
            // Hold the IPv6 block across the teardown, otherwise the old tunnel's
            // stop() lifts it and IPv6 egresses the physical NIC for the whole
            // teardown + setup window. Released below, once the new tunnel's
            // start() is about to re-install it.
            #[cfg(target_os = "windows")]
            {
                if let Err(e) = crate::vpn::wfp::block_ipv6().await {
                    tracing::warn!("Could not block IPv6 before server switch: {}", e);
                }
                crate::vpn::wfp::hold_ipv6_block(true);
            }
            // MR-782: the same hold on macOS and Linux. The old tunnel's stop()
            // used to lift the F-001 leak block, and it was re-engaged only
            // once the teardown was over, so with the kill switch off routable
            // IPv6 left the physical NIC in between (the kill switch's
            // block-all, held for the whole session while armed, covers both
            // families when it is on). The block goes up now (a dual-stack
            // session had lifted it) and is held, so the old stop() leaves it
            // in force and the new start() installs it over itself without a
            // gap (MR-2128). The hold ends with the teardown below; a failed
            // switch then lifts the block as before. `ipv6_hold_failed`: the
            // hold's own install failed, and the block is installed again
            // once the teardown is over (below).
            #[cfg(target_os = "linux")]
            let (ipv6_hold, ipv6_hold_failed) = {
                let (hold, up) = crate::vpn::tunnel_linux::hold_ipv6_leak_block();
                if let Err(e) = &up {
                    tracing::warn!("Could not block IPv6 before server switch: {}", e);
                }
                (hold, up.is_err())
            };
            #[cfg(target_os = "macos")]
            let (ipv6_hold, ipv6_hold_failed) = {
                let (hold, up) = crate::commands::killswitch::hold_ipv6_block().await;
                if let Err(e) = &up {
                    tracing::warn!("Could not block IPv6 before server switch: {}", e);
                }
                (hold, up.is_err())
            };
            // MR-2135: with the kill switch off, DNS used to leave on the
            // physical link from the old stop() (which restores the original
            // resolvers) until the new start() configured its own. Held now,
            // as Windows holds its DNS guard; a failed install warns and goes
            // on, as the IPv6 hold does. macOS carries it in the leak block
            // the IPv6 hold above keeps in force, so it is taken after that.
            //
            // MR-2255: and the rest of IPv4 with it. The old stop() takes the
            // tunnel's routes away with its device, so with the kill switch
            // off every new IPv4 flow in the gap left the physical NIC from
            // the real address (Windows keeps its /1 routes through the gap).
            // The hold lets out only what the kill switch's block-all would,
            // for the incoming session: its relay, the control plane (as our
            // euid), DHCP, the LAN with sharing on. A hostname relay keeps
            // the DNS-only hold (`with_ipv4_hold`).
            //
            // The relay is `relay.endpoint`, NEVER `config.endpoint`: in
            // Stealth that is the local Xray proxy, and Xray dials the
            // upstream relay lazily, at the new start()'s handshake, inside
            // this hold. Built from `config.endpoint` (review of #445), the
            // hold permitted 127.0.0.1 and dropped Xray's upstream dial, so a
            // Stealth switch or settings reapply failed (Linux with the kill
            // switch on or off, its mangle DROP coming before filter; macOS
            // with it off).
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            let exempt = crate::vpn::dns_hold::dns_hold_exempt(
                relay.endpoint,
                // Only one the user typed in is on the local network. The
                // VPN's own is asked through the tunnel or not at all.
                if config.custom_dns { &config.dns } else { &[] },
                local_network_sharing,
            )
            .with_ipv4_hold(
                crate::api::doh_resolver::control_plane().0,
                // SAFETY: geteuid has no preconditions and cannot fail.
                unsafe { libc::geteuid() },
            );
            #[cfg(target_os = "linux")]
            {
                let (hold, up) = crate::vpn::tunnel_linux::hold_dns(&exempt);
                if let Err(e) = &up {
                    tracing::warn!("Could not hold DNS for the server switch: {}", e);
                }
                dns_hold = Some(hold);
            }
            #[cfg(target_os = "macos")]
            {
                let (hold, up) = crate::commands::killswitch::hold_dns(exempt).await;
                if let Err(e) = &up {
                    tracing::warn!("Could not hold DNS for the server switch: {}", e);
                }
                dns_hold = Some(hold);
            }

            // The tunnel is already out of the Option, so the data plane is
            // disposed here and nothing can reach it again. Its stop() will find
            // that it no longer owns the machine state and will leave the DNS
            // guard and the routes exactly where they are.
            if let Some(tunnel) = displaced {
                match timeout(Duration::from_secs(10), tunnel.stop()).await {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        tracing::warn!("Old tunnel teardown error (continuing): {}", e);
                    }
                    Err(_) => {
                        tracing::warn!(
                            "Old tunnel teardown timed out (continuing): Tunnel stop timed out"
                        );
                    }
                }
                // Its connections went with it. Requests that are sent while the
                // new tunnel is built open others.
                self.network_path.changed();
            }

            // MR-782 (review N1): the hold's own install failed, so nothing
            // made sure the block was in force through the teardown (a Linux
            // dual-stack session had lifted it; macOS installs it in the hold
            // only when none was recorded). The old re-engage stays as the
            // fallback:
            // install it again now, before the new tunnel's multi-second
            // create and handshake, rather than leave IPv6 open until that
            // start() installs it.
            #[cfg(target_os = "linux")]
            if ipv6_hold_failed {
                let reengaged = crate::vpn::tunnel_linux::install_ipv6_leak_block();
                if let Err(e) = reengaged {
                    tracing::warn!("Could not re-engage IPv6 block during server switch: {}", e);
                }
            }
            #[cfg(target_os = "macos")]
            if ipv6_hold_failed {
                let reengaged = crate::commands::killswitch::ipv6_block_activate().await;
                if let Err(e) = reengaged {
                    tracing::warn!("Could not re-engage IPv6 block during server switch: {}", e);
                }
            }

            // Release the hold in BOTH outcomes: a held block with no tunnel and no
            // connect in flight could never be lifted. The block itself stays in
            // force for the new tunnel's start() to re-own (and lift only if the
            // new node is dual-stack); every connect-failure path lifts it via
            // lift_ipv6_block_after_failed_connect(), so it can never get stuck.
            // MR-782: released HERE, before the new tunnel is even created, so
            // that start's unwind (macOS lifts the block there) and every
            // failure lift below find it unheld. On macOS/Linux the release
            // only clears the hold; a connect dropped during the teardown
            // drops the guard, which releases it too.
            #[cfg(target_os = "windows")]
            crate::vpn::wfp::hold_ipv6_block(false);
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            drop(ipv6_hold);
        } else if !current_state.can_connect() {
            let err = VpnError::InvalidStateTransition {
                from: current_state.wire_name().to_string(),
                to: "connecting".into(),
            };
            tracing::warn!("{}", err);
            #[cfg(target_os = "windows")]
            self.release_machine_state_after_failed_connect(transition_gen)
                .await;
            return Err(IpcError::unknown(err.to_string()));
        }

        // Set the in-progress state with timeout
        if let Err(e) = self.write_state_with_timeout(in_progress).await {
            #[cfg(target_os = "windows")]
            self.release_machine_state_after_failed_connect(transition_gen)
                .await;
            return Err(IpcError::unknown(format!(
                "Failed to set connecting state: {}",
                e
            )));
        }

        // LOG-001: node name demoted to debug — see connect() above.
        tracing::info!("Creating VPN tunnel");
        tracing::debug!("Creating VPN tunnel for: {}", label.server_name);
        tracing::debug!(
            "Tunnel config: endpoint={}, client_ip={}",
            crate::utils::redact_endpoint(&config.endpoint),
            crate::utils::redact_ip(&config.client_ip)
        );
        // The tunnel takes the config (MR-822); the session's stats keep its ids.
        let server_id = config.server_id.clone();
        let key_id = config.key_id.clone();

        // A block of our own can be what keeps the handshake from leaving: the
        // kill switch's, or this switch's hold. Asked here and again when the
        // build has failed, so one that came or went meanwhile counts too.
        let our_block = (self.status.probe)().blocking;
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let our_block = our_block || dns_hold.is_some();

        // CONNECT-FIX: Wrap the entire tunnel creation + start in a timeout.
        // If tunnel creation or start hangs (e.g. netsh deadlocks on Windows
        // UAC prompt, or antivirus blocks wintun.dll), we fail fast instead of
        // leaving the state stuck at Connecting forever.
        //
        // W1-021: and race it against cancellation. A disconnect during the
        // build drops the half-built tunnel at its current await — the SAME
        // unwind the timeout performs, so it needs no new cleanup path.
        let limit = dial.build_limit();
        let build = timeout(limit, async {
            let tunnel = PlatformTunnel::create(config, local_network_sharing)
                .await
                .map_err(|e| format!("Failed to create tunnel: {}", e))?;
            // With Stealth `config.endpoint` is Xray's local port; the host
            // route has to be the one of the relay that Xray dials.
            let tunnel = tunnel.with_relay(relay.endpoint);
            tunnel
                .start(private_key)
                .await
                .map_err(|e| format!("Failed to start tunnel: {}", e))?;
            Ok::<PlatformTunnel, String>(tunnel)
        });
        let relay_silent = Arc::new(AtomicBool::new(false));
        let tunnel_result = tokio::select! {
            result = RELAY_SILENT.scope(Arc::clone(&relay_silent), build) => Some(result),
            _ = self.cancelled(epoch) => None,
        };

        // MR-823: a build that failed, timed out or was cancelled after its
        // tunnel claimed the machine state dropped that tunnel, and its Drop
        // handed the cleanup (DNS guard, routes) to a thread. Wait for it
        // before any failure arm: the machine state is released BEFORE the
        // IPv6 block is lifted (the #114 order below), and an exit that
        // cancelled into the build does not end the process under it.
        // MR-2039: Linux hands its cleanup (routes, the TUN fd, resolv.conf)
        // off the same way now; macOS hands nothing off, and this returns at
        // once there.
        if !matches!(tunnel_result, Some(Ok(Ok(_)))) && !self.emergency_teardowns.settled().await {
            tracing::warn!("Continuing with a dropped tunnel's cleanup still running");
        }

        // MR-2135: the build is over. A started tunnel has configured its own
        // resolvers; a failed one's unwind has put the physical ones back (the
        // wait above covers a dropped one's handed-off cleanup). Either way the
        // hold has done its job.
        #[cfg(target_os = "linux")]
        drop(dns_hold);
        // macOS: awaited, so the lift is done (and read back) before this
        // connect reports anything, and no later pf load can race it.
        #[cfg(target_os = "macos")]
        if let Some(hold) = dns_hold {
            if let Err(e) = hold.release().await {
                tracing::warn!("Could not lift the DNS hold after the server switch: {}", e);
            }
        }

        // The app's own requests use new connections from here on, before
        // `Connected` is published: the first check-in goes out on it at once.
        // After a failed build too, for what was opened while it ran.
        self.network_path.changed();

        match tunnel_result {
            Some(Ok(Ok(tunnel))) => {
                if !self.is_current(epoch) {
                    // Superseded in the instant the build finished: this tunnel
                    // belongs to nobody. Dispose of it here, under the operation
                    // lock, rather than hand an orphan to the next connect.
                    tracing::info!("Connect cancelled as the tunnel came up — tearing it down");
                    if let Err(e) = timeout(Duration::from_secs(10), tunnel.stop())
                        .await
                        .unwrap_or_else(|_| Err("Tunnel stop timed out".to_string()))
                    {
                        tracing::warn!("Cancelled tunnel teardown: {}", e);
                    }
                    self.network_path.changed();
                    #[cfg(target_os = "windows")]
                    self.release_machine_state_after_failed_connect(transition_gen)
                        .await;
                    self.lift_ipv6_block_after_failed_connect().await;
                    return Err(IpcError::cancelled());
                }
                // Still current, so the mode in force is this connect's own.
                crate::commands::killswitch::session_came_up();
                tracing::info!("Tunnel started successfully");

                // P1-dk-manager-tunnel-dropped-state-connected: store the tunnel
                // BEFORE transitioning to Connected. The old order dropped a live
                // tunnel on a write-lock timeout while leaving state=Connected —
                // green UI with traffic on the physical NIC. If the store fails,
                // stop the tunnel and surface the failure instead.
                match timeout(STATE_LOCK_TIMEOUT, self.tunnel.write()).await {
                    Ok(mut guard) => {
                        *guard = Some(tunnel);
                        *self.uncommitted.lock() = match dial {
                            DialFor::SessionOnRecord { .. } => None,
                            DialFor::NewSession { over_session, .. } => Some(over_session),
                        };
                        *self.relay.lock() = PermittedRelay::of(relay);
                    }
                    Err(_) => {
                        tracing::error!(
                            "Tunnel write lock timeout — stopping fresh tunnel instead of \
                             reporting Connected without one"
                        );
                        let _ = tunnel.stop().await;
                        self.network_path.changed();
                        #[cfg(target_os = "windows")]
                        self.release_machine_state_after_failed_connect(transition_gen)
                            .await;
                        return Err(IpcError::unknown("Internal error storing tunnel state"));
                    }
                }
                self.set_tunnel_present(true);

                // Stats BEFORE the Connected publication: the status the emitter
                // builds for it reads the server name from here.
                match timeout(STATE_LOCK_TIMEOUT, self.stats.write()).await {
                    Ok(mut stats) => {
                        stats.connected_at = Some(chrono::Utc::now());
                        stats.server_id = Some(server_id);
                        stats.key_id = Some(key_id);
                        stats.server_name = Some(label.server_name.clone());
                        stats.bytes_sent = 0;
                        stats.bytes_received = 0;
                        // Latency belongs to a PATH; a new session (possibly a
                        // different server) must not inherit the old one's
                        // measurements now that update_stats keeps them.
                        stats.latency_ms = None;
                    }
                    Err(_) => tracing::error!("Stats write lock timeout"),
                }

                let _ = self
                    .write_state_with(ConnectionState::Connected, |p| {
                        p.server_id = Some(label.server_id);
                        p.server_origin = Some(label.origin);
                        p.multi_hop = label.multi_hop;
                        p.stealth_not_in_plan = label.stealth_not_in_plan;
                        p.over_stealth = relay.stealth;
                    })
                    .await;

                tracing::info!("VPN connected successfully");
                Ok(())
            }
            Some(Ok(Err(e))) => {
                let our_block = our_block || (self.status.probe)().blocking;
                // P6-CLI-D-03 (defence in depth): this is a catch-all for error
                // strings built anywhere in the tunnel stack. Individual sites redact
                // their own endpoints, but sanitising here means a future format!()
                // that forgets cannot reintroduce the leak.
                tracing::error!(
                    "Tunnel creation/start failed: {}",
                    crate::utils::redact::sanitize_error(&e)
                );
                // Release the machine state BEFORE lifting the IPv6 block, never
                // the reverse.
                #[cfg(target_os = "windows")]
                self.release_machine_state_after_failed_connect(transition_gen)
                    .await;
                self.lift_ipv6_block_after_failed_connect().await;
                Err(IpcError::from_tunnel_failure_under(&e, our_block))
            }
            // Timed out, or cancelled: both dropped start() mid-await along with
            // the half-built tunnel; if it had already claimed, its Drop released
            // and this is a no-op. If it never got that far, the generation held
            // across the teardown still owns the machine state.
            outcome => {
                let cancelled = outcome.is_none();
                if cancelled {
                    tracing::info!("Connect cancelled during the tunnel build");
                } else {
                    tracing::error!("Connection timed out after {}s", limit.as_secs());
                }
                #[cfg(target_os = "windows")]
                self.release_machine_state_after_failed_connect(transition_gen)
                    .await;
                self.lift_ipv6_block_after_failed_connect().await;
                if cancelled {
                    Err(IpcError::cancelled())
                } else {
                    let relay_silent = relay_silent.load(AtomicOrdering::SeqCst);
                    Err(build_timed_out(limit, relay_silent))
                }
            }
        }
    }

    /// A connect that never produced a live tunnel must not leave the DNS guard
    /// or our routes installed either.
    ///
    /// A no-op unless `gen` is still the owner — if the new tunnel got as far as
    /// claiming and was then dropped, its own `Drop` already released, and
    /// re-releasing from here would be a second owner acting on state it does not
    /// hold. `block_in_place` because the release is synchronous (W1-017): it
    /// must not pin a runtime worker, and it must not become cancellable either.
    #[cfg(target_os = "windows")]
    async fn release_machine_state_after_failed_connect(
        &self,
        gen: crate::vpn::win_machine_state::Gen,
    ) {
        if tokio::task::block_in_place(|| crate::vpn::win_machine_state::release_all(gen)) {
            tracing::info!(
                "Restored adapter DNS left by an earlier version after a failed connect"
            );
        }
    }

    /// A connect that never produced a live tunnel must not leave IPv6 blocked
    /// (the tunnel blocks it up-front, and only a tunnel teardown lifts it).
    ///
    /// Safe on every failure path: `unblock_ipv6` is a no-op while the kill switch
    /// owns the block, so a failed RECONNECT still keeps IPv6 contained.
    async fn lift_ipv6_block_after_failed_connect(&self) {
        #[cfg(target_os = "windows")]
        if let Err(e) = crate::vpn::wfp::unblock_ipv6().await {
            tracing::warn!("Failed to lift IPv6 block after a failed connect: {}", e);
        }

        // F-001: same contract on macOS/Linux. `start()` installs the block before
        // DNS configuration, so a connect that fails after that point (or that
        // trips CONNECT_TIMEOUT) would otherwise strand the host with no IPv6
        // until the next successful connect+disconnect cycle.
        #[cfg(target_os = "macos")]
        crate::commands::killswitch::ipv6_block_deactivate().await;

        #[cfg(target_os = "linux")]
        crate::vpn::tunnel_linux::remove_ipv6_leak_block();
        // And the DNS guard, which start() puts up before any route.
        #[cfg(target_os = "linux")]
        crate::vpn::tunnel_linux::remove_dns_guard();
    }

    /// Disconnect from VPN
    pub async fn disconnect(&self) -> Result<(), String> {
        self.disconnect_to(ConnectionState::Disconnected).await
    }

    /// Tear the tunnel down and end in `final_state`.
    ///
    /// Auto-reconnect tears a dead tunnel down to `Reconnecting`, and a give-up
    /// to `Error`, so the UI never sees a `disconnected` flicker in the middle
    /// of a recovery.
    ///
    /// SM-002: Uses operation lock to prevent concurrent connect/disconnect
    /// STATE-FIX: Wraps tunnel stop in a 15s timeout with forced cleanup.
    /// A stuck Disconnecting state is worse than a dirty Disconnected state.
    pub async fn disconnect_to(&self, final_state: ConnectionState) -> Result<(), String> {
        self.disconnect_to_with(final_state, |_| {}).await
    }

    /// End a recovery that gave up: tear down whatever tunnel is still held
    /// and land in `Error` marked [`GaveUp`] — ONE visible change either way:
    /// the `Error` that is published while a held tunnel stops has the mark too.
    /// `gave_up: None` is an `Error` that ends no recovery (a revocation
    /// noticed on a healthy session).
    pub async fn end_in_error(&self, error: IpcError, gave_up: Option<GaveUp>) {
        let state = ConnectionState::Error(error);
        if self.holds_tunnel().await {
            let _ = self
                .disconnect_to_with(state, |p| p.gave_up = gave_up)
                .await;
        } else {
            let _ = self
                .write_state_with(state, |p| {
                    p.gave_up = gave_up;
                    p.multi_hop = None;
                })
                .await;
        }
    }

    /// MR-2070: end a failed connect in `Error` WITHOUT tearing down the
    /// tunnel it still holds, because the kill switch wants a block and could
    /// not put one up (`session::fail_connect`). The tunnel's routes keep the
    /// traffic in its place, so the status reads as blocked
    /// (`PublishedStatus::tunnel_kept`), and Disconnect, the main button
    /// there, releases it. A plain `Error` would read as "no tunnel, no
    /// block" and offer Connect, which keeps the tunnel again.
    pub async fn keep_tunnel_in_error(&self, error: IpcError) {
        let _ = self
            .write_state_with(ConnectionState::Error(error), |p| p.tunnel_kept = true)
            .await;
    }

    async fn disconnect_to_with(
        &self,
        final_state: ConnectionState,
        extra: impl Fn(&mut PublishedStatus),
    ) -> Result<(), String> {
        // SM-002: Acquire operation lock first
        let _operation_guard = self
            .acquire_operation_lock()
            .await
            .map_err(|e| format!("Failed to acquire operation lock: {}", e))?;

        // Check current state with timeout
        let current_state = self
            .read_state_with_timeout()
            .await
            .map_err(|e| format!("Failed to read state: {}", e))?;

        // I2/I3: `can_disconnect()` is false in `Disconnected` and
        // `Disconnecting`, and `ConnectionState` is written by paths that
        // never touch `self.tunnel` — so returning on the state alone made an
        // orphaned live tunnel unreachable by any user action. Take the record
        // into account: if there IS a tunnel, disconnect means something no
        // matter what the state claims.
        if !current_state.can_disconnect() && !self.holds_tunnel().await {
            tracing::debug!("Already disconnected or disconnecting");
            return Ok(());
        }

        let interim = if final_state == ConnectionState::Disconnected {
            ConnectionState::Disconnecting
        } else {
            final_state.clone()
        };
        let _ = self.write_state_with(interim, &extra).await;

        tracing::info!("Disconnecting from VPN");

        // STATE-FIX: Wrap entire tunnel stop in a 15s timeout.
        // If tunnel.stop() hangs (e.g. netsh deadlocks on UAC/antivirus), we
        // force transition to Disconnected rather than staying stuck forever.
        let stop_result = match timeout(STATE_LOCK_TIMEOUT, self.tunnel.write()).await {
            Ok(mut guard) => {
                if let Some(tunnel) = guard.take() {
                    self.set_tunnel_present(false);
                    match timeout(Duration::from_secs(15), tunnel.stop()).await {
                        Ok(Ok(())) => Ok(()),
                        Ok(Err(e)) => {
                            tracing::error!("Tunnel stop failed: {}", e);
                            Err(e)
                        }
                        Err(_) => {
                            tracing::error!("Tunnel stop timed out after 15s — forcing cleanup");
                            Err("Tunnel stop timed out".to_string())
                        }
                    }
                } else {
                    Ok(())
                }
            }
            Err(_) => {
                tracing::error!("Tunnel write lock timeout during disconnect");
                Err("Lock timeout".to_string())
            }
        };

        // MR-2036: a stop() that timed out (or failed part-way) dropped the
        // tunnel above, and its Drop handed the cleanup it still owed — the
        // routes, DNS — to a thread of its own (MR-823, MR-2039). Wait for
        // that, bounded by the longest one can take, BEFORE the end state is
        // published: a "Disconnected" with the old routes and resolvers still
        // being taken down would let the next connect set up underneath them
        // (start() refuses then, but only after waiting itself), and an exit
        // could end the process under the cleanup. Returns at once when
        // nothing was handed off, which is every clean stop.
        if !self.emergency_teardowns.settled().await {
            tracing::warn!(
                "Ending the disconnect with a dropped tunnel's cleanup still running — the next \
                 start retries what it leaves"
            );
        }

        // Connections opened through the tunnel went with it (WIN3-001).
        self.network_path.changed();

        self.clear_session_stats().await;

        // STATE-FIX: ALWAYS reach the final state, even on error.
        // A stuck Disconnecting state blocks all future operations.
        let _ = self
            .write_state_with(final_state, |p| {
                p.server_id = None;
                p.server_origin = None;
                // The loop dials the same route again, so the UI keeps it (MR-3619).
                if !matches!(p.state, ConnectionState::Reconnecting { .. }) {
                    p.multi_hop = None;
                }
                p.stealth_not_in_plan = false;
                p.over_stealth = false;
                extra(p);
            })
            .await;

        match stop_result {
            Ok(()) => {
                tracing::info!("VPN disconnected cleanly");
                Ok(())
            }
            Err(e) => {
                tracing::warn!("VPN disconnected with errors: {}", e);
                // Return Ok — we're disconnected, just not cleanly.
                // The caller doesn't need to retry disconnection.
                Ok(())
            }
        }
    }

    /// The tunnel is gone, and what the stats say of its session with it.
    async fn clear_session_stats(&self) {
        match timeout(STATE_LOCK_TIMEOUT, self.stats.write()).await {
            Ok(mut stats) => {
                stats.connected_at = None;
                stats.server_id = None;
                stats.key_id = None;
                stats.server_name = None;
                // Measurements die with the session (update_stats no longer
                // clears latency on its own, so do it at the boundary).
                stats.latency_ms = None;
            }
            Err(_) => tracing::error!("Stats write lock timeout during a teardown"),
        }
    }

    /// Does the manager still HOLD a tunnel object (I2 NO ORPHANS)?
    ///
    /// Named for what it actually reads. It answers "is there a tunnel value
    /// that has not been disposed of", which is the question `disconnect()`
    /// needs — an orphan is unreachable by any user action if the decision is
    /// left to `ConnectionState`, whose `is_tunnel_active()` is `matches!(self,
    /// Connected)` and so is false in exactly the states where an orphan can
    /// exist.
    ///
    /// It is NOT the I3 machine-state predicate, and must not be used as one.
    /// I3 asks whether the DNS guard and the installed routes are in force, and
    /// this `Option` is emptied by `connect()` itself — deliberately, into
    /// `displaced` — for the whole create + handshake window, during which the
    /// machine state is very much still in force under a generation the manager holds.
    /// The predicate for that is `win_machine_state::is_owner`, which reads the
    /// ownership token rather than a container, and every DNS, route and
    /// firewall mutation in this codebase is already gated on it.
    ///
    /// A busy lock answers `true`: absence has to be positively established,
    /// and the `take()` that follows finds out for certain.
    pub async fn holds_tunnel(&self) -> bool {
        match timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            Ok(guard) => guard.is_some(),
            Err(_) => {
                tracing::warn!("Tunnel read lock timeout in holds_tunnel — assuming one exists");
                true
            }
        }
    }

    /// What the tunnel held is: a session's, or one whose connect has not
    /// committed it. A busy lock answers as [`holds_tunnel`](Self::holds_tunnel)
    /// does: there is one.
    pub async fn held_tunnel(&self) -> HeldTunnel {
        let tunnel = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await;
        if matches!(&tunnel, Ok(held) if held.is_none()) {
            return HeldTunnel::None;
        }
        match *self.uncommitted.lock() {
            None => HeldTunnel::Session,
            Some(over_session) => HeldTunnel::Uncommitted { over_session },
        }
    }

    /// The relay of the tunnel held: what the kill switch's block has to let
    /// out for that tunnel to go on. `None` with no tunnel. A busy lock reads
    /// as "there is one", as in [`holds_tunnel`](Self::holds_tunnel).
    pub(crate) async fn held_relay(&self) -> Option<PermittedRelay> {
        let tunnel = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await;
        match &tunnel {
            Ok(guard) if guard.is_none() => None,
            _ => *self.relay.lock(),
        }
    }

    /// The tunnel held is the session from here on. Called by the connect that
    /// brought it up, under the commit lock and while its epoch is current:
    /// then the tunnel held is its own.
    pub fn commit_tunnel(&self) {
        *self.uncommitted.lock() = None;
    }

    /// The name servers of the live tunnel; none without a tunnel, or while it
    /// is busy.
    pub async fn name_servers(&self) -> Vec<String> {
        match timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            Ok(guard) => guard
                .as_ref()
                .map_or_else(Vec::new, |tunnel| tunnel.name_servers().to_vec()),
            Err(_) => Vec::new(),
        }
    }

    /// Time since the live tunnel's last completed WireGuard handshake
    /// (W1-002). `None` when there is no tunnel with a WireGuard session.
    pub async fn handshake_age(&self) -> Option<Duration> {
        let guard = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await.ok()?;
        guard.as_ref()?.handshake_age().await
    }

    /// W1-003: move the live tunnel onto a new default route in place (see
    /// `WintunTunnel::roam`). `Err` means the caller should re-dial.
    #[cfg(target_os = "windows")]
    pub async fn roam(
        &self,
        from: crate::vpn::network_events::PhysicalRoute,
        to: crate::vpn::network_events::PhysicalRoute,
    ) -> Result<(), String> {
        let guard = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read())
            .await
            .map_err(|_| "tunnel lock timeout".to_string())?;
        let tunnel = guard.as_ref().ok_or_else(|| "no tunnel".to_string())?;
        tunnel
            .roam((from.gateway, from.interface), (to.gateway, to.interface))
            .await
    }

    /// Interface loss: rebuild the live tunnel's path to the relay on the
    /// default route it is pinned to (see `WintunTunnel::repath`). `Ok(false)`
    /// when there is nothing of ours to rebuild (stealth); `Err` means the
    /// caller should re-dial.
    #[cfg(target_os = "windows")]
    pub(crate) async fn repath(
        &self,
        path: crate::vpn::network_events::PhysicalRoute,
    ) -> Result<bool, String> {
        let guard = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read())
            .await
            .map_err(|_| "tunnel lock timeout".to_string())?;
        let tunnel = guard.as_ref().ok_or_else(|| "no tunnel".to_string())?;
        tunnel.repath((path.gateway, path.interface)).await
    }

    /// The live tunnel's run of sends the OS refused (see
    /// `wireguard_new::SendHealth`). `None` with no tunnel.
    #[cfg(target_os = "windows")]
    pub(crate) async fn send_health(&self) -> Option<super::wireguard_new::SendHealth> {
        let guard = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await.ok()?;
        guard.as_ref()?.send_health().await
    }

    /// Time since the relay last answered an initiation of ours (see
    /// `WireGuardSession::proof_age`). `None` with no tunnel.
    pub async fn proof_age(&self) -> Option<Duration> {
        let guard = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await.ok()?;
        guard.as_ref()?.proof_age().await
    }

    /// The fast dead-path signal: the relay has stopped answering handshakes
    /// while traffic is waiting (see `wireguard_new::peer_unresponsive`).
    #[cfg(target_os = "windows")]
    pub async fn peer_unresponsive(&self) -> bool {
        match timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            Ok(guard) => match guard.as_ref() {
                Some(tunnel) => tunnel.peer_unresponsive().await,
                None => false,
            },
            Err(_) => false,
        }
    }

    /// When the live tunnel's packet path last showed progress, for the stall
    /// rule (`wireguard_new::packet_path_progress`, `StallWatch`). `None` with
    /// no tunnel, or one that has not run yet.
    #[cfg(target_os = "windows")]
    pub async fn packet_path_progress(&self) -> Option<std::time::Instant> {
        match timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            Ok(guard) => match guard.as_ref() {
                Some(tunnel) => tunnel.packet_path_progress().await,
                None => None,
            },
            Err(_) => None,
        }
    }

    /// MR-3225: has the live tunnel's packet path lost its adapter (see
    /// `WireGuardSession::adapter_lost`)? False with no tunnel, or when the
    /// tunnel lock is not free in time: the mark stays, and the next look
    /// reads it.
    #[cfg(target_os = "windows")]
    pub async fn adapter_lost(&self) -> bool {
        match timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            Ok(guard) => match guard.as_ref() {
                Some(tunnel) => tunnel.adapter_lost().await,
                None => false,
            },
            Err(_) => false,
        }
    }

    /// Is a route into the live tunnel gone from the kernel's table
    /// (see the tunnel's `lost_a_route`)? False with no tunnel, or when the
    /// tunnel lock is not free in time: the next look asks again.
    #[cfg(not(target_os = "windows"))]
    pub async fn lost_a_route(&self) -> bool {
        match timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            Ok(guard) => guard.as_ref().is_some_and(PlatformTunnel::lost_a_route),
            Err(_) => false,
        }
    }

    /// Put the live tunnel's missing routes back (see the tunnel's
    /// `put_routes_back`). True if all of them are there now; false with no
    /// tunnel, or when the tunnel lock is not free in time.
    #[cfg(not(target_os = "windows"))]
    pub async fn put_routes_back(&self) -> bool {
        match timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            Ok(guard) => guard.as_ref().is_some_and(PlatformTunnel::put_routes_back),
            Err(_) => false,
        }
    }

    /// Forget unanswered handshakes sent before a resume.
    #[cfg(target_os = "windows")]
    pub async fn restart_response_watch(&self) {
        if let Ok(guard) = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            if let Some(tunnel) = guard.as_ref() {
                tunnel.restart_response_watch().await;
            }
        }
    }

    /// Ask the live tunnel for a fresh handshake now (a no-op while one is
    /// already in flight). Used after resume and when an idle session's
    /// handshake is getting old, so liveness is proven rather than assumed.
    pub async fn force_handshake(&self) {
        if let Ok(guard) = timeout(STATE_LOCK_TIMEOUT, self.tunnel.read()).await {
            if let Some(tunnel) = guard.as_ref() {
                tunnel.force_handshake().await;
            }
        }
    }

    #[cfg(test)]
    pub(crate) async fn set_key_id_for_test(&self, key_id: &str) {
        self.stats.write().await.key_id = Some(key_id.to_owned());
    }

    /// Get the current key_id for API disconnect call
    pub async fn get_key_id(&self) -> Option<String> {
        match timeout(STATE_LOCK_TIMEOUT, self.stats.read()).await {
            Ok(guard) => guard.key_id.clone(),
            Err(_) => {
                tracing::error!("Stats read lock timeout in get_key_id");
                None
            }
        }
    }

    /// The key of the tunnel held right now, or `None` without one. A request
    /// sent now goes out through that tunnel.
    pub async fn held_key_id(&self) -> Option<String> {
        if !self.holds_tunnel().await {
            return None;
        }
        self.get_key_id().await
    }

    /// Refresh the byte counters and the latency from the live tunnel.
    ///
    /// The status choke point runs this on every `get_vpn_status`, every 2 s
    /// stats poll and every status event, so it NEVER waits (WIN-FIX-3 P0): a
    /// connect or a teardown holding the tunnel (a stop takes up to 15 s) or
    /// the stats skips the refresh, and the last counters are served. The
    /// tunnel's own readings are lock-free (`wireguard_new` module docs).
    pub async fn update_stats(&self) {
        let Ok(tunnel_guard) = self.tunnel.try_read() else {
            return;
        };
        let Some(tunnel) = tunnel_guard.as_ref() else {
            return;
        };
        let (sent, received, pkts_sent, pkts_received) = tunnel.get_stats();
        let latency = tunnel.get_latency_ms().await;
        drop(tunnel_guard);
        let Ok(mut stats) = self.stats.try_write() else {
            return;
        };
        stats.bytes_sent = sent;
        stats.bytes_received = received;
        stats.packets_sent = pkts_sent;
        stats.packets_received = pkts_received;
        // P1-dk-fabricated-quality-telemetry: only OVERWRITE the latency when
        // the tunnel actually measured one (the handshake RTT, W1-002), so a
        // session that has not rekeyed yet keeps "unmeasured" rather than 0.
        if let Some(lat) = latency {
            stats.latency_ms = Some(lat);
        }
    }
}

impl Default for VpnManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Every lock the engine has, held as a wedged engine would hold them: a
/// connect stuck in a synchronous step (the operation and commit locks), a
/// teardown stopping the tunnel (its write lock), a state write in progress.
#[cfg(test)]
pub(crate) struct WedgedEngine<'a> {
    _operation: MutexGuard<'a, ()>,
    _commit: MutexGuard<'a, ()>,
    _state: tokio::sync::RwLockWriteGuard<'a, ConnectionState>,
    _tunnel: tokio::sync::RwLockWriteGuard<'a, Option<PlatformTunnel>>,
}

#[cfg(test)]
impl VpnManager {
    pub(crate) async fn wedge_for_test(&self) -> WedgedEngine<'_> {
        WedgedEngine {
            _operation: self.operation_lock.lock().await,
            _commit: self.commit_lock.lock().await,
            _state: self.state.write().await,
            _tunnel: self.tunnel.write().await,
        }
    }

    /// A session that is up, as a connect publishes it: over the Stealth
    /// helper or direct, and without the Stealth Mode it asked for or not.
    pub(crate) async fn connected_for_test(&self, over_stealth: bool, stealth_not_in_plan: bool) {
        let _ = self
            .write_state_with(ConnectionState::Connected, |p| {
                p.over_stealth = over_stealth;
                p.stealth_not_in_plan = stealth_not_in_plan;
            })
            .await;
    }

    /// Put a route on the held tunnel's record, as its start does once the
    /// add succeeded. The record only: no route of this machine is touched.
    #[cfg(target_os = "linux")]
    pub(crate) async fn own_route_for_test(&self, dst: &str, via: Option<&str>, dev: &str) {
        let mut held = self.tunnel.write().await;
        let tunnel = held.as_mut().expect("a tunnel");
        tunnel.own_route_for_test(dst, via, dev);
    }

    /// Hold a tunnel that is this live `session` and nothing else: no device,
    /// no routes, no packet loop.
    #[cfg(target_os = "linux")]
    pub(crate) async fn hold_for_test(
        &self,
        session: super::wireguard_new::WireGuardSession,
    ) -> Arc<RwLock<Option<super::wireguard_new::WireGuardSession>>> {
        let (tunnel, session) = PlatformTunnel::over_for_test(session);
        *self.tunnel.write().await = Some(tunnel);
        session
    }

    /// Hold `tunnel` as a session's.
    #[cfg(target_os = "windows")]
    pub(crate) async fn hold_tunnel_for_test(&self, tunnel: PlatformTunnel) {
        *self.tunnel.write().await = Some(tunnel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::connections::counting::{plain, Server};
    use crate::api::connections::PathClient;
    use std::sync::atomic::AtomicUsize;

    fn not_blocking() -> BlockProbe {
        BlockProbe {
            blocking: false,
            holds_block_while_connected: false,
            permits_tunnel: false,
            held_over: false,
        }
    }

    fn reactive_blocking() -> BlockProbe {
        BlockProbe {
            blocking: true,
            holds_block_while_connected: false,
            permits_tunnel: false,
            held_over: false,
        }
    }

    fn label() -> SessionLabel {
        SessionLabel {
            server_name: "Amsterdam".into(),
            server_id: "ams-1".into(),
            multi_hop: None,
            origin: crate::vpn::relay_retry::SelectionOrigin::User,
            stealth_not_in_plan: false,
        }
    }

    fn config() -> VpnConfig {
        VpnConfig {
            server_id: "ams-1".into(),
            key_id: "k".into(),
            public_key: "q".into(),
            server_public_key: "s".into(),
            preshared_key: None,
            endpoint: "203.0.113.1:51820".into(),
            allowed_ips: vec!["0.0.0.0/0".into()],
            dns: vec!["10.0.0.1".into()],
            custom_dns: false,
            client_ip: "10.0.0.2".into(),
            client_ipv6: None,
            allowed_ips_v6: vec![],
            mtu: 1420,
            persistent_keepalive: 25,
        }
    }

    #[test]
    fn blocking_needs_the_block_and_no_tunnel_carrying_traffic() {
        let lockdown = BlockProbe {
            blocking: true,
            holds_block_while_connected: true,
            permits_tunnel: true,
            held_over: false,
        };
        // A healthy lockdown session carries its traffic through the permit.
        assert!(!kill_switch_blocking(
            lockdown,
            &ConnectionState::Connected,
            true
        ));
        // A switch whose old tunnel is still up under lockdown: still carrying.
        assert!(!kill_switch_blocking(
            lockdown,
            &ConnectionState::Switching,
            true
        ));
        // Reactive switch after the teardown: nothing carries traffic.
        assert!(kill_switch_blocking(
            reactive_blocking(),
            &ConnectionState::Switching,
            false
        ));
        // In a switch the block that is up decides, not the mode in force: that
        // one is already the mode of the session to come.
        for (holds_block_while_connected, permits_tunnel) in [(false, true), (true, false)] {
            let moving = BlockProbe {
                holds_block_while_connected,
                permits_tunnel,
                ..lockdown
            };
            for (tunnel_present, blocked) in [(true, !permits_tunnel), (false, true)] {
                assert_eq!(
                    kill_switch_blocking(moving, &ConnectionState::Switching, tunnel_present),
                    blocked,
                    "{moving:?}, tunnel {tunnel_present}"
                );
            }
        }
        for state in [
            ConnectionState::Reconnecting {
                attempt: 1,
                last_error: None,
            },
            ConnectionState::Error(IpcError::unknown("x")),
            ConnectionState::Disconnected,
            ConnectionState::Connecting,
        ] {
            assert!(kill_switch_blocking(lockdown, &state, false), "{state:?}");
            assert!(
                !kill_switch_blocking(not_blocking(), &state, false),
                "{state:?}"
            );
        }
    }

    #[tokio::test]
    async fn every_visible_change_bumps_seq_once_and_nothing_else_does() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let mut rx = mgr.subscribe_status();
        assert_eq!(mgr.published().seq, 0);

        mgr.set_state(ConnectionState::Connecting).await.unwrap();
        assert_eq!(mgr.published().seq, 1);
        assert!(rx.has_changed().unwrap());
        rx.borrow_and_update();

        // Same state again: nothing visible changed, no event.
        mgr.set_state(ConnectionState::Connecting).await.unwrap();
        assert_eq!(mgr.published().seq, 1);
        assert!(!rx.has_changed().unwrap());

        // A phase change while connecting is visible.
        mgr.set_phase(ConnectPhase::Authenticating);
        assert_eq!(mgr.published().seq, 2);
        assert_eq!(mgr.published().phase, Some(ConnectPhase::Authenticating));

        // Stats-only refreshes never emit.
        mgr.update_stats().await;
        mgr.refresh_status();
        assert_eq!(mgr.published().seq, 2);
    }

    #[tokio::test]
    async fn the_phase_and_budget_do_not_outlive_their_state() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        mgr.set_reconnecting(2, None, Some(10)).await;
        mgr.set_phase(ConnectPhase::Handshaking);
        let p = mgr.published();
        assert_eq!(p.reconnect_max, Some(10));
        assert_eq!(p.phase, Some(ConnectPhase::Handshaking));

        mgr.set_state(ConnectionState::Error(IpcError::unknown("x")))
            .await
            .unwrap();
        let p = mgr.published();
        assert_eq!(p.reconnect_max, None);
        assert_eq!(p.phase, None);
        // A phase set outside a build is ignored.
        mgr.set_phase(ConnectPhase::Authenticating);
        assert_eq!(mgr.published().phase, None);
    }

    #[tokio::test]
    async fn the_error_travels_with_the_state() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let err = IpcError::new(IpcErrorCode::Revoked, "Connection has been revoked.");
        mgr.set_state(ConnectionState::Error(err.clone()))
            .await
            .unwrap();
        assert_eq!(mgr.published().state, ConnectionState::Error(err));
    }

    #[tokio::test]
    async fn blocking_changes_publish_without_a_state_change() {
        use std::sync::atomic::AtomicBool;
        static BLOCKING: AtomicBool = AtomicBool::new(false);
        fn probe() -> BlockProbe {
            BlockProbe {
                blocking: BLOCKING.load(AtomicOrdering::SeqCst),
                holds_block_while_connected: false,
                permits_tunnel: false,
                held_over: false,
            }
        }
        let mgr = VpnManager::with_block_probe(probe);
        mgr.set_state(ConnectionState::Error(IpcError::unknown("x")))
            .await
            .unwrap();
        let seq = mgr.published().seq;
        assert!(!mgr.published().kill_switch_blocking);

        BLOCKING.store(true, AtomicOrdering::SeqCst);
        mgr.refresh_status();
        assert!(mgr.published().kill_switch_blocking);
        assert_eq!(mgr.published().seq, seq + 1);
    }

    /// Always-on is switched off ("Off from your next connection"),
    /// then another server is chosen. The saved mode comes into force before
    /// the server is asked, and until it has answered the block of the old
    /// tunnel stays up and lets that tunnel through. The status said "all
    /// traffic blocked" for the whole wait, over a connection that worked.
    #[tokio::test]
    async fn a_server_change_reads_as_blocked_once_the_block_drops_the_tunnel() {
        use std::sync::atomic::AtomicBool;
        static ALWAYS_ON: AtomicBool = AtomicBool::new(true);
        static PERMITS_TUNNEL: AtomicBool = AtomicBool::new(true);
        let mgr = VpnManager::with_block_probe(|| BlockProbe {
            blocking: true,
            holds_block_while_connected: ALWAYS_ON.load(AtomicOrdering::SeqCst),
            permits_tunnel: PERMITS_TUNNEL.load(AtomicOrdering::SeqCst),
            held_over: false,
        });
        mgr.set_tunnel_present(true);
        mgr.set_state(ConnectionState::Connected).await.unwrap();
        ALWAYS_ON.store(false, AtomicOrdering::SeqCst);
        mgr.set_state(ConnectionState::Switching).await.unwrap();
        assert!(
            !mgr.published().kill_switch_blocking,
            "the old tunnel still carries everything"
        );

        // The block is rebuilt for the new relay, without the permit.
        PERMITS_TUNNEL.store(false, AtomicOrdering::SeqCst);
        mgr.refresh_status();
        assert!(mgr.published().kill_switch_blocking);
    }

    /// The wiring of that answer on Windows, which no other system builds:
    /// the engine notes with every set it has committed whether the set lets
    /// the tunnel through, and the probe reads that note, not the mode.
    #[test]
    fn the_probe_asks_the_installed_filters_about_the_tunnel() {
        let body = |source: &str, signature: &str, end: &str| {
            let source = source.replace('\r', "");
            let body = &source[source.find(signature).expect(signature)..];
            body[..body.find(end).expect("its end")].to_string()
        };
        let probe = body(
            include_str!("manager.rs"),
            "fn platform_block_probe() -> BlockProbe {",
            "\n}\n",
        );
        assert!(
            probe.contains("permits_tunnel: crate::commands::killswitch::block_permits_tunnel(),")
        );
        let killswitch = include_str!("../commands/killswitch.rs");
        let asks = body(
            killswitch,
            "pub fn block_permits_tunnel() -> bool {",
            "\n}\n",
        );
        let windows = &asks[..asks.find("#[cfg(not(").expect("the others")];
        assert!(windows.contains("wfp::permits_tunnel()"), "{windows}");

        let wfp = include_str!("wfp.rs");
        let answer = body(wfp, "pub fn permits_tunnel() -> bool {", "\n}\n");
        assert!(answer.contains("is_blocking() && TUNNEL_PERMITTED.load(Ordering::SeqCst)"));
        let apply = body(wfp, "fn apply(&mut self, next: Policy)", "\n    }\n");
        let committed = apply.find(")?;").expect("a commit that can fail");
        let noted = apply.find("TUNNEL_PERMITTED.store(next.permits_tunnel(), Ordering::SeqCst);");
        assert!(noted.is_some_and(|noted| committed < noted), "{apply}");
    }

    /// MR-3329: the question about a block a start put back stands for as long
    /// as it blocks, through a connect that is under way and one that failed,
    /// and is over with the tunnel that carries traffic, before its arm has
    /// taken the block over.
    #[tokio::test]
    async fn a_block_put_back_is_asked_about_until_a_tunnel_carries_traffic() {
        let mgr = VpnManager::with_block_probe(|| BlockProbe {
            blocking: true,
            holds_block_while_connected: true,
            permits_tunnel: true,
            held_over: true,
        });
        mgr.refresh_status();
        assert!(mgr.published().kill_switch_held_over);
        for (state, asks) in [
            (ConnectionState::Connecting, true),
            (ConnectionState::Error(IpcError::unknown("x")), true),
            (ConnectionState::Connected, false),
        ] {
            mgr.set_state(state.clone()).await.unwrap();
            assert_eq!(mgr.published().kill_switch_held_over, asks, "{state:?}");
        }
        // A block of a session of this run is no question.
        let mgr = VpnManager::with_block_probe(reactive_blocking);
        mgr.refresh_status();
        assert!(mgr.published().kill_switch_blocking);
        assert!(!mgr.published().kill_switch_held_over);
    }

    /// MR-2070: a failed connect that keeps its tunnel because the kill
    /// switch could not block (`session::fail_connect`) reads as blocked, so
    /// the UI offers Disconnect as its main action and says all traffic is
    /// blocked. It used to read as a plain `error` — "nothing held, nothing
    /// blocked", with Connect — over a machine its tunnel held offline.
    #[tokio::test]
    async fn a_tunnel_kept_in_place_of_the_block_reads_as_blocked() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let kept = || IpcError::new(IpcErrorCode::KillswitchFailed, "kept");
        mgr.set_tunnel_present(true);

        // A teardown ending in `Error` publishes it while its tunnel is still
        // held: never "blocked" on the way.
        mgr.set_state(ConnectionState::Error(kept())).await.unwrap();
        assert!(!mgr.published().kill_switch_blocking);

        mgr.keep_tunnel_in_error(kept()).await;
        let p = mgr.published();
        assert_eq!(p.state, ConnectionState::Error(kept()));
        assert!(p.tunnel_kept && p.kill_switch_blocking);
        // It outlasts a re-derive (the kill switch's observer).
        mgr.refresh_status();
        assert!(mgr.published().kill_switch_blocking);

        // A connect from here (or a Disconnect's `Disconnecting`) leaves it.
        mgr.set_state(ConnectionState::Connecting).await.unwrap();
        assert!(!mgr.published().tunnel_kept);
        assert!(!mgr.published().kill_switch_blocking);
        mgr.set_state(ConnectionState::Error(kept())).await.unwrap();
        assert!(
            !mgr.published().kill_switch_blocking,
            "a later error is not kept"
        );

        // And so does the tunnel going.
        mgr.keep_tunnel_in_error(kept()).await;
        assert!(mgr.published().kill_switch_blocking);
        mgr.set_tunnel_present(false);
        mgr.refresh_status();
        assert!(!mgr.published().tunnel_kept);
        assert!(!mgr.published().kill_switch_blocking);

        // With no tunnel held, there is nothing kept.
        mgr.keep_tunnel_in_error(kept()).await;
        assert!(!mgr.published().kill_switch_blocking);
    }

    /// What the window is told now: the state, whether the kill switch blocks,
    /// whether its block is on its way out or went with the session, and the
    /// give-up.
    async fn told(mgr: &VpnManager) -> serde_json::Value {
        let helper = crate::vpn::xray::XrayManager::new();
        let status = crate::commands::vpn::build_vpn_status(mgr, &helper).await;
        let wire = serde_json::to_value(status).unwrap();
        let fields = [
            "state",
            "killSwitchBlocking",
            "killSwitchEnding",
            "killSwitchLifted",
            "gaveUp",
        ];
        fields.iter().map(|field| wire[*field].clone()).collect()
    }

    /// MR-3622: a session that ends for good takes its block with it. The
    /// `Error` is published before a held tunnel stops and before the lift, and
    /// the lift changes no state. So until the block is off, the window is told
    /// that it is up and on its way out, and that it is gone only then, once.
    #[tokio::test(start_paused = true)]
    async fn a_block_that_goes_with_the_session_is_told_as_gone_once_it_is() {
        static BLOCKING: AtomicBool = AtomicBool::new(true);
        for (code, gave_up) in [
            (IpcErrorCode::QuotaExceeded, None),
            (IpcErrorCode::Evicted, None),
            (IpcErrorCode::Revoked, None),
            (IpcErrorCode::AccountRestricted, None),
            (IpcErrorCode::ServerUnavailable, None),
            (
                IpcErrorCode::ServerUnreachable,
                Some(GaveUp { attempts: 10 }),
            ),
        ] {
            for tunnel_held in [true, false] {
                let case = format!("{code:?}, tunnel held: {tunnel_held}");
                BLOCKING.store(true, AtomicOrdering::SeqCst);
                let mgr = VpnManager::with_block_probe(|| BlockProbe {
                    blocking: BLOCKING.load(AtomicOrdering::SeqCst),
                    holds_block_while_connected: true,
                    ..not_blocking()
                });
                // A tunnel slot that is in use counts as held, and the stop
                // waits for it.
                let in_use = if tunnel_held {
                    mgr.set_state(ConnectionState::Connected).await.unwrap();
                    Some(mgr.tunnel.write().await)
                } else {
                    mgr.set_reconnecting(10, None, Some(10)).await;
                    None
                };

                let goes = mgr.block_goes_with_the_session();
                let ending = tokio::spawn({
                    let (mgr, error) = (mgr.clone(), IpcError::new(code, "x"));
                    async move { mgr.end_in_error(error, gave_up).await }
                });
                tokio::time::sleep(STATE_LOCK_TIMEOUT + Duration::from_secs(1)).await;
                assert_eq!(ending.is_finished(), !tunnel_held, "{case}");
                let going = serde_json::json!(["error", true, true, false, gave_up]);
                assert_eq!(told(&mgr).await, going, "{case}");

                drop(in_use);
                ending.await.unwrap();
                assert_eq!(told(&mgr).await, going, "{case}: the tunnel is down");
                BLOCKING.store(false, AtomicOrdering::SeqCst);
                mgr.refresh_status();
                let gone = serde_json::json!(["error", false, false, true, gave_up]);
                assert_eq!(told(&mgr).await, gone, "{case}: the block is off");
                let seq = mgr.published().seq;
                drop(goes);
                assert_eq!(told(&mgr).await, gone, "{case}");
                assert_eq!(mgr.published().seq, seq, "{case}: told once");
            }
        }
    }

    /// A lift that failed, or a loop that was stopped before it: the block is
    /// still in force, and the window is told. Also when a later lift takes it
    /// off after all (Linux tries again by itself).
    #[tokio::test]
    async fn a_block_that_stayed_after_all_is_told_again() {
        static BLOCKING: AtomicBool = AtomicBool::new(true);
        let mgr = VpnManager::with_block_probe(|| BlockProbe {
            blocking: BLOCKING.load(AtomicOrdering::SeqCst),
            ..not_blocking()
        });
        mgr.set_reconnecting(1, None, None).await;
        let goes = mgr.block_goes_with_the_session();
        mgr.refresh_status();
        assert_eq!(
            told(&mgr).await,
            serde_json::json!(["reconnecting", true, false, false, null]),
            "nothing has ended yet"
        );
        let evicted = IpcError::new(IpcErrorCode::Evicted, "x");
        mgr.end_in_error(evicted, None).await;
        assert_eq!(
            told(&mgr).await,
            serde_json::json!(["error", true, true, false, null])
        );

        drop(goes);
        assert_eq!(
            told(&mgr).await,
            serde_json::json!(["error", true, false, false, null])
        );
        BLOCKING.store(false, AtomicOrdering::SeqCst);
        mgr.refresh_status();
        assert_eq!(
            told(&mgr).await,
            serde_json::json!(["error", false, false, true, null])
        );
    }

    /// Only a block that was in force and went is told as gone, and only for as
    /// long as the error that ended the session stands.
    #[tokio::test]
    async fn a_block_is_not_told_as_gone_for_any_other_error() {
        static BLOCKING: AtomicBool = AtomicBool::new(false);
        let block = |up| BLOCKING.store(up, AtomicOrdering::SeqCst);
        let mgr = VpnManager::with_block_probe(|| BlockProbe {
            blocking: BLOCKING.load(AtomicOrdering::SeqCst),
            ..not_blocking()
        });
        let left = || IpcError::new(IpcErrorCode::ServerUnavailable, "x");
        let plain = serde_json::json!(["error", false, false, false, null]);

        // The kill switch is off: there was none.
        let goes = mgr.block_goes_with_the_session();
        mgr.end_in_error(left(), None).await;
        drop(goes);
        assert_eq!(told(&mgr).await, plain);

        // The always-on kill switch keeps its block: told from the first
        // `Error` on. The user's own OFF then is no news.
        block(true);
        mgr.set_reconnecting(1, None, None).await;
        mgr.end_in_error(left(), None).await;
        let held = serde_json::json!(["error", true, false, false, null]);
        assert_eq!(told(&mgr).await, held);
        block(false);
        mgr.refresh_status();
        assert_eq!(told(&mgr).await, plain);

        // One that went, and then the next error: of a connect that fails for
        // the same reason, or one that comes straight after it.
        let gone = serde_json::json!(["error", false, false, true, null]);
        let revoked = IpcError::new(IpcErrorCode::Revoked, "x");
        for (connects, next) in [(true, left()), (false, revoked)] {
            block(true);
            mgr.set_reconnecting(1, None, None).await;
            let goes = mgr.block_goes_with_the_session();
            mgr.end_in_error(left(), None).await;
            block(false);
            drop(goes);
            assert_eq!(told(&mgr).await, gone);
            if connects {
                mgr.set_state(ConnectionState::Connecting).await.unwrap();
            }
            mgr.set_state(ConnectionState::Error(next)).await.unwrap();
            assert_eq!(told(&mgr).await, plain, "a connect: {connects}");
        }
    }

    /// REVIEW-WIN-013: the module docs promise a Disconnect during a stuck
    /// build lands within the operation-lock timeout (plus the 3 s notify).
    /// The promise and the constant must not drift apart.
    #[test]
    fn the_documented_cancel_bound_is_the_operation_lock_timeout() {
        // The module docs only: the rest of the file holds this test's own
        // strings, which would match themselves.
        let source = include_str!("manager.rs").replace("\r\n", "\n");
        let docs = &source[..source.find("\nuse ").expect("the first use")];
        assert_eq!(OPERATION_LOCK_TIMEOUT, Duration::from_secs(30));
        assert!(docs.contains("`OPERATION_LOCK_TIMEOUT` (30 s)"));
        assert!(docs.contains("no case later than\n//! about 35 s."));
    }

    /// LEAK-2 / MR-782: on every platform the IPv6 block goes up and is HELD
    /// before the displaced tunnel's stop(), and the hold ends after it. On
    /// macOS and Linux the old stop() used to lift the leak block, and the
    /// manager re-engaged it only once the teardown was over: routable IPv6
    /// left the physical NIC in between. The behaviour is proven by
    /// `tunnel_linux`'s netns switch tests and `pf_policy`'s switch tests;
    /// this pins the manager's half of it.
    ///
    /// The hold is released BEFORE the new tunnel's start() and before the
    /// first failure lift, in every outcome: a failed or cancelled switch
    /// unwinds that start (macOS lifts the block there) and then lifts the
    /// block itself (`lift_ipv6_block_after_failed_connect`), and a lift the
    /// hold still covered would leave IPv6 blocked with no session to lift
    /// it.
    #[test]
    fn a_switch_holds_the_ipv6_block_across_the_old_tunnels_stop() {
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let stop = body
            .find("timeout(Duration::from_secs(10), tunnel.stop())")
            .expect("the displaced tunnel's stop()");
        let new_start = body
            .find(".start(private_key)")
            .expect("the new tunnel's start()");
        let first_lift = body
            .find("self.lift_ipv6_block_after_failed_connect()")
            .expect("a failed connect's lift");
        for (platform, hold, release) in [
            (
                "Windows",
                "crate::vpn::wfp::hold_ipv6_block(true);",
                "crate::vpn::wfp::hold_ipv6_block(false);",
            ),
            (
                "Linux",
                "crate::vpn::tunnel_linux::hold_ipv6_leak_block()",
                "drop(ipv6_hold);",
            ),
            (
                "macOS",
                "crate::commands::killswitch::hold_ipv6_block().await",
                "drop(ipv6_hold);",
            ),
        ] {
            let held = body
                .find(hold)
                .unwrap_or_else(|| panic!("{platform}: no hold before the teardown"));
            let released = body
                .rfind(release)
                .unwrap_or_else(|| panic!("{platform}: the hold is never released"));
            assert!(
                held < stop && stop < released,
                "{platform}: the hold must cover the old tunnel's stop()"
            );
            assert!(
                released < new_start && released < first_lift,
                "{platform}: the hold must be released before the new tunnel's start() and the \
                 first failure lift"
            );
        }

        // Review N1: a hold whose own install failed falls back to the old
        // re-engage — the block installed again after the teardown, before
        // the new tunnel's start(). Without it, IPv6 stayed open from the
        // teardown to that start.
        for (platform, reengage) in [
            (
                "Linux",
                "crate::vpn::tunnel_linux::install_ipv6_leak_block()",
            ),
            (
                "macOS",
                "crate::commands::killswitch::ipv6_block_activate().await",
            ),
        ] {
            let at = body
                .find(reengage)
                .unwrap_or_else(|| panic!("{platform}: no re-engage after a failed hold"));
            let failed = body[..at]
                .rfind("if ipv6_hold_failed {")
                .unwrap_or_else(|| panic!("{platform}: the re-engage is not the fallback"));
            assert!(
                stop < failed && at < new_start,
                "{platform}: the fallback re-engage must follow the teardown and precede the new \
                 tunnel's start()"
            );
        }
    }

    /// MR-2135: on Linux the switch holds DNS from BEFORE the old tunnel's
    /// stop() (which puts the physical resolvers back) until the new
    /// tunnel's build is over (its start() configures its own), unlike the
    /// IPv6 hold, which ends before that start. Dropped before the first
    /// failure arm, so a failed or cancelled switch never leaves it up;
    /// `tunnel_linux`'s netns switch tests pin the behaviour.
    #[test]
    fn a_linux_switch_holds_dns_from_before_the_old_stop_until_the_build_is_over() {
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("connect() has no {needle}"))
        };
        let held = at("crate::vpn::tunnel_linux::hold_dns(&exempt)");
        let stop = at("timeout(Duration::from_secs(10), tunnel.stop())");
        let new_start = at(".start(private_key)");
        let released = at("drop(dns_hold);");
        let first_arm = at("match tunnel_result {");
        assert!(
            held < stop,
            "the hold must be up before the old tunnel's stop()"
        );
        assert!(
            new_start < released && released < first_arm,
            "the hold must last through the new start() and end before the outcome is handled"
        );
        assert_eq!(
            body.matches("drop(dns_hold);").count(),
            1,
            "one explicit release; every early return drops the Option"
        );
    }

    /// MR-2135, macOS: the same span, with the hold taken after the IPv6
    /// hold (it is carried by the leak block that hold keeps in force) and
    /// lifted by an AWAITED release, done before the outcome is handled and
    /// so before anything is reported Connected. `pf_policy`'s tests pin the
    /// ruleset side.
    #[test]
    fn a_macos_switch_holds_dns_from_before_the_old_stop_until_the_build_is_over() {
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("connect() has no {needle}"))
        };
        let ipv6_held = at("crate::commands::killswitch::hold_ipv6_block().await");
        let held = at("crate::commands::killswitch::hold_dns(exempt).await");
        let stop = at("timeout(Duration::from_secs(10), tunnel.stop())");
        let new_start = at(".start(private_key)");
        let released = at("hold.release().await");
        let first_arm = at("match tunnel_result {");
        let connected = at("ConnectionState::Connected,");
        assert!(ipv6_held < held, "the leak block must be held first");
        assert!(
            held < stop,
            "the hold must be up before the old tunnel's stop()"
        );
        assert!(
            new_start < released && released < first_arm && released < connected,
            "the hold must last through the new start() and be lifted before the outcome is handled"
        );
        assert_eq!(body.matches(".release().await").count(), 1);
    }

    /// MR-2255: the hold both platforms take is asked to hold the rest of
    /// IPv4 too, with the permits the kill switch's block-all has, and that
    /// before either platform's hold goes up.
    #[test]
    fn a_unix_switch_holds_ipv4_with_its_dns() {
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("connect() has no {needle}"))
        };
        let exempt = at("let exempt = crate::vpn::dns_hold::dns_hold_exempt(");
        let ipv4 = at(".with_ipv4_hold(");
        let permits = at("crate::api::doh_resolver::control_plane().0");
        let linux = at("crate::vpn::tunnel_linux::hold_dns(&exempt)");
        let macos = at("crate::commands::killswitch::hold_dns(exempt).await");
        assert!(
            exempt < ipv4 && ipv4 < permits,
            "the exempt is built with its IPv4 half"
        );
        assert!(
            permits < linux && permits < macos,
            "before either hold goes up"
        );
        assert_eq!(body.matches(".with_ipv4_hold(").count(), 1);
    }

    /// MR-2255, review of #445 (HIGH): the hold's relay is the relay the
    /// session reaches, never `config.endpoint`, which in Stealth is the
    /// local Xray proxy (127.0.0.1). Both callers pass the prepared
    /// session's `relay_endpoint`: the upstream for Stealth. The netns test
    /// `a_stealth_switch_reaches_its_upstream_relay_through_the_hold` runs
    /// the switch.
    #[test]
    fn the_switch_hold_names_the_relay_the_session_reaches_not_the_stealth_proxy() {
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let built = &body[body
            .find("let exempt = crate::vpn::dns_hold::dns_hold_exempt(")
            .expect("the exempt")..];
        let built = &built[..built.find(".with_ipv4_hold(").expect("its IPv4 half")];
        assert!(built.contains("relay.endpoint,"), "{built}");
        assert!(!built.contains("config.endpoint"), "{built}");
        // And the same relay for the host route. On Linux a netns test runs
        // a whole Stealth session
        // (`a_stealth_session_carries_data_to_a_relay_behind_the_default_route`),
        // on a Mac a root test runs its routes
        // (`a_stealth_session_keeps_its_relay_outside_the_tunnel`), on Windows
        // an administrator's does (`a_session_sets_the_host_route_of_its_relay`).
        // Nothing runs this hand-over or the start() of those two, so their
        // lines are read here.
        assert_eq!(body.matches(".with_relay(relay.endpoint)").count(), 1);
        let (_, made) = body
            .split_once("PlatformTunnel::create(")
            .expect("the tunnel");
        let (made, _) = made.split_once(".with_relay(").expect("its relay");
        assert!(!made.contains("cfg("), "for one system only: {made}");
        let mac = include_str!("tunnel_macos.rs");
        let routed = "self.route_session(&utun_name, endpoint_ip)";
        assert_eq!(mac.matches(routed).count(), 1);
        let windows = include_str!("tunnel.rs");
        let routed = "self.route_session(endpoint_ip).await?;";
        assert_eq!(windows.matches(routed).count(), 1);
        // Nor a name server of the VPN's own, private address or not.
        let typed_in = "if config.custom_dns { &config.dns } else { &[] },";
        assert!(built.contains(typed_in), "{built}");

        for (file, source) in [
            ("session.rs", include_str!("../commands/session.rs")),
            ("auto_reconnect.rs", include_str!("auto_reconnect.rs")),
        ] {
            let source = source.replace('\r', "");
            let call = &source[source
                .find("        vm.connect(\n")
                .or_else(|| source.find("    vm.connect(\n"))
                .unwrap_or_else(|| panic!("{file}: no vm.connect("))..];
            let call = &call[..call.find(".await").expect("the call's end")];
            assert!(
                call.contains("endpoint: &prepared.relay_endpoint,"),
                "{file} must pass the prepared relay endpoint: {call}"
            );
            // And its transport: the block's permit on Windows goes by it.
            assert!(
                call.contains("stealth: prepared.started_stealth,"),
                "{file} must pass the transport the relay is reached over: {call}"
            );
        }
    }

    /// The user is never told that another firewall blocked the connection
    /// while a block of our own was in force: `connect` asks for one before the
    /// build (the hold of a switch too) and after it failed, and its error is
    /// made in one place, which takes that answer.
    #[test]
    fn a_failed_build_says_whether_a_block_of_our_own_was_in_force() {
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let mut from = 0;
        for step in [
            "let our_block = (self.status.probe)().blocking;",
            "#[cfg(any(target_os = \"linux\", target_os = \"macos\"))]",
            "let our_block = our_block || dns_hold.is_some();",
            "let build = timeout(limit, async {",
            "Some(Ok(Err(e))) => {",
            "let our_block = our_block || (self.status.probe)().blocking;",
            "Err(IpcError::from_tunnel_failure_under(&e, our_block))",
        ] {
            from += body[from..].find(step).unwrap_or_else(|| panic!("{step}")) + step.len();
        }
        assert_eq!(body.matches("from_tunnel_failure").count(), 1);
    }

    #[tokio::test]
    async fn a_superseded_epoch_is_cancelled() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let first = mgr.begin_attempt();
        assert!(mgr.is_current(first));
        let second = mgr.begin_attempt();
        assert!(!mgr.is_current(first));
        assert!(mgr.is_current(second));
        // Resolves immediately for a stale epoch.
        tokio::time::timeout(Duration::from_secs(1), mgr.cancelled(first))
            .await
            .expect("a superseded epoch must read as cancelled");

        // And a pending operation is dropped the moment its epoch is cancelled.
        let mgr2 = mgr.clone();
        let pending = tokio::spawn(async move {
            mgr2.run_cancellable(second, std::future::pending::<()>())
                .await
        });
        tokio::task::yield_now().await;
        mgr.cancel_in_flight();
        let out = tokio::time::timeout(Duration::from_secs(1), pending)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(out.unwrap_err().code, IpcErrorCode::Cancelled);
    }

    /// REVIEW-WIN-003: a connect queued on the commit lock AHEAD of a teardown
    /// begins its attempt once the lock frees — after the teardown's first
    /// cancel — so the teardown must cancel again once it holds the lock.
    /// With a single cancel before the wait, the connect's epoch is still
    /// current when the teardown finishes, and its tunnel would come up after
    /// the user's Disconnect.
    #[tokio::test]
    async fn a_connect_queued_ahead_of_a_teardown_is_still_cancelled() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        // A failing switch holds the lock through its teardown (fail_connect).
        let held = mgr.lock_commit().await;

        // Tray Quick Connect queues on the lock, exactly as connect_session
        // takes its epoch.
        let connect = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                let _commit = mgr.lock_commit().await;
                mgr.begin_attempt()
            })
        };
        tokio::task::yield_now().await;

        // Tray Disconnect queues behind it.
        let teardown = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                let _commit = mgr.lock_commit_for_teardown().await;
            })
        };
        tokio::task::yield_now().await;

        drop(held);
        let epoch = connect.await.unwrap();
        teardown.await.unwrap();
        assert!(
            !mgr.is_current(epoch),
            "the connect that queued ahead of the Disconnect survived it"
        );
    }

    /// WIN3-002: the settings revert follows up the rebuild that failed. A
    /// Disconnect pressed in between — the failure's `error` is on screen
    /// while the failing rebuild still holds the commit lock — or a newer
    /// connect wins: the revert begins nothing. With nothing in between it
    /// begins as before.
    #[tokio::test]
    async fn a_revert_never_undoes_a_disconnect_pressed_after_the_failure() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let rebuild = mgr.begin_attempt();

        // fail_connect publishes the error under the lock; the user's
        // Disconnect cancels and queues behind it.
        let failing = mgr.lock_commit().await;
        let teardown = {
            let mgr = mgr.clone();
            tokio::spawn(async move {
                let _commit = mgr.lock_commit_for_teardown().await;
            })
        };
        tokio::task::yield_now().await;
        drop(failing);
        teardown.await.unwrap();

        // The revert's reconnect, queued after the teardown.
        let _commit = mgr.lock_commit().await;
        let epoch = mgr.current_epoch();
        assert_eq!(
            mgr.begin_follow_up(rebuild),
            None,
            "the revert reconnected after the user's Disconnect"
        );
        assert_eq!(
            mgr.current_epoch(),
            epoch,
            "a refused revert moved the epoch"
        );

        // A newer connect (another server) supersedes the same way.
        let rebuild = mgr.begin_attempt();
        let _newer = mgr.begin_attempt();
        assert_eq!(mgr.begin_follow_up(rebuild), None);

        // Nothing in between: the revert begins, and supersedes the rebuild.
        let rebuild = mgr.begin_attempt();
        let revert = mgr.begin_follow_up(rebuild).expect("the revert begins");
        assert!(mgr.is_current(revert) && !mgr.is_current(rebuild));
    }

    /// W1-021: a connect whose epoch was superseded before it could start
    /// touches nothing — no tunnel, no machine state, no state write.
    #[tokio::test]
    async fn a_cancelled_connect_touches_nothing() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let stale = mgr.begin_attempt();
        mgr.cancel_in_flight();
        let seq = mgr.published().seq;
        let err = mgr
            .connect(
                config(),
                WgPrivateKey::generate(),
                label(),
                RelayTarget {
                    endpoint: "203.0.113.1:51820",
                    stealth: false,
                },
                false,
                DialFor::NewSession {
                    epoch: stale,
                    over_session: false,
                    up_by: None,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, IpcErrorCode::Cancelled);
        assert_eq!(mgr.published().seq, seq);
        assert_eq!(mgr.get_state().await, ConnectionState::Disconnected);
        assert!(!mgr.holds_tunnel().await);
    }

    /// A user's connect publishes its tunnel before it commits it. Until then
    /// the manager says so, and whether that tunnel replaced a session. The
    /// reconnect loop's is the session at once.
    #[tokio::test(start_paused = true)]
    async fn a_tunnel_is_a_session_once_its_connect_has_committed_it() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        *mgr.uncommitted.lock() = Some(true);
        assert_eq!(mgr.held_tunnel().await, HeldTunnel::None);
        assert!(!HeldTunnel::None.protects());

        // A busy lock reads as "there is one", as in `holds_tunnel`.
        let busy = mgr.tunnel.write().await;
        for over_session in [false, true] {
            *mgr.uncommitted.lock() = Some(over_session);
            let held = mgr.held_tunnel().await;
            assert_eq!(held, HeldTunnel::Uncommitted { over_session });
            assert_eq!(held.protects(), over_session);
        }
        mgr.commit_tunnel();
        assert_eq!(mgr.held_tunnel().await, HeldTunnel::Session);
        assert!(HeldTunnel::Session.protects());
        drop(busy);

        // Noted with the tunnel, before it is published as `Connected`; and
        // the server of one that was never committed goes when it is replaced.
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let mut from = 0;
        for step in [
            "let uncommitted = self.uncommitted.lock().take();",
            "if uncommitted.is_some() {",
            "self.clear_session_stats().await;",
            "p.server_id = None;",
            "*guard = Some(tunnel);",
            "*self.uncommitted.lock() = match dial {",
            "DialFor::SessionOnRecord { .. } => None,",
            "DialFor::NewSession { over_session, .. } => Some(over_session),",
            "*self.relay.lock() = PermittedRelay::of(relay);",
            ".write_state_with(ConnectionState::Connected,",
        ] {
            from += body[from..]
                .find(step)
                .unwrap_or_else(|| panic!("connect() has no {step} after the step before it"));
        }
    }

    /// The relay of the tunnel held is known for as long as one is held, and
    /// a busy lock reads as "there is one".
    #[tokio::test(start_paused = true)]
    async fn the_relay_of_the_tunnel_held_is_known() {
        let target = |endpoint, stealth| RelayTarget { endpoint, stealth };
        let mgr = VpnManager::with_block_probe(not_blocking);
        let recorded = PermittedRelay::of(target("192.0.2.10:51820", false));
        assert!(recorded.is_some());
        *mgr.relay.lock() = recorded;
        assert_eq!(mgr.held_relay().await, None, "no tunnel is held");
        let busy = mgr.tunnel.write().await;
        assert_eq!(mgr.held_relay().await, recorded);
        drop(busy);

        // As the block permits it: a host name has no permit, and on Windows
        // the port and the transport are part of it.
        for named in ["relay.example.net:443", "[2001:db8::1]:51820"] {
            assert_eq!(PermittedRelay::of(target(named, false)), None, "{named}");
        }
        let other = PermittedRelay::of(target("192.0.2.11:51820", false));
        assert_ne!(other, recorded);
        let stealth = PermittedRelay::of(target("192.0.2.10:51820", true));
        assert_eq!(stealth == recorded, !cfg!(target_os = "windows"));

        // The relay is the record of which server a customer chose.
        assert_eq!(format!("{recorded:?}"), "Some(PermittedRelay(..))");
    }

    /// A step under the commit lock is for the current attempt only: one that
    /// was superseded is `cancelled`, and its step never starts.
    #[tokio::test]
    async fn a_superseded_attempt_runs_no_step() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let ran = AtomicBool::new(false);
        let superseded = mgr.begin_attempt();
        let current = mgr.begin_attempt();
        // More than once: the free lock and the cancellation are both ready,
        // and which one the wait sees first is chance.
        for _ in 0..32 {
            let refused = mgr
                .commit_step(superseded, async {
                    ran.store(true, AtomicOrdering::SeqCst)
                })
                .await;
            assert_eq!(refused.unwrap_err().code, IpcErrorCode::Cancelled);
            assert!(
                !ran.load(AtomicOrdering::SeqCst),
                "the step of an old attempt ran"
            );
        }

        // The control: the current one runs its step and has its answer.
        let done = mgr.commit_step(current, async { 7 }).await;
        assert_eq!(done.unwrap(), 7);
    }

    /// A newer connect begins under the commit lock and stops the reconnect
    /// loop before it gives the lock back. The loop's re-dial may be waiting
    /// for that lock: its wait ends with its attempt, not with the lock.
    #[tokio::test(start_paused = true)]
    async fn the_wait_of_a_step_ends_with_its_attempt() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let epoch = mgr.begin_attempt();
        let newer = mgr.lock_commit().await;
        let ran = Arc::new(AtomicBool::new(false));
        let re_dial = {
            let (mgr, ran) = (mgr.clone(), ran.clone());
            tokio::spawn(async move {
                mgr.commit_step(
                    epoch,
                    async move { ran.store(true, AtomicOrdering::SeqCst) },
                )
                .await
            })
        };
        tokio::task::yield_now().await;
        mgr.begin_attempt();
        let ended = timeout(Duration::from_secs(5), re_dial)
            .await
            .expect("the re-dial waits for a lock that its stop is waiting under")
            .unwrap();
        assert_eq!(ended.unwrap_err().code, IpcErrorCode::Cancelled);
        assert!(!ran.load(AtomicOrdering::SeqCst));
        drop(newer);
    }

    /// Once a step runs, a newer attempt waits for all of it: it is neither
    /// cut short nor joined by what the newer one does under the same lock.
    #[tokio::test(start_paused = true)]
    async fn a_step_holds_the_commit_lock_to_its_end() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let epoch = mgr.begin_attempt();
        let (go, gate) = tokio::sync::oneshot::channel::<()>();
        let step = {
            let mgr = mgr.clone();
            tokio::spawn(async move { mgr.commit_step(epoch, gate).await })
        };
        tokio::task::yield_now().await;
        let early = timeout(Duration::from_secs(1), mgr.lock_commit()).await;
        assert!(early.is_err(), "the commit lock was free during the step");
        drop(early);
        mgr.cancel_in_flight();
        tokio::task::yield_now().await;
        assert!(!step.is_finished(), "a running step was cut short");
        go.send(()).expect("the step still waits for its gate");
        assert!(matches!(step.await.unwrap(), Ok(Ok(()))));
        // And it is given back with the step, for the connect that follows.
        let after = timeout(Duration::from_secs(1), mgr.lock_commit()).await;
        assert!(after.is_ok(), "the step kept the commit lock");
    }

    /// A key on record without a tunnel is not one a request can ride: the
    /// tunnel is gone, and the server is asked the ordinary way.
    #[tokio::test(start_paused = true)]
    async fn the_held_key_is_the_held_tunnels() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        mgr.stats.write().await.key_id = Some("old".into());
        assert_eq!(mgr.held_key_id().await, None);
        // A tunnel slot that is in use counts as held (`holds_tunnel`).
        let _in_use = mgr.tunnel.write().await;
        assert_eq!(mgr.held_key_id().await.as_deref(), Some("old"));
    }

    /// A switch's new tunnel has what is left until its deadline, never more
    /// than any other connect; a connect without one has what it always had.
    #[tokio::test(start_paused = true)]
    async fn a_deadline_shortens_the_build_and_never_extends_it() {
        let now = Instant::now();
        let limit = |up_by| {
            let dial = DialFor::NewSession {
                epoch: 1,
                over_session: true,
                up_by,
            };
            dial.build_limit()
        };
        assert_eq!(limit(None), CONNECT_TIMEOUT);
        let on_record = DialFor::SessionOnRecord { epoch: 1 };
        assert_eq!(on_record.build_limit(), CONNECT_TIMEOUT);
        assert_eq!(
            limit(Some(now + Duration::from_secs(12))),
            Duration::from_secs(12)
        );
        assert_eq!(limit(Some(now + Duration::from_secs(90))), CONNECT_TIMEOUT);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(limit(Some(now)), Duration::ZERO);
        let source = include_str!("manager.rs");
        let code = &source[..source.find("\nmod tests {").expect("the tests")];
        assert!(code.contains("let build = timeout(limit, async {"));
    }

    /// A build that ran out of time on a silent relay fails as the handshake
    /// does when it gives up by itself; any other is the adapter, as before.
    /// `connect` listens to its own build and asks at the end.
    #[test]
    fn a_build_out_of_time_blames_a_silent_relay_and_nothing_else() {
        let limit = Duration::from_secs(14);
        let gave_up = IpcError::from_tunnel_failure(&format!(
            "Failed to start tunnel: Handshake failed after 3 attempts: {}",
            crate::vpn::ERR_HANDSHAKE_NO_RESPONSE
        ));
        assert_eq!(gave_up.code, IpcErrorCode::ServerUnreachable);
        assert!(gave_up.transport.is_some());
        assert_eq!(build_timed_out(limit, true), gave_up);
        let setup = build_timed_out(limit, false);
        assert_eq!(setup.code, IpcErrorCode::AdapterFailed);
        assert_eq!(setup.transport, None);

        let source = include_str!("manager.rs").replace('\r', "");
        let connect = &source[source.find("let build = timeout(limit, async {").unwrap()..];
        let connect = &connect[..connect.find("\n    }\n").unwrap()];
        let mut from = 0;
        for step in [
            "let relay_silent = Arc::new(AtomicBool::new(false));",
            "result = RELAY_SILENT.scope(Arc::clone(&relay_silent), build) => Some(result),",
            "let relay_silent = relay_silent.load(AtomicOrdering::SeqCst);",
            "Err(build_timed_out(limit, relay_silent))",
        ] {
            let at = connect[from..].find(step);
            from += at.unwrap_or_else(|| panic!("`{step}` is missing or too early"));
        }
    }

    /// The UI recognises an auto-reconnect give-up as a `reconnecting` →
    /// `error` transition and words it from `error.code`. Ending a recovery
    /// in `Error` must therefore be ONE visible change, never passing through
    /// `disconnecting` / `disconnected`, and the code must be on it.
    #[tokio::test]
    async fn a_give_up_is_one_transition_from_reconnecting_to_error() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        mgr.set_reconnecting(10, Some(IpcError::unknown("last try")), Some(10))
            .await;
        let before = mgr.published().seq;

        let verdict = IpcError::new(IpcErrorCode::ServerUnreachable, "gave up");
        mgr.disconnect_to(ConnectionState::Error(verdict.clone()))
            .await
            .unwrap();

        let after = mgr.published();
        assert_eq!(after.seq, before + 1, "an intermediate state was published");
        assert_eq!(after.state, ConnectionState::Error(verdict));
        assert_eq!(after.reconnect_max, None);
    }

    /// REVIEW-WIN-009: the give-up is ON the final status, not inferred from a
    /// transition the UI may never see; and it does not outlive the error.
    #[tokio::test]
    async fn a_give_up_is_marked_on_the_error_status_itself() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        mgr.set_reconnecting(10, None, Some(10)).await;
        let verdict = IpcError::new(IpcErrorCode::ServerUnreachable, "gave up");
        mgr.end_in_error(verdict.clone(), Some(GaveUp { attempts: 10 }))
            .await;
        let p = mgr.published();
        assert_eq!(p.state, ConnectionState::Error(verdict));
        assert_eq!(p.gave_up, Some(GaveUp { attempts: 10 }));

        // An error that ends no recovery carries no mark.
        mgr.end_in_error(IpcError::unknown("revoked"), None).await;
        assert_eq!(mgr.published().gave_up, None);

        mgr.end_in_error(IpcError::unknown("again"), Some(GaveUp { attempts: 0 }))
            .await;
        mgr.set_state(ConnectionState::Connecting).await.unwrap();
        assert_eq!(mgr.published().gave_up, None, "the mark outlived the error");
    }

    /// WIN-FIX-3 P0: the stats refresh behind every status read skips a
    /// tunnel that is busy instead of waiting for it. It used to wait up to
    /// 5 s per call for a teardown's tunnel lock (a stop holds it 15 s), on
    /// every status read, stats poll and status event.
    #[tokio::test]
    async fn the_stats_refresh_never_waits_for_a_busy_tunnel() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let _wedged = mgr.wedge_for_test().await;
        tokio::time::timeout(Duration::from_millis(200), mgr.update_stats())
            .await
            .expect("update_stats waited on the engine");
    }

    #[tokio::test]
    async fn disconnecting_clears_the_session_label() {
        let mgr = VpnManager::with_block_probe(not_blocking);
        let _ = mgr
            .write_state_with(ConnectionState::Connected, |p| {
                p.server_id = Some("exit-1".into());
                p.server_origin = Some(crate::vpn::relay_retry::SelectionOrigin::User);
                p.multi_hop = Some(MultiHopStatus {
                    entry_id: "entry-1".into(),
                    entry_name: "Frankfurt".into(),
                    exit_id: "exit-1".into(),
                    exit_name: "Reykjavik".into(),
                });
                p.stealth_not_in_plan = true;
                p.over_stealth = true;
            })
            .await;
        assert_eq!(mgr.published().server_id.as_deref(), Some("exit-1"));
        mgr.disconnect().await.unwrap();
        let p = mgr.published();
        assert_eq!(p.state, ConnectionState::Disconnected);
        assert_eq!(p.server_id, None);
        assert_eq!(
            p.server_origin, None,
            "MR-2569: who chose goes with the server"
        );
        assert_eq!(p.multi_hop, None);
        assert!(!p.stealth_not_in_plan && !p.over_stealth);
    }

    /// MR-3619: without its route a Multi-Hop session that reconnects looked
    /// like one hop, and a click on its server card made it one.
    #[tokio::test]
    async fn a_multi_hop_route_stays_published_while_it_is_dialled_again() {
        let route = MultiHopStatus {
            entry_id: "entry-1".into(),
            entry_name: "Frankfurt".into(),
            exit_id: "exit-1".into(),
            exit_name: "Reykjavik".into(),
        };
        for gives_up in [true, false] {
            let mgr = VpnManager::with_block_probe(not_blocking);
            let _ = mgr
                .write_state_with(ConnectionState::Connected, |p| {
                    p.server_id = Some("exit-1".into());
                    p.multi_hop = Some(route.clone());
                })
                .await;
            mgr.disconnect_to(ConnectionState::Reconnecting {
                attempt: 1,
                last_error: None,
            })
            .await
            .unwrap();
            assert_eq!(mgr.published().multi_hop, Some(route.clone()));
            assert_eq!(mgr.published().server_id, None);
            // Nothing dials it after either of these.
            if gives_up {
                mgr.end_in_error(IpcError::unknown("x"), Some(GaveUp { attempts: 10 }))
                    .await;
            } else {
                mgr.disconnect().await.unwrap();
            }
            assert_eq!(mgr.published().multi_hop, None, "gives up: {gives_up}");
        }
    }

    /// A manager whose disconnect waits on `count` (one cleanup "running"
    /// while it is 1) for at most `bound`, instead of the platform's counter.
    fn with_cleanups(count: &'static AtomicUsize, bound: Duration) -> VpnManager {
        let mut mgr = VpnManager::with_block_probe(not_blocking);
        mgr.emergency_teardowns = crate::vpn::emergency_teardown::InFlight { count, bound };
        mgr
    }

    /// MR-2036: a stop() that timed out dropped its tunnel, whose Drop handed
    /// the cleanup it still owed (routes, DNS) to a thread. The disconnect
    /// used to publish `Disconnected` at once, with that cleanup still taking
    /// the old session's machine state down. It must wait for it first.
    #[tokio::test]
    async fn a_disconnect_ends_only_once_a_handed_off_cleanup_finished() {
        static RUNNING: AtomicUsize = AtomicUsize::new(1);
        let mgr = with_cleanups(&RUNNING, Duration::from_secs(10));
        mgr.set_state(ConnectionState::Connected).await.unwrap();

        let disconnect = tokio::spawn({
            let mgr = mgr.clone();
            async move { mgr.disconnect().await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            mgr.published().state,
            ConnectionState::Disconnecting,
            "Disconnected was published while the dropped tunnel's cleanup still ran"
        );
        assert!(!disconnect.is_finished());

        RUNNING.store(0, AtomicOrdering::SeqCst);
        tokio::time::timeout(Duration::from_secs(5), disconnect)
            .await
            .expect("the disconnect did not end once the cleanup finished")
            .unwrap()
            .unwrap();
        assert_eq!(mgr.published().state, ConnectionState::Disconnected);
    }

    /// MR-2036: and the wait is bounded. A cleanup that never ends costs its
    /// bound, and the disconnect still reaches its end state (STATE-FIX: a
    /// stuck Disconnecting blocks every later operation).
    #[tokio::test]
    async fn a_disconnect_waits_for_a_stuck_cleanup_no_longer_than_its_bound() {
        static STUCK: AtomicUsize = AtomicUsize::new(1);
        let mgr = with_cleanups(&STUCK, Duration::from_millis(200));
        mgr.set_state(ConnectionState::Connected).await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), mgr.disconnect())
            .await
            .expect("the disconnect waited past the cleanup's bound")
            .unwrap();
        assert_eq!(mgr.published().state, ConnectionState::Disconnected);
    }

    /// Requests after a disconnect go out on new connections, and those only
    /// once the tunnel is really gone.
    #[tokio::test]
    async fn requests_after_a_disconnect_use_new_connections() {
        static RUNNING: AtomicUsize = AtomicUsize::new(1);
        static PATH: NetworkPath = NetworkPath::new();
        let mut mgr = with_cleanups(&RUNNING, Duration::from_secs(10));
        mgr.network_path = &PATH;
        mgr.set_state(ConnectionState::Connected).await.unwrap();
        let server = Server::start().await;
        let client = PathClient::on(&PATH, plain);
        server.get(&client, "/").await;

        let disconnect = tokio::spawn({
            let mgr = mgr.clone();
            async move { mgr.disconnect().await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(!disconnect.is_finished());
        server.get(&client, "/").await;
        assert_eq!(server.opened(), 1, "the tunnel was still coming down");

        RUNNING.store(0, AtomicOrdering::SeqCst);
        disconnect.await.unwrap().unwrap();
        server.get(&client, "/").await;
        assert_eq!(server.opened(), 2, "a connection from before was used");
    }

    /// And after a connect. The build here is refused before it touches the
    /// machine, which only Linux does without a machine state to claim first.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn requests_after_a_connect_use_new_connections() {
        static PATH: NetworkPath = NetworkPath::new();
        let mut mgr = VpnManager::with_block_probe(not_blocking);
        mgr.network_path = &PATH;
        let server = Server::start().await;
        let client = PathClient::on(&PATH, plain);
        server.get(&client, "/").await;

        let mut refused = config();
        refused.client_ip = "not an address".into();
        mgr.connect(
            refused,
            WgPrivateKey::generate(),
            label(),
            RelayTarget {
                endpoint: "203.0.113.1:51820",
                stealth: false,
            },
            false,
            DialFor::NewSession {
                epoch: mgr.begin_attempt(),
                over_session: false,
                up_by: None,
            },
        )
        .await
        .unwrap_err();
        server.get(&client, "/").await;
        assert_eq!(server.opened(), 2, "a connection from before was used");
    }

    /// A connect starts the clients over once the new tunnel is up and before
    /// `Connected` is published, whose watchers send at once. Every tunnel
    /// that is stopped starts them over too, before anything is returned.
    #[test]
    fn a_connect_starts_the_clients_over_before_it_says_connected() {
        const CHANGED: &str = "self.network_path.changed();";
        let source = include_str!("manager.rs").replace('\r', "");
        let start = source.find("    pub async fn connect(").expect("connect()");
        let body = &source[start..];
        let body = &body[..body.find("\n    }\n").expect("its end")];
        let at = |needle: &str| {
            body.find(needle)
                .unwrap_or_else(|| panic!("connect() has no {needle}"))
        };
        let released = at("hold.release().await");
        assert!(at(".start(private_key)") < released);
        let changed = released + body[released..].find(CHANGED).expect("the call");
        assert!(changed < at("match tunnel_result {"));
        assert!(changed < at("ConnectionState::Connected,"));
        assert!(std::ptr::eq(VpnManager::new().network_path, &NETWORK_PATH));

        let code = &source[..source.find("\nmod tests {").expect("the tests")];
        let stops: Vec<&str> = code.split(", tunnel.stop())").skip(1).collect();
        let unbounded = code.split("= tunnel.stop().await;").skip(1);
        assert_eq!(stops.len(), 3);
        for after in stops.into_iter().chain(unbounded) {
            let changed = after.find(CHANGED).expect("the call after a stop");
            let returned = after.find("return ").unwrap_or(after.len());
            assert!(changed < returned, "{}", &after[..returned]);
        }
    }
}
