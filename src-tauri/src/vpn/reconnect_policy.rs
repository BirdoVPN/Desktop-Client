//! Auto-reconnect decisions as a pure state machine (W1-029).
//!
//! The health loop used to interleave every decision with its side effects in
//! one 800-line `select!`, and the defects that mattered most were transition
//! bugs no test could reach: a dead tunnel consulted a connectivity probe that
//! was routed INTO that dead tunnel before tearing it down, and cycled
//! Reconnecting ⇄ Disconnected forever (W1-001). This module owns the
//! decisions; `auto_reconnect.rs` gathers the observations and executes the
//! actions. Nothing here does I/O, so every transition is unit-tested below.
//!
//! The rules, in priority order:
//!   1. The 426 floor stops recovery. A live tunnel is left alone (the floor
//!      blocks the control plane, not the data plane).
//!   2. A tunnel that is gone dead is torn down BEFORE anything else is
//!      consulted — its routes are what made the old probe lie. Only behind
//!      the kill switch's block: one the block cannot cover is held, and the
//!      teardown tried again, each try spending budget (MR-2071).
//!   3. A hard refusal (session expired, revoked, device limit, plan, 426,
//!      elevation) gives up at once; no retry can change the answer.
//!   4. The circuit breaker (iOS `TunnelCircuitBreaker` parity): a session that
//!      keeps dying after reconnecting stops being re-dialled.
//!   5. With no route off the machine, wait without spending budget — for at
//!      most `OFFLINE_PAUSE_CAP`, so a wrong signal cannot hold anyone forever.
//!   6. Otherwise dial with exponential backoff until the budget is spent —
//!      never sooner than a retryable refusal's own `retryAfterSeconds`.

use std::collections::VecDeque;
use std::time::{Duration, Instant, SystemTime};

use crate::api::types::HeartbeatResponse;
use crate::commands::ipc_error::{IpcError, IpcErrorCode};

/// Liveness is not judged until the session has been up this long, so the
/// first rekey has time to happen on a slow network (iOS/Android parity).
pub const LIVENESS_GRACE: Duration = Duration::from_secs(60);

/// A handshake older than this means the peer is unreachable, not idle:
/// WireGuard rekeys well inside two minutes on any session that carries
/// traffic. Same threshold as iOS `maxHandshakeAge` and Android TunnelMonitor.
pub const MAX_HANDSHAKE_AGE: Duration = Duration::from_secs(180);

/// Past this age an IDLE session is asked for a handshake, so the 180 s rule
/// never fires on a healthy peer that simply had nothing to send (persistent
/// keepalive can be off). 30 s leaves six handshake retransmits of headroom.
pub const HANDSHAKE_NUDGE_AGE: Duration = Duration::from_secs(150);

/// After a resume, a handshake must complete within this window or the path
/// is treated as broken and re-dialled at once, instead of after the 30-60 s
/// the old watchdog needed (W1-003).
pub const PATH_VERIFY_WINDOW: Duration = Duration::from_secs(10);

/// Longest wait for a route off the machine before dialling anyway.
pub const OFFLINE_PAUSE_CAP: Duration = Duration::from_secs(120);

/// Drops older than this do not count toward the breaker (iOS `failureWindow`),
/// so a node that dies once an hour never accumulates its way to a trip.
pub const BREAKER_WINDOW: Duration = Duration::from_secs(10 * 60);

/// Died-after-handshake drops inside the window before the breaker trips (iOS
/// `redialBudget(.diedAfterHandshake)`).
pub const BREAKER_DROPS: usize = 4;

/// Packet-path stalls inside [`BREAKER_WINDOW`] from which a stall is no
/// longer a one-off (WIN3-007): from the third on, it waits out the backoff
/// and counts toward the breaker like any other drop.
pub const RECURRING_STALLS: usize = 3;

/// Lost routes inside [`BREAKER_WINDOW`] that end the session: what
/// took a route from three tunnels takes it from the next one too. On Linux
/// and macOS the end of a session also lifts the kill switch's block
/// (`killswitch::holds_after_give_up`), so there it comes with the sixth and
/// no earlier. Three is for them too once that end keeps the block.
pub const LOST_ROUTES: usize = if cfg!(target_os = "windows") { 3 } else { 6 };

/// What the OS says about getting off this machine. Read from the routing
/// table, never from a probe: see `network_events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Connectivity {
    Online,
    Offline,
    /// This platform has no signal (macOS today): behave as online and let the
    /// WireGuard handshake be the reachability test.
    Unknown,
}

/// Why a live session was declared dead.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DropCause {
    /// No handshake for `MAX_HANDSHAKE_AGE` (W1-002).
    HandshakeStale,
    /// The stealth transport (xray) exited under the session (W1-005).
    TransportDied,
    /// The default route moved to another gateway or interface, or a resume
    /// could not be re-proven (W1-003). The node is not at fault, so this
    /// never counts toward the breaker, and it is re-dialled without backoff.
    PathChanged,
    /// Declared dead while there was no route off the machine at all: a
    /// local outage (Wi-Fi dropped, a train tunnel), not a dead peer
    /// (REVIEW-WIN2-005). Never counts toward the breaker; the offline pause
    /// covers the wait.
    NetworkLost,
    /// The tunnel's own packet path stopped running: it has not ticked
    /// boringtun's timers for `wireguard_new::PACKET_PATH_STALL`, whatever the
    /// relay is doing (WIN-FIX-3 P0), or it lost its adapter (MR-3225: the
    /// Wintun session ended with it). This client is at fault, not the node:
    /// a one-off is re-dialled without backoff and never counts toward the
    /// breaker, like a moved path — but see [`RECURRING_STALLS`].
    PacketPathStalled,
    /// A route into the tunnel is gone from the kernel's table (Linux
    /// and macOS): another program took it, or the device was set down or
    /// deleted. The node is not at fault, so it is no drop
    /// of the breaker's, and the re-dial, which puts the route back, goes out
    /// at once, from the third on ([`RECURRING_STALLS`]) after the backoff —
    /// until [`LOST_ROUTES`] of them end the session.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    RouteLost,
    /// MR-2369: a LIVE check-in said server housekeeping released this
    /// session's key (`reaped`), and the episode's cap allowed a quiet
    /// rebuild ([`QuietRebuilds`]); its random wait ([`release_wait`]) has
    /// run out. The answer is in hand, so the old key is not asked again; the
    /// node is not at fault, so it never counts toward the breaker and the
    /// re-dial goes out at once. What bounds it is
    /// [`QUIET_REBUILDS_PER_EPISODE`].
    ServerReleased,
}

impl DropCause {
    fn counts_toward_breaker(self) -> bool {
        !matches!(
            self,
            DropCause::PathChanged
                | DropCause::NetworkLost
                | DropCause::PacketPathStalled
                | DropCause::RouteLost
                | DropCause::ServerReleased
        )
    }

    /// The node was never at fault: re-dial without backoff.
    fn redials_at_once(self) -> bool {
        matches!(
            self,
            DropCause::PathChanged
                | DropCause::PacketPathStalled
                | DropCause::RouteLost
                | DropCause::ServerReleased
        )
    }
}

/// What a Connected session's liveness check makes of the machine's own
/// connectivity, tick by tick (REVIEW-WIN2-005).
///
/// With no route off the machine nothing can answer a handshake, so the fast
/// dead-peer rule cannot judge the peer: the initiations boringtun keeps
/// counting while the link is down used to declare the tunnel dead about 30 s
/// into any Wi-Fi drop, and every drop counted toward the breaker — four in
/// ten minutes ended in a give-up that held a lockdown block over a healthy
/// server. When the link comes back on the same path, the path is re-proven
/// the way a resume is: what went unanswered while it was down says nothing.
#[derive(Debug, Default)]
pub struct LocalLink {
    offline: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Online,
    /// No route off the machine: skip the fast dead-peer rule.
    Offline,
    /// Back after being offline: re-prove the path now.
    Returned,
}

impl LocalLink {
    pub fn observe(&mut self, connectivity: Connectivity) -> LinkState {
        let offline = connectivity == Connectivity::Offline;
        let was_offline = std::mem::replace(&mut self.offline, offline);
        match (was_offline, offline) {
            (_, true) => LinkState::Offline,
            (true, false) => LinkState::Returned,
            (false, false) => LinkState::Online,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Liveness {
    Healthy,
    /// Healthy, but ask for a handshake now (idle session, or a resume that
    /// has not been re-proven yet).
    Nudge,
    Dead(DropCause),
}

/// The liveness verdict for a Connected session.
///
/// `verify_elapsed`: time since a resume asked the path to be re-proven, while
/// no handshake has completed since. Past `PATH_VERIFY_WINDOW` the path is
/// broken. The grace period does not apply to it: a resume after a long sleep
/// is exactly when the session is oldest.
pub fn liveness(
    connected_for: Duration,
    handshake_age: Duration,
    verify_elapsed: Option<Duration>,
) -> Liveness {
    if let Some(elapsed) = verify_elapsed {
        if handshake_age >= elapsed {
            return if elapsed >= PATH_VERIFY_WINDOW {
                Liveness::Dead(DropCause::PathChanged)
            } else {
                Liveness::Nudge
            };
        }
    }
    if connected_for < LIVENESS_GRACE {
        return Liveness::Healthy;
    }
    if handshake_age > MAX_HANDSHAKE_AGE {
        Liveness::Dead(DropCause::HandshakeStale)
    } else if handshake_age > HANDSHAKE_NUDGE_AGE {
        Liveness::Nudge
    } else {
        Liveness::Healthy
    }
}

/// The handshake age the liveness rules judge (interface loss, 2026-10-07).
///
/// While a re-prove window is open (`verifying`), only an answer to an
/// initiation of OURS closes it: `proof_age` is the time since the relay last
/// gave one. boringtun's own age is reset by a handshake the RELAY initiated
/// and we answered, before that answer has left — and a relay with traffic
/// for us initiates every 5 s while it hears nothing back. On a path that
/// still delivers but can no longer send, that kept every window closed and
/// the 180 s backstop from ever coming due. Outside a window the age is
/// boringtun's, as before.
pub fn judged_age(handshake_age: Duration, proof_age: Duration, verifying: bool) -> Duration {
    if verifying {
        handshake_age.max(proof_age)
    } else {
        handshake_age
    }
}

/// Since when a kept tunnel owes a handshake, now that a switch has asked the
/// server through it and got no answer: since the window that is already
/// `open`, or from `now` on when there is none or the relay has answered in
/// the meantime (`proof_age`). A switch that fails while a window is open does
/// not start it over, however often the user picks.
pub fn proof_owed_since(
    open: Option<Instant>,
    proof_age: Option<Duration>,
    now: Instant,
) -> Instant {
    open.filter(|since| proof_age.is_none_or(|age| age >= now.duration_since(*since)))
        .unwrap_or(now)
}

/// Heartbeats that failed on the network in a row (no answer, or no
/// connection — not an HTTP status, which crossed the tunnel to arrive)
/// before the tunnel is asked to prove itself.
pub const HEARTBEAT_MISSES_TO_REPROVE: u32 = 2;

/// Whether `misses` such heartbeats open a re-prove window: a forced
/// handshake the relay must answer inside [`PATH_VERIFY_WINDOW`], or the path
/// is declared broken and re-dialled. Never a teardown by itself — the API
/// can be down while the tunnel is fine, and then the relay simply answers.
/// Not while there is no route off the machine (the offline pause covers
/// that), and not while a window is already open.
///
/// Never on a platform with no route signal (`Connectivity::Unknown`, macOS
/// before MR-688): there a local outage cannot be told from a dead tunnel, so
/// missed heartbeats during a Wi-Fi drop would re-prove, fail and re-dial
/// mid-outage as `PathChanged` — no backoff, no breaker, the retry budget spent
/// before the network is back. (The wiring is Windows-only as well.)
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn heartbeat_reprove(
    misses: u32,
    connectivity: Connectivity,
    link: LinkState,
    verifying: bool,
) -> bool {
    misses >= HEARTBEAT_MISSES_TO_REPROVE
        && connectivity != Connectivity::Unknown
        && link != LinkState::Offline
        && !verifying
}

/// A rebuilt socket that is refused again within this long was not the
/// problem: the next refusal re-dials instead of rebuilding again.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub const REBUILD_SETTLE: Duration = Duration::from_secs(30);

/// What to do about the socket's send path this tick.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SendPathVerdict {
    Fine,
    /// Rebuild the socket on the current path (routes, socket, handshake).
    Rebuild,
    /// The rebuild did not help: the tunnel is dead, re-dial.
    Escalate,
}

/// The send-path rule across ticks (interface loss, 2026-10-07): a socket
/// whose sends the OS keeps refusing is rebuilt ONCE; refused again inside
/// [`REBUILD_SETTLE`], the tunnel is declared dead and re-dialled — never a
/// rebuild per tick. A rebuild the loop did for another reason (the link came
/// back, a resume, a roam) counts as that one. Windows only: the other
/// platforms have no in-place rebuild.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Default)]
pub struct SendPathRepair {
    rebuilt_at: Option<Instant>,
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl SendPathRepair {
    /// The socket was rebuilt at `now`.
    pub fn rebuilt(&mut self, now: Instant) {
        self.rebuilt_at = Some(now);
    }

    /// One tick. `broken`: the OS has refused our sends for the rule's
    /// window (`wireguard_new::send_path_broken`). With no route off the
    /// machine there is no path to rebuild onto: wait.
    pub fn observe(&mut self, broken: bool, offline: bool, now: Instant) -> SendPathVerdict {
        if offline || !broken {
            return SendPathVerdict::Fine;
        }
        match self.rebuilt_at {
            Some(at) if now.saturating_duration_since(at) < REBUILD_SETTLE => {
                SendPathVerdict::Escalate
            }
            _ => {
                self.rebuilt_at = Some(now);
                SendPathVerdict::Rebuild
            }
        }
    }
}

/// The session was built over one physical default route; the WireGuard socket
/// and the endpoint host route are pinned to it. A DIFFERENT route (another
/// gateway or interface: Wi-Fi to Ethernet, a dock) means the tunnel's packets
/// no longer leave the machine. No route at all is left to the offline path
/// instead: a short blip that comes back on the same network needs nothing.
pub fn needs_rebind<R: PartialEq>(pinned: Option<&R>, now: Option<&R>) -> bool {
    matches!((pinned, now), (Some(a), Some(b)) if a != b)
}

/// Whether the SERVER ended the session: a revocation (owner default, iOS
/// parity, P1-parity-021), an eviction by another device (MR-2333), a used-up
/// Free allowance (birdo-web #590) or an
/// account restriction (`account_restricted`, which pauses new free-plan
/// connections for up to 24 hours). No reconnect can bring any of them back,
/// and holding the lockdown block over one would keep the machine offline
/// behind its own firewall until the pause ends.
///
/// Only an ending the server STATES. A session it merely has no record of, or
/// whose key its housekeeping released again (`session_lost`), is not
/// one: nobody is known to have ended it, so always-on keeps its block.
pub fn server_ended(code: IpcErrorCode) -> bool {
    matches!(
        code,
        IpcErrorCode::Revoked
            | IpcErrorCode::Evicted
            | IpcErrorCode::QuotaExceeded
            | IpcErrorCode::AccountRestricted
    )
}

/// Whether a give-up keeps the block-all engaged. Always-on (lockdown) keeps
/// blocking — the user asked for exactly that — EXCEPT when the server says it
/// ended the session: blocking would only hold the machine offline.
pub fn give_up_keeps_block(code: IpcErrorCode, lockdown: bool) -> bool {
    lockdown && !server_ended(code)
}

/// Whether the final `error` status is marked as a recovery that gave up
/// (`gave_up`, REVIEW-WIN-009). An ending the server decided is reported by
/// its own code whichever path brought it. A used-up allowance reaches a
/// Windows client as the RE-DIAL's refusal, not as the heartbeat's answer
/// (REVIEW-WIN2-002); marked, the UI showed "stopped reconnecting: the
/// connection keeps dropping" instead of the allowance and View plans. Nor is
/// a session that is simply gone (`session_lost`).
pub fn marks_give_up(code: IpcErrorCode) -> bool {
    !server_ended(code) && code != IpcErrorCode::SessionLost
}

/// What a heartbeat answer means for the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HeartbeatVerdict {
    Fine,
    /// The relay is going offline; informational.
    ServerGoingOffline,
    /// The Free allowance is used up and the session ends when the grace
    /// window closes (birdo-web #590): tell the user, keep the tunnel.
    QuotaGrace {
        seconds_remaining: Option<u64>,
    },
    /// The server ended the session: tear down, release the block, no retry.
    /// Always-on keeps the block unless the ending is a stated one
    /// ([`server_ended`]).
    End(IpcError),
    /// MR-2369: server housekeeping released this session's key (`reaped`;
    /// the contract: "one quiet rebuild is safe"). Tear down and re-dial with
    /// a new key, at most [`QUIET_REBUILDS_PER_EPISODE`] times per episode
    /// ([`QuietRebuilds`]). `ending` is how the session ends once that is
    /// spent: for a reap, [`session_lost_error`].
    ///
    /// MR-2390: `moves` when the server left the pool (`server_offline`
    /// with `valid:false`: drained or deleted). The contract says "connect to
    /// a DIFFERENT server", and the backend refuses a connect to a server
    /// that is not ONLINE (`server_unavailable`), so the rebuild's re-dial
    /// moves off it (`relay_retry`) and never goes back. Its `ending` is
    /// [`server_left_error`].
    Rebuild {
        ending: IpcError,
        moves: bool,
    },
}

/// The heartbeat's answer, decided. `valid:false` ends the session: with the
/// quota mark it is `quota_exceeded`, with `reason: "evicted"` it is
/// `evicted` (another device took the slot, MR-2333), with `reaped` it is a
/// quiet rebuild (MR-2369, capped), with `server_offline` a quiet rebuild on
/// another server (MR-2390, the same cap), with `revoked` a revocation, and
/// with no reason this build knows (`not_found` included) `session_lost`.
/// `valid:true` with the quota mark is the grace window. An older server
/// sends neither mark nor reason.
pub fn heartbeat_verdict(resp: &HeartbeatResponse) -> HeartbeatVerdict {
    let quota = resp.quota_exceeded || resp.reason.as_deref() == Some("quota_exceeded");
    if !resp.valid {
        if quota {
            return HeartbeatVerdict::End(quota_exceeded_error());
        }
        return match resp.reason.as_deref() {
            Some("evicted") => HeartbeatVerdict::End(evicted_error()),
            // MR-2369: housekeeping's release only (see `Rebuild`).
            Some("reaped") => HeartbeatVerdict::Rebuild {
                ending: session_lost_error(),
                moves: false,
            },
            // MR-2390: drained or deleted: rebuilt on a DIFFERENT server.
            Some("server_offline") => HeartbeatVerdict::Rebuild {
                ending: server_left_error(),
                moves: true,
            },
            Some("revoked") => HeartbeatVerdict::End(revoked_error(resp.message.as_deref())),
            _ => HeartbeatVerdict::End(session_lost_error()),
        };
    }
    if quota {
        return HeartbeatVerdict::QuotaGrace {
            seconds_remaining: resp.quota_grace_seconds_remaining,
        };
    }
    if !resp.server_online {
        return HeartbeatVerdict::ServerGoingOffline;
    }
    HeartbeatVerdict::Fine
}

/// MR-2369: quiet rebuilds per episode. The contract's own words for
/// `reaped`: "one quiet rebuild is safe" — no more. A server that reaps every
/// new key as well must not be re-dialled for ever: a release is never the
/// node's fault, so neither the breaker nor the retry budget would stop it.
/// Past the cap the session ends with the release's own ending
/// ([`HeartbeatVerdict::Rebuild`]).
pub const QUIET_REBUILDS_PER_EPISODE: u32 = 1;

/// MR-2369: how long a session must stay healthy before its episode closes
/// and the next release gets its quiet rebuild again: every check-in in that
/// time that was sent answered with the key valid, the valid ones at most
/// [`HEALTHY_RUN_MAX_GAP`] apart (so one heartbeat skipped without being sent
/// is tolerated; one that failed or went unanswered is not), and the tunnel
/// up throughout. Twice the server's 5-minute reap window ([`ALIVE_WINDOW`]).
/// A successful re-dial does NOT close the episode, or the cap would never
/// bind.
pub const QUIET_REBUILD_EPISODE_RESET: Duration = Duration::from_secs(10 * 60);

/// MR-2369: the longest gap between two valid check-ins that still counts as
/// one healthy run: two heartbeat intervals and one heartbeat timeout
/// (`auto_reconnect`'s `HEARTBEAT_INTERVAL`, 30 s, and `HEARTBEAT_TIMEOUT`,
/// 10 s). A longer silence means check-ins were missed, whatever the reason.
pub const HEALTHY_RUN_MAX_GAP: Duration = Duration::from_secs(2 * 30 + 10);

/// MR-2369: the longest wait between a reap and the quiet rebuild it
/// allows. Each session waits a random part of it ([`release_wait`]), so the
/// clients of a fleet-wide reap (after an outage, say) do not all come back
/// to `/vpn/connect` in the same second. Meanwhile the dead tunnel's routes
/// keep traffic in it: nothing leaves outside the tunnel while it waits.
pub const RELEASE_REBUILD_MAX_WAIT: Duration = Duration::from_secs(15);

/// The wait before a quiet rebuild for a random `unit` in `[0, 1)`.
pub fn release_wait(unit: f64) -> Duration {
    RELEASE_REBUILD_MAX_WAIT.mul_f64(unit.clamp(0.0, 1.0))
}

/// A uniform random number in `[0, 1)`: the jitter's source in production.
/// Tests inject their own (`ReconnectPolicy::with_rng`, the loop's `rng`).
pub fn unit_random() -> f64 {
    rand::random::<f64>()
}

/// What a release answer at a live check-in does to the session (MR-2369).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OnRelease {
    /// Tear down and re-dial with a new key, behind the kill switch's block
    /// like any dead tunnel. The episode's quiet rebuild is spent.
    Rebuild,
    /// End the session with the release's ending: the episode's quiet
    /// rebuild is spent, or there is no session on record to re-dial.
    End,
    /// The user is ending the session (Disconnect, sign-out and quit stop the
    /// loop first): re-dial nothing, spend nothing, and leave the ending to
    /// them.
    StandDown,
}

/// What a quiet rebuild the cap allowed does at this look (MR-2369).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseLook {
    /// Its random wait ([`release_wait`]) has not run out yet.
    Wait,
    /// Declare the tunnel dead (`DropCause::ServerReleased`) and rebuild it.
    Rebuild,
    /// The 426 floor is latched: a re-dial would be refused, and the policy
    /// would only halt over a dead tunnel still reading Connected. End the
    /// session with the release's ending instead.
    End,
}

/// [`ReleaseLook`] for a rebuild due at `due`.
pub fn release_look(due: Instant, now: Instant, upgrade_blocked: bool) -> ReleaseLook {
    if upgrade_blocked {
        ReleaseLook::End
    } else if now >= due {
        ReleaseLook::Rebuild
    } else {
        ReleaseLook::Wait
    }
}

/// The quiet-rebuild cap across a session's re-dials (MR-2369): how many
/// rebuilds the current episode has spent, and the healthy run under way
/// (since when, and the last valid check-in in it).
#[derive(Debug, Default)]
pub struct QuietRebuilds {
    spent: u32,
    run: Option<(Instant, Instant)>,
    /// MR-2390: the server the rebuild the cap allowed must move off,
    /// because it left the pool. Kept until the move is decided, so a dial
    /// whose server list did not arrive, or a restarted loop, never goes
    /// back to it.
    leaving: Option<String>,
}

impl QuietRebuilds {
    /// A check-in at `now` found the session's key valid. It continues the
    /// run if the last valid one came at most [`HEALTHY_RUN_MAX_GAP`] before
    /// it, and starts a new run otherwise. A run that has lasted
    /// [`QUIET_REBUILD_EPISODE_RESET`] closes the episode: the cap is whole
    /// again.
    pub fn healthy(&mut self, now: Instant) {
        let since = match self.run {
            Some((since, last)) if now.saturating_duration_since(last) <= HEALTHY_RUN_MAX_GAP => {
                since
            }
            _ => now,
        };
        self.run = Some((since, now));
        if now.saturating_duration_since(since) >= QUIET_REBUILD_EPISODE_RESET {
            self.spent = 0;
        }
    }

    /// A check-in that failed or never answered, a look that found the
    /// tunnel not up, or a loop that has just started: the healthy run is
    /// over, and the next valid check-in starts a new one. Spends nothing.
    pub fn interrupted(&mut self) {
        self.run = None;
    }

    /// Whether a healthy run is under way (tests).
    #[cfg(test)]
    pub fn in_healthy_run(&self) -> bool {
        self.run.is_some()
    }

    /// The server released the session's key. `stopping`: its loop is being
    /// stopped (Disconnect, sign-out, quit). `on_record`: a session to
    /// re-dial is on record.
    pub fn on_release(&mut self, stopping: bool, on_record: bool) -> OnRelease {
        self.run = None;
        if stopping {
            return OnRelease::StandDown;
        }
        if !on_record || self.spent >= QUIET_REBUILDS_PER_EPISODE {
            return OnRelease::End;
        }
        self.spent += 1;
        OnRelease::Rebuild
    }

    /// MR-2390: the session's server left the pool (`server_offline`).
    /// The same cap as a release ([`on_release`](Self::on_release)), so one
    /// episode gets ONE quiet rebuild whichever came first. A rebuild it
    /// allows must move off `on_record`, the server the session on record
    /// was dialled to (`None`: there is none).
    ///
    /// The same server reported again before its move is decided is the
    /// same event, and it spends nothing more. A check-in says so, then the
    /// tunnel dies before the rebuild's random wait has run out, and the old
    /// key's answer says so again.
    pub fn on_server_left(&mut self, stopping: bool, on_record: Option<&str>) -> OnRelease {
        if !stopping && on_record.is_some() && self.leaving.as_deref() == on_record {
            self.run = None;
            return OnRelease::Rebuild;
        }
        let verdict = self.on_release(stopping, on_record.is_some());
        if verdict == OnRelease::Rebuild {
            self.leaving = on_record.map(str::to_string);
        }
        verdict
    }

    /// MR-2390: the server the next re-dial must move off, if any.
    pub fn leaving(&self) -> Option<&str> {
        self.leaving.as_deref()
    }

    /// MR-2390: the move is decided (the session on record now names
    /// another server), or there is nothing left to move.
    pub fn left(&mut self) {
        self.leaving = None;
    }

    /// Quiet rebuilds spent in the current episode.
    pub fn spent(&self) -> u32 {
        self.spent
    }
}

/// How long a session counts as recently alive after it connected or a
/// heartbeat answered for it: the server's stale reap needs five minutes of
/// silence (WEB-HB), so a key gone sooner was taken, not reaped.
pub const ALIVE_WINDOW: Duration = Duration::from_secs(5 * 60);

/// One reading of this machine's clocks and its resume count.
#[derive(Debug, Clone, Copy)]
pub struct Moment {
    pub at: Instant,
    pub wall: SystemTime,
    pub resumes: u64,
}

impl Moment {
    /// The time from this moment to `later` that the wall clock counted and
    /// `Instant` did not: `Instant` can stand still while the machine sleeps
    /// or is suspended. Zero if the wall clock was set back.
    fn uncounted(&self, later: &Moment) -> Duration {
        later
            .wall
            .duration_since(self.wall)
            .unwrap_or_default()
            .saturating_sub(later.at.saturating_duration_since(self.at))
    }
}

/// Whether a key the server says it no longer has was taken away from this
/// device rather than reaped: the session was confirmed `alive` (connected, or
/// a heartbeat answered) within [`ALIVE_WINDOW`] of `now`, with no resume
/// since — a machine that slept can have been reaped whatever the clock says.
///
/// `read`: the clocks and the resume count as they are now. Both clocks count:
/// the silence is what `Instant` measured plus what only the wall clock did.
pub fn recently_alive(alive: Option<Moment>, now: Instant, read: Moment) -> bool {
    alive.is_some_and(|alive| {
        let silent = now
            .saturating_duration_since(alive.at)
            .saturating_add(alive.uncounted(&read));
        alive.resumes == read.resumes && silent < ALIVE_WINDOW
    })
}

/// Whether a death is the kind a server-side removal causes — the relay
/// stopped answering — and so worth asking the old key about before a
/// re-dial. Not a moved path, a local outage or the stealth helper exiting.
pub fn asks_the_old_key(cause: DropCause) -> bool {
    cause == DropCause::HandshakeStale
}

/// What the dead session's own key says, asked ONCE after the dead tunnel
/// came down and before any re-dial (REVIEW-WIN2-002 generalised;
/// REVIEW-AND2-001). `Some(error)` ends the session with no re-dial; `None`
/// re-dials.
///
/// WHY. The backend removes a key's peer from its node BEFORE it answers —
/// on an eviction (the device cap), a revocation (another device's
/// "disconnect", sign-out everywhere), the #590 quota end and a drain — and
/// on Windows the heartbeat rides the tunnel, so the answer that says so dies
/// with the peer. The tunnel just went quiet, and the re-dial that followed
/// undid the server's decision: two devices on a one-device plan evicted each
/// other for ever, a remote disconnect was reversed, and the allowance's end
/// was never seen. With the tunnel gone, this probe leaves over the physical
/// network through the app's own control-plane permit, like the re-dial it
/// precedes.
///
/// `answer`: the reply, `None` when the probe failed or timed out (an outage
/// must not delay recovery: re-dial). `recently_alive`: see
/// [`recently_alive`].
///
/// | reply | verdict |
/// |---|---|
/// | none, or `valid:true` (`ok`, the quota grace) | re-dial |
/// | `quota_exceeded` | end: `quota_exceeded` |
/// | `evicted` | end: `evicted` (MR-2333) |
/// | `revoked` | end: `revoked` |
/// | `reaped` | re-dial |
/// | `server_offline`, `valid` either way (drained, deleted, not ONLINE) | re-dial, on ANOTHER server ([`server_left`], MR-2390) |
/// | `not_found`, no `reason` (a server before WEB-HB), anything newer | end as `session_lost` if recently alive, else re-dial (WEB-HB's client table) |
pub fn after_teardown(
    answer: Option<&HeartbeatResponse>,
    recently_alive: bool,
) -> Option<IpcError> {
    let resp = answer?;
    if resp.valid {
        return None;
    }
    if resp.quota_exceeded || resp.reason.as_deref() == Some("quota_exceeded") {
        return Some(quota_exceeded_error());
    }
    match resp.reason.as_deref() {
        Some("evicted") => Some(evicted_error()),
        Some("revoked") => Some(revoked_error(resp.message.as_deref())),
        Some("reaped" | "server_offline") => None,
        _ => recently_alive.then(session_lost_error),
    }
}

/// MR-2390: whether the old key's answer says its server left the pool
/// (`server_offline`: drained or deleted with `valid:false`, still listed but
/// not ONLINE with `valid:true`). Asked when [`after_teardown`] re-dials:
/// the re-dial must then go to a DIFFERENT server, as the contract says.
/// The backend refuses a connect to a server that is not ONLINE, so going
/// back to the same one was ten refused dials and a give-up.
pub fn server_left(answer: Option<&HeartbeatResponse>) -> bool {
    answer.is_some_and(|resp| resp.reason.as_deref() == Some("server_offline"))
}

/// MR-2390: how a session ends when its server left the pool and it cannot
/// move. No other server qualifies (a location the user picked with nothing
/// else in its country, or deleted with no list ever naming its country; a
/// Multi-Hop route), or the episode's one move is spent. The code is `server_unavailable`, the
/// one the backend refuses a non-ONLINE server with. It is not a revocation:
/// nothing was revoked, and a connect elsewhere works.
///
/// It is not `server_ended`, so under the always-on kill switch the give-up
/// keeps the block (`give_up_keeps_block`, fail-closed); otherwise it is
/// released. This sentence claims neither, so it is true both ways. The UI
/// words the ending by its code and the status's `kill_switch_blocking`
/// (`vpnErrorCopy`): with the block held it says the internet is blocked on
/// purpose until another server is chosen, and its Choose server opens the
/// picker; without it, only that the location is unavailable.
pub fn server_left_error() -> IpcError {
    IpcError::new(
        IpcErrorCode::ServerUnavailable,
        "This server was taken out of service. Choose another location to connect.",
    )
}

/// The error for a session the server ended over the Free allowance. The UI
/// words it by code (and offers View plans); this is the secondary sentence.
pub fn quota_exceeded_error() -> IpcError {
    IpcError::new(
        IpcErrorCode::QuotaExceeded,
        "You've used this month's free data allowance. Upgrade to keep using BirdoVPN.",
    )
}

/// The canonical sentence for an eviction (MR-2333); the UI words it by code.
pub const EVICTED_MESSAGE: &str = "Another device on your account took over this connection.";

/// The error for a heartbeat `evicted`: another device took this session's
/// slot (the contract: "a newer connection on the account took the slot;
/// stop, NEVER reconnect automatically"). Always this sentence, never the
/// server's: the reply for an evicted key carries the not-found one
/// ("Connection not found. Please reconnect."), which says nothing of why.
pub fn evicted_error() -> IpcError {
    IpcError::new(IpcErrorCode::Evicted, EVICTED_MESSAGE)
}

/// The canonical sentence for a session the server has no record of; the UI
/// words it by code.
pub const SESSION_LOST_MESSAGE: &str =
    "This connection is no longer active. Connect again to start a new one.";

/// The error for a heartbeat `valid:false` that gives no reason this build
/// knows: `not_found` (the contract: "no record of why; handle as a reply
/// without reason"), no `reason` at all, or a newer one. Also for a key
/// `reaped` with no quiet rebuild left. The session is over and is not
/// re-dialled from here, like a revocation, but it is not [`server_ended`]:
/// always-on keeps its block until the user connects again or disconnects.
pub fn session_lost_error() -> IpcError {
    IpcError::new(IpcErrorCode::SessionLost, SESSION_LOST_MESSAGE)
}

/// The error for a heartbeat that says the session was revoked. The server's
/// own sentence wins when it sent one (canonical vocabulary: "prefer the
/// server's message").
pub fn revoked_error(server_message: Option<&str>) -> IpcError {
    let message = server_message
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .unwrap_or("Connection has been revoked. Please reconnect.");
    IpcError::new(IpcErrorCode::Revoked, message)
}

/// The error for a recovery step the kill switch could not cover: a re-dial
/// (PB-4) or the teardown of a dead tunnel (MR-2071). Retryable, never a hard
/// refusal: each one spends an attempt, and the give-up words the last.
pub fn killswitch_failed_error() -> IpcError {
    IpcError::new(
        IpcErrorCode::KillswitchFailed,
        "The kill switch could not block traffic while reconnecting.",
    )
}

/// Whether a dead tunnel may be torn down, now that the kill switch has been
/// asked to block (MR-2071). Until a new tunnel is up, the dead one's routes
/// are what keep traffic off the physical NIC, so it goes only behind a block:
/// `engaged` (`killswitch::activate_killswitch`) succeeded — the block is up,
/// or the user wants none (`Ok(false)`) — or it failed with a block still in
/// force (`blocking`, `killswitch::platform_is_blocking`): a refresh that
/// failed keeps the previous block, and so does a lift that failed. Like
/// `killswitch::unless_turned_off`, it asks whether a block IS up, not whether
/// this engage put one up. `Err`: hold the tunnel, showing this meanwhile.
/// A failed user connect that holds the block keeps a tunnel by the same rule
/// (`session::fail_connect`, MR-2070).
pub fn teardown_covered(engaged: &Result<bool, String>, blocking: bool) -> Result<(), IpcError> {
    if engaged.is_ok() || blocking {
        Ok(())
    } else {
        Err(killswitch_failed_error())
    }
}

/// What the loop saw this tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Observed {
    Connected,
    /// Reconnecting, Error or Disconnected: nothing is carrying traffic.
    NotConnected,
    /// Connecting, Switching or Disconnecting: someone else owns the tunnel
    /// right now, so the loop waits.
    Busy,
}

#[derive(Debug, Clone, Copy)]
pub struct Tick {
    pub now: Instant,
    pub observed: Observed,
    /// A tunnel object is still held (dead or alive).
    pub holds_tunnel: bool,
    /// Only meaningful while `Connected`.
    pub liveness: Liveness,
    pub connectivity: Connectivity,
    /// The 426 floor is latched (`api::upgrade_gate`).
    pub upgrade_blocked: bool,
    /// There is a session on record to re-dial.
    pub has_target: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Idle,
    /// Ask the tunnel for a handshake.
    Nudge,
    /// Back to Connected after recovering: release a reactive block.
    Recovered,
    /// Engage the block, tear the dead tunnel down, decide again at once.
    TearDown {
        cause: DropCause,
    },
    /// No route off the machine: block, show Reconnecting, wait.
    PauseOffline {
        attempt: u32,
    },
    /// Block, show Reconnecting, wait `delay`, then re-dial.
    Dial {
        attempt: u32,
        delay: Duration,
    },
    /// Terminal: end in `Error` with this code; see `give_up_keeps_block`.
    GiveUp(IpcError),
    /// Terminal: the 426 floor with a live tunnel. Stop recovering, touch
    /// nothing.
    Halt,
}

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    /// Dials per episode; 0 = unbounded.
    pub max_attempts: u32,
    pub initial_delay: Duration,
    pub max_delay: Duration,
    pub multiplier: f64,
    /// Each backed-off dial waits within ± this fraction of its backoff,
    /// picked at random ([`jittered`]); 0 = exactly the backoff.
    pub jitter: f64,
}

/// MR-2369 (review): the jitter of a backed-off re-dial in production. With
/// none, every client that lost its session at the same moment (an outage, a
/// fleet-wide reap) re-dialled on the same schedule, second for second.
pub const BACKOFF_JITTER: f64 = 0.2;

/// `delay` moved by up to ± `fraction` of itself for a random `unit` in
/// `[0, 1)` (0 = the most shortened, 0.5 = unchanged), never past `max`.
pub fn jittered(delay: Duration, fraction: f64, unit: f64, max: Duration) -> Duration {
    if fraction <= 0.0 {
        return delay;
    }
    let factor = 1.0 + fraction.min(1.0) * (2.0 * unit.clamp(0.0, 1.0) - 1.0);
    delay.mul_f64(factor).min(max)
}

/// Exponential backoff for the `attempts`-th retry (0-based), capped.
pub fn backoff_delay(attempts: u32, budget: &Budget) -> Duration {
    let delay_ms =
        budget.initial_delay.as_millis() as f64 * budget.multiplier.powi(attempts as i32);
    // P3: a non-finite intermediate (f64 overflow under an unbounded budget)
    // reads as the cap, identical to the clamped behaviour.
    if !delay_ms.is_finite() {
        return budget.max_delay;
    }
    Duration::from_millis(delay_ms as u64).min(budget.max_delay)
}

/// Record an event at `now` in `events`, forgetting those older than
/// [`BREAKER_WINDOW`]; how many the window now holds.
fn record_in_window(events: &mut VecDeque<Instant>, now: Instant) -> usize {
    while events
        .front()
        .is_some_and(|t| now.duration_since(*t) > BREAKER_WINDOW)
    {
        events.pop_front();
    }
    events.push_back(now);
    events.len()
}

pub struct ReconnectPolicy {
    budget: Budget,
    /// Dials spent in the current episode.
    attempts: u32,
    /// Set while an episode is open; the next Connected tick is a recovery.
    recovering: bool,
    offline_since: Option<Instant>,
    /// The next dial skips the backoff (the network came back, or the path
    /// moved and the node was never at fault).
    immediate: bool,
    last_error: Option<IpcError>,
    drops: VecDeque<Instant>,
    /// Packet-path stalls inside the breaker's window (WIN3-007).
    stalls: VecDeque<Instant>,
    /// Lost routes inside the breaker's window.
    lost_routes: VecDeque<Instant>,
    tripped: bool,
    /// The cause of the teardown decided last, until a look finds the tunnel
    /// gone. A teardown the kill switch could not cover keeps the tunnel, and
    /// the next look asks for it again with this cause, not as a dead peer:
    /// a released key (MR-2369) must not be probed as one.
    pending_teardown: Option<DropCause>,
    /// The jitter's source ([`unit_random`] in production).
    rng: fn() -> f64,
}

impl ReconnectPolicy {
    pub fn new(budget: Budget) -> Self {
        Self::with_rng(budget, unit_random)
    }

    /// [`new`](Self::new) with the jitter drawn from `rng` (tests).
    pub fn with_rng(budget: Budget, rng: fn() -> f64) -> Self {
        Self {
            budget,
            attempts: 0,
            recovering: false,
            offline_since: None,
            immediate: false,
            last_error: None,
            drops: VecDeque::new(),
            stalls: VecDeque::new(),
            lost_routes: VecDeque::new(),
            tripped: false,
            pending_teardown: None,
            rng,
        }
    }

    /// The retry budget as the UI shows it (`reconnect_max`; None = unbounded).
    pub fn reconnect_max(&self) -> Option<u32> {
        (self.budget.max_attempts != 0).then_some(self.budget.max_attempts)
    }

    pub fn attempts(&self) -> u32 {
        self.attempts
    }

    pub fn last_error(&self) -> Option<&IpcError> {
        self.last_error.as_ref()
    }

    /// A re-dial failed. A hard refusal ends recovery on the next decision.
    pub fn on_dial_failed(&mut self, error: IpcError) {
        self.last_error = Some(error);
    }

    /// The kill switch could not cover a dead tunnel's teardown
    /// ([`teardown_covered`], MR-2071): the tunnel is kept, and the next look
    /// tries the teardown again. Like a re-dial whose block failed (PB-4), it
    /// spends an attempt of the episode, so a kill switch that never arms still
    /// reaches the give-up (MR-773) instead of holding the machine for good.
    /// The attempt it spent, for the status.
    pub fn on_teardown_held(&mut self, error: IpcError) -> u32 {
        self.attempts += 1;
        self.last_error = Some(error);
        self.attempts
    }

    /// Every attempt of the episode is spent (never, with an unbounded budget).
    fn budget_spent(&self) -> bool {
        self.budget.max_attempts != 0 && self.attempts >= self.budget.max_attempts
    }

    fn open_episode(&mut self, cause: DropCause, now: Instant) {
        self.attempts = 0;
        self.recovering = true;
        self.last_error = None;
        // WIN3-007: a stall that keeps coming back is not a one-off of this
        // client's. Re-dialled at once and never counted, it tore down and
        // rebuilt the tunnel every 10-15 s for ever, the UI flapping — and if
        // its cause pins a runtime worker, one more worker per cycle.
        let recurring = cause == DropCause::PacketPathStalled
            && record_in_window(&mut self.stalls, now) >= RECURRING_STALLS;
        let lost = match cause {
            DropCause::RouteLost => record_in_window(&mut self.lost_routes, now),
            _ => 0,
        };
        self.immediate = cause.redials_at_once() && !recurring && lost < RECURRING_STALLS;
        if (cause.counts_toward_breaker() || recurring)
            && record_in_window(&mut self.drops, now) >= BREAKER_DROPS
        {
            self.tripped = true;
        }
        if lost >= LOST_ROUTES {
            self.tripped = true;
        }
    }

    fn give_up_error(&self) -> IpcError {
        if self.tripped {
            // The server was reached each time a route was lost here: not
            // the code the window words as "never reached this server". This
            // one names no cause, so the window says that the connection
            // keeps dropping, as the message below does.
            let code = if self.lost_routes.len() >= LOST_ROUTES {
                IpcErrorCode::Unknown
            } else {
                IpcErrorCode::ServerUnreachable
            };
            return IpcError::new(
                code,
                "BirdoVPN stopped reconnecting: the connection to this server keeps \
                 dropping. Connect again to retry, or choose another location.",
            );
        }
        let plural = if self.attempts == 1 {
            "attempt"
        } else {
            "attempts"
        };
        match &self.last_error {
            Some(last) => {
                let mut error = IpcError::new(
                    last.code,
                    format!(
                        "BirdoVPN stopped reconnecting after {} {plural}. {}",
                        self.attempts, last.message
                    ),
                );
                // MR-3654: the window puts its own words in front of it.
                error.server_sentence = last.server_sentence.clone();
                error
            }
            None => IpcError::new(
                IpcErrorCode::ServerUnreachable,
                format!(
                    "BirdoVPN stopped reconnecting after {} {plural}: this server could not \
                     be reached. Try a different location, or a different network.",
                    self.attempts
                ),
            ),
        }
    }

    pub fn decide(&mut self, tick: &Tick) -> Action {
        if tick.upgrade_blocked {
            return match tick.observed {
                Observed::Connected => Action::Halt,
                _ => Action::GiveUp(IpcError::new(
                    IpcErrorCode::UpgradeRequired,
                    "This version of BirdoVPN is no longer supported. Update to keep connecting.",
                )),
            };
        }

        match tick.observed {
            Observed::Busy => Action::Idle,
            Observed::Connected => {
                if self.recovering {
                    self.recovering = false;
                    self.attempts = 0;
                    self.offline_since = None;
                    self.immediate = false;
                    self.last_error = None;
                    return Action::Recovered;
                }
                match tick.liveness {
                    Liveness::Healthy => Action::Idle,
                    Liveness::Nudge => Action::Nudge,
                    Liveness::Dead(cause) => {
                        // Whatever rule fired, with no route off the machine
                        // the node is not what failed (REVIEW-WIN2-005).
                        let cause = if tick.connectivity == Connectivity::Offline {
                            DropCause::NetworkLost
                        } else {
                            cause
                        };
                        self.open_episode(cause, tick.now);
                        self.pending_teardown = Some(cause);
                        Action::TearDown { cause }
                    }
                }
            }
            Observed::NotConnected => {
                if !tick.has_target {
                    return Action::Idle;
                }
                // W1-001: a tunnel still held while nothing is connected is a
                // dead one. Its /1 routes swallow everything, including any
                // attempt to find out whether the network is up. Remove it
                // before looking at anything else — unless teardowns the kill
                // switch could not cover (`on_teardown_held`, MR-2071) have
                // spent the budget: the give-up then ends the session in
                // `Error`, its own teardown included.
                if tick.holds_tunnel {
                    if self.budget_spent() {
                        return Action::GiveUp(self.give_up_error());
                    }
                    // A teardown that was held keeps its own cause; a tunnel
                    // found dead with none decided (W1-001) is a dead peer.
                    let cause = *self
                        .pending_teardown
                        .get_or_insert(DropCause::HandshakeStale);
                    return Action::TearDown { cause };
                }
                self.pending_teardown = None;
                if let Some(refusal) = self
                    .last_error
                    .as_ref()
                    .filter(|e| e.code.is_hard_refusal())
                {
                    return Action::GiveUp(refusal.clone());
                }
                if self.tripped {
                    return Action::GiveUp(self.give_up_error());
                }
                self.recovering = true;

                if tick.connectivity == Connectivity::Offline {
                    let since = *self.offline_since.get_or_insert(tick.now);
                    if tick.now.duration_since(since) < OFFLINE_PAUSE_CAP {
                        return Action::PauseOffline {
                            attempt: self.attempts + 1,
                        };
                    }
                    // Still "offline" after the cap: dial anyway. The attempt
                    // is the real test, and it spends budget, so a wrong
                    // offline signal cannot hold the machine behind the block.
                } else if self.offline_since.take().is_some() {
                    // The network is back: a full budget, and no backoff.
                    self.attempts = 0;
                    self.immediate = true;
                }

                if self.budget_spent() {
                    return Action::GiveUp(self.give_up_error());
                }
                let delay = if std::mem::take(&mut self.immediate) {
                    Duration::ZERO
                } else {
                    // MR-1639 / MR-1808: a refusal that names its own wait
                    // (`quota_check_unavailable`, `psk_delivery_unavailable`,
                    // `tunnel_address_unavailable` (MR-2057), a 429's or a
                    // busy 5xx's `Retry-After`) is never
                    // re-dialled sooner than the server asked.
                    let backoff = jittered(
                        backoff_delay(self.attempts, &self.budget),
                        self.budget.jitter,
                        (self.rng)(),
                        self.budget.max_delay,
                    );
                    self.last_error
                        .as_ref()
                        .and_then(IpcError::retry_wait)
                        .map_or(backoff, |wait| backoff.max(wait))
                };
                self.attempts += 1;
                Action::Dial {
                    attempt: self.attempts,
                    delay,
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A switch that got no answer starts the wait for the tunnel's proof, and
    /// the next one does not start it over: a dead tunnel is dead ten seconds
    /// after the FIRST, inside what the grace of a new loop would cover. An
    /// answer in between has kept the tunnel, and the wait starts anew.
    #[test]
    fn a_switch_without_an_answer_does_not_restart_the_wait_for_proof() {
        let s = Duration::from_secs;
        let t0 = Instant::now() + s(1000);
        // However long ago the relay last answered, or with no reading at all.
        assert_eq!(proof_owed_since(None, Some(s(90)), t0), t0);
        assert_eq!(proof_owed_since(None, None, t0), t0);

        // The relay answered last at t0 - 90 s; the user picks on.
        for at in [0, 4, 8, 16, 40] {
            let owed = proof_owed_since(Some(t0), Some(s(90 + at)), t0 + s(at));
            assert_eq!(owed, t0, "the pick at {at} s started it over");
        }
        assert_eq!(proof_owed_since(Some(t0), None, t0 + s(8)), t0);
        let look = |at: u64| liveness(Duration::ZERO, s(90 + at), Some(s(at)));
        assert_eq!(look(8), Liveness::Nudge);
        assert_eq!(look(10), Liveness::Dead(DropCause::PathChanged));
        // Without the window the same look finds nothing for a minute.
        assert_eq!(liveness(Duration::ZERO, s(100), None), Liveness::Healthy);

        // It answered at 3 s: at 8 s that is 5 s ago.
        let again = t0 + s(8);
        assert_eq!(proof_owed_since(Some(t0), Some(s(5)), again), again);
        assert_eq!(liveness(s(8), s(5), Some(s(8))), Liveness::Healthy);
    }

    fn budget() -> Budget {
        Budget {
            max_attempts: 3,
            initial_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(60),
            multiplier: 2.0,
            jitter: 0.0,
        }
    }

    fn tick(now: Instant, observed: Observed) -> Tick {
        Tick {
            now,
            observed,
            holds_tunnel: false,
            liveness: Liveness::Healthy,
            connectivity: Connectivity::Online,
            upgrade_blocked: false,
            has_target: true,
        }
    }

    fn not_connected(now: Instant) -> Tick {
        tick(now, Observed::NotConnected)
    }

    /// W1-001's regression, exactly as the audit wrote it: the tunnel is dead,
    /// the state says Error, and the (old) probe says offline. The dead tunnel
    /// must be torn down FIRST — pausing for the network with its routes still
    /// installed is what looped forever.
    #[test]
    fn dead_tunnel_is_torn_down_before_offline_pause() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut t = not_connected(now);
        t.holds_tunnel = true;
        t.connectivity = Connectivity::Offline;
        assert!(matches!(p.decide(&t), Action::TearDown { .. }));

        // With the tunnel gone, the offline pause applies.
        t.holds_tunnel = false;
        assert_eq!(p.decide(&t), Action::PauseOffline { attempt: 1 });
    }

    #[test]
    fn a_dead_connected_session_is_torn_down_then_redialled() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        assert_eq!(
            p.decide(&t),
            Action::TearDown {
                cause: DropCause::HandshakeStale
            }
        );
        assert_eq!(
            p.decide(&not_connected(now)),
            Action::Dial {
                attempt: 1,
                delay: Duration::from_secs(1)
            }
        );
    }

    #[test]
    fn offline_pause_spends_no_budget_and_is_capped() {
        let mut p = ReconnectPolicy::new(budget());
        let start = Instant::now();
        let mut t = not_connected(start);
        t.connectivity = Connectivity::Offline;
        for s in [0, 30, 60, 119] {
            t.now = start + Duration::from_secs(s);
            assert_eq!(p.decide(&t), Action::PauseOffline { attempt: 1 }, "at {s}s");
        }
        assert_eq!(p.attempts(), 0);
        // Past the cap it dials anyway, spending budget.
        t.now = start + OFFLINE_PAUSE_CAP;
        assert!(matches!(p.decide(&t), Action::Dial { attempt: 1, .. }));
    }

    #[test]
    fn network_return_resumes_at_once_with_a_fresh_budget() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        // Two failed dials...
        for _ in 0..2 {
            assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
            p.on_dial_failed(IpcError::new(IpcErrorCode::ServerUnreachable, "x"));
        }
        // ...then the network goes away...
        let mut t = not_connected(now);
        t.connectivity = Connectivity::Offline;
        assert!(matches!(p.decide(&t), Action::PauseOffline { .. }));
        // ...and comes back: attempt 1 again, no backoff.
        assert_eq!(
            p.decide(&not_connected(now)),
            Action::Dial {
                attempt: 1,
                delay: Duration::ZERO
            }
        );
    }

    #[test]
    fn budget_exhaustion_gives_up_with_the_last_error_code() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut delays = Vec::new();
        for _ in 0..3 {
            match p.decide(&not_connected(now)) {
                Action::Dial { delay, .. } => delays.push(delay.as_secs()),
                other => panic!("{other:?}"),
            }
            p.on_dial_failed(IpcError::new(IpcErrorCode::StealthFailed, "xray died"));
        }
        assert_eq!(delays, vec![1, 2, 4]);
        match p.decide(&not_connected(now)) {
            Action::GiveUp(err) => {
                assert_eq!(err.code, IpcErrorCode::StealthFailed);
                assert!(err.message.contains("after 3 attempts"), "{}", err.message);
            }
            other => panic!("expected give-up, got {other:?}"),
        }
    }

    #[test]
    fn an_unbounded_budget_never_gives_up_on_its_own() {
        let mut p = ReconnectPolicy::new(Budget {
            max_attempts: 0,
            ..budget()
        });
        assert_eq!(p.reconnect_max(), None);
        let now = Instant::now();
        for _ in 0..50 {
            assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
            p.on_dial_failed(IpcError::new(IpcErrorCode::ServerUnreachable, "x"));
        }
    }

    /// MR-2071: a dead tunnel goes only behind a block — the engage put one
    /// up, the user wants none, or a block is still in force after the engage
    /// failed. With no block at all it is held, with the kill switch's error.
    #[test]
    fn a_dead_tunnel_is_torn_down_only_behind_a_block() {
        let failed: Result<bool, String> = Err("FwpmTransactionCommit0 failed".into());
        assert_eq!(
            teardown_covered(&Ok(true), false),
            Ok(()),
            "the block is up"
        );
        assert_eq!(
            teardown_covered(&Ok(false), false),
            Ok(()),
            "the kill switch is off"
        );
        assert_eq!(
            teardown_covered(&failed, true),
            Ok(()),
            "a refresh that failed keeps the previous block in force"
        );
        let held = teardown_covered(&failed, false).expect_err("no block: held");
        assert_eq!(held, killswitch_failed_error());
        assert_eq!(held.code, IpcErrorCode::KillswitchFailed);
        assert!(held.code.retryable() && !held.code.is_hard_refusal());
    }

    /// MR-2071 with MR-773: while the kill switch cannot arm, the dead tunnel
    /// is held and its teardown asked for again on every look — before the
    /// offline pause or a dial (W1-001) — and each held teardown spends an
    /// attempt, so recovery still ends, in a give-up that names the kill
    /// switch, rather than holding the machine for good.
    #[test]
    fn a_teardown_the_kill_switch_cannot_cover_is_held_then_given_up() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        assert!(matches!(p.decide(&t), Action::TearDown { .. }));

        let mut held = not_connected(now);
        held.holds_tunnel = true;
        for spent in 1..=3 {
            assert_eq!(p.on_teardown_held(killswitch_failed_error()), spent);
            // No route off the machine changes nothing: the held tunnel first.
            held.connectivity = if spent == 1 {
                Connectivity::Offline
            } else {
                Connectivity::Online
            };
            let next = p.decide(&held);
            if spent < 3 {
                assert_eq!(
                    next,
                    Action::TearDown {
                        cause: DropCause::HandshakeStale
                    },
                    "after {spent} held"
                );
                continue;
            }
            match next {
                Action::GiveUp(err) => {
                    assert_eq!(err.code, IpcErrorCode::KillswitchFailed);
                    assert!(
                        err.message.contains("after 3 attempts")
                            && err.message.contains("kill switch could not block"),
                        "{}",
                        err.message
                    );
                    assert!(marks_give_up(err.code));
                }
                other => panic!("expected the give-up, got {other:?}"),
            }
        }
    }

    /// The kill switch arms on a later look: the teardown goes ahead, and the
    /// re-dial counts on from the held attempts. An unbounded budget holds
    /// for as long as it takes, like its dials.
    #[test]
    fn a_held_teardown_that_gets_its_block_goes_on_to_the_dial() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        assert!(matches!(p.decide(&t), Action::TearDown { .. }));
        p.on_teardown_held(killswitch_failed_error());
        assert_eq!(
            p.decide(&not_connected(now)),
            Action::Dial {
                attempt: 2,
                delay: Duration::from_secs(2)
            }
        );

        let mut unbounded = ReconnectPolicy::new(Budget {
            max_attempts: 0,
            ..budget()
        });
        let mut held = not_connected(now);
        held.holds_tunnel = true;
        for _ in 0..50 {
            unbounded.on_teardown_held(killswitch_failed_error());
            assert!(matches!(unbounded.decide(&held), Action::TearDown { .. }));
        }
    }

    #[test]
    fn hard_refusals_stop_immediately() {
        for code in [
            IpcErrorCode::DeviceLimit,
            IpcErrorCode::SubscriptionRequired,
            IpcErrorCode::MultiHopNotInPlan,
            IpcErrorCode::MultiHopSameCountry,
            IpcErrorCode::SessionExpired,
            IpcErrorCode::Revoked,
            IpcErrorCode::Evicted,
            IpcErrorCode::NotElevated,
        ] {
            let mut p = ReconnectPolicy::new(budget());
            let now = Instant::now();
            assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
            p.on_dial_failed(IpcError::new(code, "no"));
            match p.decide(&not_connected(now)) {
                Action::GiveUp(err) => assert_eq!(err.code, code),
                other => panic!("{code:?}: expected give-up, got {other:?}"),
            }
        }
    }

    /// MR-3169: a 403 the API did not write (the network in front of it) is
    /// tried again like any other connection problem, and the spent budget is
    /// a failed recovery. The API's own 403 ends auto-reconnect on the first
    /// one, as a plan refusal.
    #[test]
    fn a_403_that_is_not_the_apis_is_redialled_and_the_apis_own_is_not() {
        use crate::api::BirdoApi;
        let refused = |body: &str| {
            IpcError::from_api(&BirdoApi::classify_error_response(
                reqwest::StatusCode::FORBIDDEN,
                body,
            ))
        };
        for (foreign, code) in [
            ("", IpcErrorCode::RequestBlocked),
            (
                "<html>Just a moment...</html>",
                IpcErrorCode::RequestBlocked,
            ),
            (r#"{"message":"no"}"#, IpcErrorCode::RequestBlocked),
            // The API's own block of this network's address ends by itself.
            (
                r#"{"statusCode":403,"message":"Access denied","details":{"code":"address_blocked"}}"#,
                IpcErrorCode::AddressBlocked,
            ),
        ] {
            // As many tries as the app makes, for the longest give-up message.
            let mut p = ReconnectPolicy::new(Budget {
                max_attempts: 10,
                ..budget()
            });
            let now = Instant::now();
            for attempt in 1..=10 {
                match p.decide(&not_connected(now)) {
                    Action::Dial { attempt: got, .. } => assert_eq!(got, attempt, "{foreign}"),
                    other => panic!("{foreign}: {other:?}"),
                }
                p.on_dial_failed(refused(foreign));
            }
            match p.decide(&not_connected(now)) {
                Action::GiveUp(err) => {
                    assert_eq!(err.code, code);
                    assert!(err.message.contains("after 10 attempts"), "{}", err.message);
                    assert!(marks_give_up(err.code));
                    // Whole in both places: `IpcError::new` cuts a message at
                    // 200 characters and ends it with "...".
                    for words in [refused(foreign).message, err.message] {
                        assert!(!words.ends_with("..."), "{words}");
                        assert!(words.ends_with("use a different network."), "{words}");
                    }
                }
                other => panic!("{foreign}: expected give-up, got {other:?}"),
            }
        }
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
        p.on_dial_failed(refused(r#"{"statusCode":403,"message":"Upgrade first"}"#));
        assert!(matches!(
            p.decide(&not_connected(now)),
            Action::GiveUp(err) if err.code == IpcErrorCode::SubscriptionRequired
        ));
    }

    /// MR-1639: the retryable 503s (`psk_delivery_unavailable`,
    /// `quota_check_unavailable`, and MR-2057's `tunnel_address_unavailable`)
    /// are re-dialled, never given up on at once, and never sooner than the
    /// server's `retryAfterSeconds`. A longer backoff still wins; the budget
    /// still ends it; without a wait the plain backoff applies.
    #[test]
    fn a_retryable_refusal_is_redialled_no_sooner_than_the_server_asked() {
        use crate::api::ApiError;
        let refusals: [fn(Option<u64>) -> ApiError; 3] = [
            |retry_after_secs| ApiError::PskDeliveryUnavailable { retry_after_secs },
            |retry_after_secs| ApiError::QuotaCheckUnavailable { retry_after_secs },
            |retry_after_secs| ApiError::TunnelAddressUnavailable { retry_after_secs },
        ];
        for refusal in refusals {
            let mut p = ReconnectPolicy::new(Budget {
                max_attempts: 8,
                ..budget()
            });
            let now = Instant::now();
            let mut delays = Vec::new();
            for _ in 0..8 {
                match p.decide(&not_connected(now)) {
                    Action::Dial { delay, .. } => delays.push(delay.as_secs()),
                    other => panic!("{other:?}"),
                }
                let error = IpcError::from_api(&refusal(Some(30)));
                assert!(!error.code.is_hard_refusal());
                p.on_dial_failed(error);
            }
            // The first dial follows the drop (no refusal yet); then
            // max(backoff 2, 4, 8, 16, 32, 64→60, 60; the server's 30).
            assert_eq!(delays, vec![1, 30, 30, 30, 30, 32, 60, 60]);
            match p.decide(&not_connected(now)) {
                Action::GiveUp(err) => {
                    assert_eq!(err.code, IpcErrorCode::ServerError);
                    assert!(err.message.contains("after 8 attempts"), "{}", err.message);
                    assert!(
                        marks_give_up(err.code),
                        "a failed recovery, not a server ending"
                    );
                }
                other => panic!("expected give-up, got {other:?}"),
            }

            // No wait in the body: the plain backoff.
            let mut p = ReconnectPolicy::new(budget());
            let mut delays = Vec::new();
            for _ in 0..3 {
                match p.decide(&not_connected(now)) {
                    Action::Dial { delay, .. } => delays.push(delay.as_secs()),
                    other => panic!("{other:?}"),
                }
                p.on_dial_failed(IpcError::from_api(&refusal(None)));
            }
            assert_eq!(delays, vec![1, 2, 4]);
        }
    }

    /// Which waits each dial path honours. The connect's one automatic retry
    /// (`server_asked_to_wait`) is for a retryable `server_error` only — a
    /// rate limit is reported with its wait instead. Auto-reconnect
    /// (`retry_wait`) honours the wait of any retryable error, a 429's
    /// included (MR-1808): re-dialling inside it would only be refused again.
    /// A hard refusal names no wait at all.
    #[test]
    fn which_waits_each_dial_path_honours() {
        let s30 = Some(Duration::from_secs(30));
        let rate_limited =
            IpcError::new(IpcErrorCode::RateLimited, "slow down").with_retry_after(30);
        assert_eq!(rate_limited.server_asked_to_wait(), None);
        assert_eq!(rate_limited.retry_wait(), s30);
        let server = IpcError::new(IpcErrorCode::ServerError, "x").with_retry_after(30);
        assert_eq!(server.server_asked_to_wait(), s30);
        assert_eq!(server.retry_wait(), s30);
        let bare = IpcError::new(IpcErrorCode::ServerError, "x");
        assert_eq!(bare.server_asked_to_wait(), None);
        assert_eq!(bare.retry_wait(), None);
        let refused = IpcError::new(IpcErrorCode::DeviceLimit, "x").with_retry_after(30);
        assert_eq!(refused.retry_wait(), None);
    }

    /// MR-3654: a re-dial that meets a connect limit is made again on the
    /// plain backoff, as before. It names no wait, and the server's window is
    /// a minute. The give-up keeps the server's sentence apart, so the window
    /// can say it once, behind its own words.
    #[test]
    fn a_redial_over_a_connect_limit_backs_off_and_the_give_up_keeps_its_sentence() {
        use crate::api::BirdoApi;
        const SENTENCE: &str =
            "This server is busy. Please try again shortly or pick another location.";
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut delays = Vec::new();
        for _ in 0..3 {
            match p.decide(&not_connected(now)) {
                Action::Dial { delay, .. } => delays.push(delay.as_secs()),
                other => panic!("{other:?}"),
            }
            p.on_dial_failed(IpcError::from_api(&BirdoApi::classify_connect_error_after(
                reqwest::StatusCode::TOO_MANY_REQUESTS,
                &format!(r#"{{"statusCode":429,"message":"{SENTENCE}"}}"#),
                None,
            )));
        }
        assert_eq!(delays, vec![1, 2, 4]);
        match p.decide(&not_connected(now)) {
            Action::GiveUp(err) => {
                assert_eq!(err.code, IpcErrorCode::RateLimited);
                assert_eq!(err.server_sentence.as_deref(), Some(SENTENCE));
                assert_eq!(
                    err.message,
                    format!("BirdoVPN stopped reconnecting after 3 attempts. {SENTENCE}")
                );
                assert!(marks_give_up(err.code));
            }
            other => panic!("expected the give-up, got {other:?}"),
        }
    }

    /// MR-1808: a re-dial answered 429, or a busy 5xx, with `Retry-After` is
    /// re-dialled no sooner than the server asked — through the client's real
    /// classification. It used to re-dial on the plain backoff (2 s, 4 s, …),
    /// spending the budget against a server that had said when to come back.
    #[test]
    fn a_rate_limited_or_busy_redial_waits_for_retry_after() {
        use crate::api::BirdoApi;
        use reqwest::StatusCode;
        for (status, body) in [
            (
                StatusCode::TOO_MANY_REQUESTS,
                r#"{"statusCode":429,"message":"ThrottlerException: Too Many Requests"}"#,
            ),
            (StatusCode::SERVICE_UNAVAILABLE, ""),
            (
                StatusCode::BAD_GATEWAY,
                r#"{"statusCode":502,"message":"Bad gateway"}"#,
            ),
        ] {
            let mut p = ReconnectPolicy::new(budget());
            let now = Instant::now();
            let mut delays = Vec::new();
            for _ in 0..3 {
                match p.decide(&not_connected(now)) {
                    Action::Dial { delay, .. } => delays.push(delay.as_secs()),
                    other => panic!("{other:?}"),
                }
                let error = IpcError::from_api(&BirdoApi::classify_error_response_after(
                    status,
                    body,
                    Some(45),
                ));
                assert!(!error.code.is_hard_refusal(), "{status}");
                p.on_dial_failed(error);
            }
            // The first dial follows the drop; then max(backoff 2, 4; the
            // server's 45).
            assert_eq!(delays, vec![1, 45, 45], "{status}");
        }
    }

    /// The 426 latch (W1 section (b)): recovery stops; a live tunnel is left
    /// alone, a dead one ends in `upgrade_required`.
    #[test]
    fn the_upgrade_floor_stops_recovery() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.upgrade_blocked = true;
        assert_eq!(p.decide(&t), Action::Halt);
        let mut t = not_connected(now);
        t.upgrade_blocked = true;
        match p.decide(&t) {
            Action::GiveUp(err) => assert_eq!(err.code, IpcErrorCode::UpgradeRequired),
            other => panic!("{other:?}"),
        }
    }

    /// User disconnect during reconnect: `end_session` clears the target (and
    /// stops the loop); nothing is dialled for a session nobody wants.
    #[test]
    fn no_target_means_no_dial() {
        let mut p = ReconnectPolicy::new(budget());
        let mut t = not_connected(Instant::now());
        t.has_target = false;
        t.holds_tunnel = true;
        assert_eq!(p.decide(&t), Action::Idle);
    }

    #[test]
    fn busy_states_are_left_to_their_owner() {
        let mut p = ReconnectPolicy::new(budget());
        let mut t = tick(Instant::now(), Observed::Busy);
        t.holds_tunnel = true;
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        assert_eq!(p.decide(&t), Action::Idle);
    }

    #[test]
    fn recovery_resets_the_episode() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
        p.on_dial_failed(IpcError::new(IpcErrorCode::ServerUnreachable, "x"));
        assert!(matches!(
            p.decide(&not_connected(now)),
            Action::Dial { attempt: 2, .. }
        ));
        assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Recovered);
        assert_eq!(p.attempts(), 0);
        assert_eq!(p.last_error(), None);
        assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Idle);
    }

    /// iOS breaker parity: a session that keeps dying after reconnecting is
    /// not re-dialled a fifth time inside the window.
    #[test]
    fn the_breaker_trips_on_repeated_drops_inside_the_window() {
        let mut p = ReconnectPolicy::new(budget());
        let start = Instant::now();
        for i in 0..BREAKER_DROPS as u64 {
            let now = start + Duration::from_secs(60 * i);
            let mut t = tick(now, Observed::Connected);
            t.liveness = Liveness::Dead(DropCause::HandshakeStale);
            assert!(matches!(p.decide(&t), Action::TearDown { .. }));
            let next = p.decide(&not_connected(now));
            if (i as usize) + 1 < BREAKER_DROPS {
                assert!(matches!(next, Action::Dial { .. }), "drop {i}: {next:?}");
                assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Recovered);
            } else {
                match next {
                    Action::GiveUp(err) => {
                        assert_eq!(err.code, IpcErrorCode::ServerUnreachable);
                        assert!(err.message.contains("keeps dropping"));
                    }
                    other => panic!("expected the breaker to trip, got {other:?}"),
                }
            }
        }
    }

    #[test]
    fn drops_outside_the_window_and_path_changes_do_not_trip_the_breaker() {
        let mut p = ReconnectPolicy::new(budget());
        let start = Instant::now();
        for i in 0..8u64 {
            let now = start + BREAKER_WINDOW * (i as u32) + Duration::from_secs(1);
            let mut t = tick(now, Observed::Connected);
            t.liveness = Liveness::Dead(DropCause::HandshakeStale);
            assert!(matches!(p.decide(&t), Action::TearDown { .. }));
            assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
            assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Recovered);
        }
        let now = start;
        for _ in 0..8 {
            let mut t = tick(now, Observed::Connected);
            t.liveness = Liveness::Dead(DropCause::PathChanged);
            assert!(matches!(p.decide(&t), Action::TearDown { .. }));
            // A moved path is re-dialled without backoff.
            assert_eq!(
                p.decide(&not_connected(now)),
                Action::Dial {
                    attempt: 1,
                    delay: Duration::ZERO
                }
            );
            assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Recovered);
        }
    }

    /// REVIEW-WIN2-005: a laptop on flaky Wi-Fi, four drops in ten minutes.
    /// A tunnel declared dead while there was no route off the machine is a
    /// local outage: it never trips the breaker, and the next decision waits
    /// for the network instead of dialling into nothing.
    #[test]
    fn local_outages_never_trip_the_breaker() {
        let mut p = ReconnectPolicy::new(budget());
        let start = Instant::now();
        for i in 0..(BREAKER_DROPS as u64 * 2) {
            let now = start + Duration::from_secs(60 * i);
            let mut t = tick(now, Observed::Connected);
            t.connectivity = Connectivity::Offline;
            t.liveness = Liveness::Dead(DropCause::HandshakeStale);
            assert_eq!(
                p.decide(&t),
                Action::TearDown {
                    cause: DropCause::NetworkLost
                },
                "drop {i}"
            );
            let mut gone = not_connected(now);
            gone.connectivity = Connectivity::Offline;
            assert_eq!(p.decide(&gone), Action::PauseOffline { attempt: 1 });
            // The Wi-Fi is back: at once, a full budget.
            assert_eq!(
                p.decide(&not_connected(now)),
                Action::Dial {
                    attempt: 1,
                    delay: Duration::ZERO
                }
            );
            assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Recovered);
        }
    }

    /// The same drops with a route up ARE the node's: the breaker still
    /// trips on them (iOS parity is unchanged).
    #[test]
    fn a_dead_peer_with_a_route_up_still_counts() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        assert_eq!(
            p.decide(&t),
            Action::TearDown {
                cause: DropCause::HandshakeStale
            }
        );
    }

    /// WIN-FIX-3 P0: a packet path that stopped running is torn down and
    /// re-dialled at once — the node did nothing wrong, so the breaker never
    /// hears of a one-off. Two inside the window, over and over, stay that
    /// (WIN3-007 narrowed "however often it happens" to this).
    #[test]
    fn a_stalled_packet_path_redials_at_once_and_never_trips_the_breaker() {
        let mut p = ReconnectPolicy::new(budget());
        let start = Instant::now();
        for i in 0..(BREAKER_DROPS as u32 * 2) {
            let now = start + (BREAKER_WINDOW / 2 + Duration::from_secs(1)) * i;
            let mut t = tick(now, Observed::Connected);
            t.liveness = Liveness::Dead(DropCause::PacketPathStalled);
            assert_eq!(
                p.decide(&t),
                Action::TearDown {
                    cause: DropCause::PacketPathStalled
                }
            );
            assert_eq!(
                p.decide(&not_connected(now)),
                Action::Dial {
                    attempt: 1,
                    delay: Duration::ZERO
                },
                "stall {i}"
            );
            assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Recovered);
        }
        assert!(!asks_the_old_key(DropCause::PacketPathStalled));
    }

    /// Two lost routes are re-dialled at once, the next ones after the
    /// backoff, and the last of [`LOST_ROUTES`] inside the window ends the
    /// session, by a code that names no cause. Lost routes further apart never
    /// add up, nor do they with other drops.
    #[test]
    fn the_last_lost_route_of_the_window_ends_the_session() {
        type Next = Result<Duration, IpcErrorCode>;
        const AT_ONCE: Next = Ok(Duration::ZERO);
        // A drop, and what comes of it: the dial's delay, or how it ended.
        fn after(p: &mut ReconnectPolicy, now: Instant, cause: DropCause) -> Next {
            let mut t = tick(now, Observed::Connected);
            t.liveness = Liveness::Dead(cause);
            assert_eq!(p.decide(&t), Action::TearDown { cause });
            match p.decide(&not_connected(now)) {
                Action::Dial { delay, .. } => {
                    let up = p.decide(&tick(now, Observed::Connected));
                    assert_eq!(up, Action::Recovered);
                    Ok(delay)
                }
                Action::GiveUp(error) => Err(error.code),
                other => panic!("{other:?}"),
            }
        }
        let (lost, stale) = (DropCause::RouteLost, DropCause::HandshakeStale);
        let start = Instant::now();
        let at = |s: u64| start + Duration::from_secs(s);

        // Written out, not taken from the constant: off Windows an end at the
        // third loss would lift the kill switch's block with it.
        let wait: Next = Ok(budget().initial_delay);
        let mut all = vec![AT_ONCE; 2];
        if !cfg!(target_os = "windows") {
            all.extend([wait; 3]);
        }
        all.push(Err(IpcErrorCode::Unknown));
        let mut p = ReconnectPolicy::new(budget());
        for (n, next) in (0..).zip(all) {
            assert_eq!(after(&mut p, at(20 * n), lost), next, "after loss {n}");
        }

        // Six of them, never three inside ten minutes.
        let mut p = ReconnectPolicy::new(budget());
        for n in 0..6 {
            assert_eq!(after(&mut p, at(301 * n), lost), AT_ONCE, "loss {n}");
        }

        // Two of them beside three other drops; the fourth of those ends it.
        let mut p = ReconnectPolicy::new(budget());
        for cause in [lost, stale, lost, stale, stale] {
            assert!(after(&mut p, start, cause).is_ok(), "{cause:?}");
        }
        let ended = Err(IpcErrorCode::ServerUnreachable);
        assert_eq!(after(&mut p, start, stale), ended);

        assert!(!asks_the_old_key(lost));
    }

    /// WIN3-007: a stall that recurs — the third inside the breaker's window —
    /// waits out the backoff and counts toward the breaker, which then ends
    /// the cycle instead of rebuilding the tunnel every 10-15 s for ever.
    #[test]
    fn a_recurring_stall_backs_off_and_trips_the_breaker() {
        let mut p = ReconnectPolicy::new(budget());
        let start = Instant::now();
        let mut stall = |i: u64| {
            let now = start + Duration::from_secs(15 * i);
            let mut t = tick(now, Observed::Connected);
            t.liveness = Liveness::Dead(DropCause::PacketPathStalled);
            assert!(matches!(p.decide(&t), Action::TearDown { .. }));
            let next = p.decide(&not_connected(now));
            if matches!(next, Action::Dial { .. }) {
                assert_eq!(p.decide(&tick(now, Observed::Connected)), Action::Recovered);
            }
            next
        };
        for i in 0..(RECURRING_STALLS as u64 - 1) {
            assert_eq!(
                stall(i),
                Action::Dial {
                    attempt: 1,
                    delay: Duration::ZERO
                }
            );
        }
        let counted = RECURRING_STALLS as u64 - 1;
        for i in counted..counted + BREAKER_DROPS as u64 - 1 {
            assert_eq!(
                stall(i),
                Action::Dial {
                    attempt: 1,
                    delay: budget().initial_delay
                },
                "stall {i}"
            );
        }
        match stall(counted + BREAKER_DROPS as u64 - 1) {
            Action::GiveUp(err) => assert!(err.message.contains("keeps dropping")),
            other => panic!("expected the breaker to trip, got {other:?}"),
        }
    }

    /// The liveness check's view of the link: offline skips the fast rule,
    /// and coming back re-proves the path once.
    #[test]
    fn the_link_reports_loss_and_return_once() {
        let mut link = LocalLink::default();
        assert_eq!(link.observe(Connectivity::Online), LinkState::Online);
        assert_eq!(link.observe(Connectivity::Offline), LinkState::Offline);
        assert_eq!(link.observe(Connectivity::Offline), LinkState::Offline);
        assert_eq!(link.observe(Connectivity::Online), LinkState::Returned);
        assert_eq!(link.observe(Connectivity::Online), LinkState::Online);
        // A platform with no route signal is never "offline".
        assert_eq!(link.observe(Connectivity::Unknown), LinkState::Online);
    }

    #[test]
    fn liveness_follows_handshake_age() {
        let s = Duration::from_secs;
        // Grace: nothing is judged in the first minute.
        assert_eq!(liveness(s(30), s(500), None), Liveness::Healthy);
        assert_eq!(liveness(s(600), s(100), None), Liveness::Healthy);
        assert_eq!(liveness(s(600), s(160), None), Liveness::Nudge);
        assert_eq!(
            liveness(s(600), s(181), None),
            Liveness::Dead(DropCause::HandshakeStale)
        );
    }

    #[test]
    fn a_resume_must_be_reproven_within_the_window() {
        let s = Duration::from_secs;
        // No handshake since the resume 4 s ago: keep asking.
        assert_eq!(liveness(s(900), s(40), Some(s(4))), Liveness::Nudge);
        // Still none after the window: the path is broken.
        assert_eq!(
            liveness(s(900), s(40), Some(s(10))),
            Liveness::Dead(DropCause::PathChanged)
        );
        // A handshake 2 s ago, after the resume 4 s ago: proven, and the normal
        // rules apply again (even inside the grace period).
        assert_eq!(liveness(s(10), s(2), Some(s(4))), Liveness::Healthy);
    }

    /// Interface loss (2026-10-07): the relay keeps initiating handshakes of
    /// its own while our sends all fail, and boringtun's age reads 1 s. Inside
    /// a re-prove window that must not count: only the relay's answer to an
    /// initiation of ours (40 s ago here) does, and the window ends in a dead
    /// path. Outside a window nothing changes.
    #[test]
    fn a_reprove_window_is_closed_only_by_an_answer_to_our_initiation() {
        let s = Duration::from_secs;
        let (age, proof) = (s(1), s(40));
        let judged = judged_age(age, proof, true);
        assert_eq!(judged, s(40));
        assert_eq!(liveness(s(900), judged, Some(s(4))), Liveness::Nudge);
        assert_eq!(
            liveness(s(900), judged, Some(s(10))),
            Liveness::Dead(DropCause::PathChanged)
        );
        // The relay answered ours 2 s into a 4 s window: proven.
        assert_eq!(judged_age(age, s(2), true), s(2));
        assert_eq!(
            liveness(s(900), judged_age(age, s(2), true), Some(s(4))),
            Liveness::Healthy
        );
        // No window open: boringtun's age, as before.
        assert_eq!(judged_age(age, proof, false), age);
        assert_eq!(judged_age(s(181), s(5), false), s(181));
    }

    /// Interface loss: heartbeats failing on the network ask the tunnel to
    /// prove itself — from the second in a row, with a route, and once per
    /// window. They never tear anything down by themselves.
    #[test]
    fn heartbeat_misses_open_one_reprove_window() {
        let online = Connectivity::Online;
        assert!(!heartbeat_reprove(0, online, LinkState::Online, false));
        assert!(!heartbeat_reprove(1, online, LinkState::Online, false));
        assert!(heartbeat_reprove(2, online, LinkState::Online, false));
        assert!(heartbeat_reprove(5, online, LinkState::Returned, false));
        assert!(
            !heartbeat_reprove(2, Connectivity::Offline, LinkState::Offline, false),
            "no route off the machine: the offline pause covers it"
        );
        assert!(
            !heartbeat_reprove(2, online, LinkState::Online, true),
            "a window is already open"
        );
        assert_eq!(HEARTBEAT_MISSES_TO_REPROVE, 2);
    }

    /// Review of #254: with no route signal (`Unknown`, as macOS reported
    /// before MR-688, which `LocalLink` reads as online) a Wi-Fi drop could
    /// not be told from a dead tunnel. Missed heartbeats there must never open
    /// a re-prove window — it would fail mid-outage and re-dial as
    /// `PathChanged`, with no backoff and no breaker, spending the retry budget
    /// before the network is back.
    #[test]
    fn no_route_signal_never_reproves_on_missed_heartbeats() {
        let mut link = LocalLink::default();
        let state = link.observe(Connectivity::Unknown);
        assert_eq!(state, LinkState::Online, "Unknown reads as online...");
        for misses in [2, 3, 10, u32::MAX] {
            assert!(
                !heartbeat_reprove(misses, Connectivity::Unknown, state, false),
                "...so the re-prove needs the signal itself ({misses} misses)"
            );
        }
    }

    /// Interface loss: a socket the OS keeps refusing is rebuilt exactly once
    /// however many ticks see it broken; refused again inside the settle
    /// window, the tunnel is declared dead — one re-dial, not a rebuild
    /// storm.
    #[test]
    fn a_broken_send_path_is_rebuilt_once_then_escalated() {
        let s = Duration::from_secs;
        let t0 = Instant::now();
        let mut repair = SendPathRepair::default();
        assert_eq!(repair.observe(false, false, t0), SendPathVerdict::Fine);

        // Every 5 s tick inside the settle window sees the path broken.
        let ticks = REBUILD_SETTLE.as_secs() / 5;
        let verdicts: Vec<SendPathVerdict> = (0..ticks)
            .map(|tick| repair.observe(true, false, t0 + s(5 * tick)))
            .collect();
        assert_eq!(verdicts[0], SendPathVerdict::Rebuild);
        assert!(
            verdicts[1..]
                .iter()
                .all(|v| *v == SendPathVerdict::Escalate),
            "{verdicts:?}"
        );
        // (An escalation tears the tunnel down, and the next tunnel starts
        // with a fresh repair record.) A later episode, past the settle
        // window — another Wi-Fi drop an hour on — is rebuilt once again.
        assert_eq!(
            repair.observe(true, false, t0 + s(3600)),
            SendPathVerdict::Rebuild
        );
        assert_eq!(
            repair.observe(true, false, t0 + s(3605)),
            SendPathVerdict::Escalate
        );
    }

    /// No route off the machine: nothing to rebuild onto, whatever the
    /// sends say — the link's return rebuilds instead. A rebuild the loop did
    /// for that return (or a resume, or a roam) is the one rebuild.
    #[test]
    fn the_send_path_rule_waits_offline_and_counts_other_rebuilds() {
        let s = Duration::from_secs;
        let t0 = Instant::now();
        let mut repair = SendPathRepair::default();
        for tick in 0..10u64 {
            assert_eq!(
                repair.observe(true, true, t0 + s(5 * tick)),
                SendPathVerdict::Fine
            );
        }
        let back = t0 + s(60);
        repair.rebuilt(back);
        assert_eq!(
            repair.observe(false, false, back + s(5)),
            SendPathVerdict::Fine
        );
        assert_eq!(
            repair.observe(true, false, back + s(10)),
            SendPathVerdict::Escalate,
            "refused again on the rebuilt socket: re-dial"
        );
    }

    #[test]
    fn a_different_default_route_needs_a_rebind_and_no_route_does_not() {
        assert!(needs_rebind(Some(&(1, 7)), Some(&(2, 7))));
        assert!(needs_rebind(Some(&(1, 7)), Some(&(1, 9))));
        assert!(!needs_rebind(Some(&(1, 7)), Some(&(1, 7))));
        assert!(!needs_rebind(Some(&(1, 7)), None));
        assert!(!needs_rebind::<(u8, u8)>(None, Some(&(1, 7))));
    }

    fn heartbeat(json: &str) -> HeartbeatResponse {
        serde_json::from_str(json).unwrap()
    }

    /// birdo-web #590, all three shapes, and today's server.
    #[test]
    fn heartbeat_answers_decide_the_session() {
        assert_eq!(
            heartbeat_verdict(&heartbeat(r#"{"valid":true}"#)),
            HeartbeatVerdict::Fine
        );
        assert_eq!(
            heartbeat_verdict(&heartbeat(r#"{"valid":true,"serverOnline":false}"#)),
            HeartbeatVerdict::ServerGoingOffline
        );
        // No reason given (an old server): over, with no stated cause.
        match heartbeat_verdict(&heartbeat(r#"{"valid":false,"message":"Session ended"}"#)) {
            HeartbeatVerdict::End(e) => assert_eq!(e, session_lost_error()),
            other => panic!("{other:?}"),
        }
        // MR-2333: another device took the slot. Its own code and sentence
        // (not the reply's "not found" one), and like a revocation it ends the
        // session for good: no retry, the block released, not a give-up.
        match heartbeat_verdict(&heartbeat(
            r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect.","reason":"evicted"}"#,
        )) {
            HeartbeatVerdict::End(e) => {
                assert_eq!(e, evicted_error());
                assert_eq!(e.message, EVICTED_MESSAGE);
                assert!(!e.retryable);
                assert!(e.code.is_hard_refusal());
                assert!(!give_up_keeps_block(e.code, true));
                assert!(!marks_give_up(e.code));
            }
            other => panic!("{other:?}"),
        }
        // MR-2369: housekeeping's `reaped` is rebuilt quietly (the probe
        // re-dials it too); once the cap is spent it ends as `session_lost`.
        let reaped = heartbeat(REAPED_REPLY);
        assert_eq!(
            heartbeat_verdict(&reaped),
            HeartbeatVerdict::Rebuild {
                ending: session_lost_error(),
                moves: false,
            }
        );
        assert_eq!(after_teardown(Some(&reaped), true), None);
        assert!(
            !server_left(Some(&reaped)),
            "a reap re-dials the same server"
        );
        // MR-2390: a drained server's `server_offline` is rebuilt quietly
        // too, on the same cap, but on ANOTHER server: the backend refuses a
        // connect to it while it is not ONLINE. Past the cap it ends as
        // unavailable, not as a revocation, and not as a give-up.
        match heartbeat_verdict(&heartbeat(DRAINED_REPLY)) {
            HeartbeatVerdict::Rebuild { ending, moves } => {
                assert!(moves, "the rebuild moves off the drained server");
                assert_eq!(ending, server_left_error());
                assert_eq!(ending.code, IpcErrorCode::ServerUnavailable);
                assert!(!ending.code.is_hard_refusal());
            }
            other => panic!("a drained server's key was not rebuilt elsewhere: {other:?}"),
        }
        // `revoked` keeps its code and the server's sentence.
        match heartbeat_verdict(&heartbeat(
            r#"{"valid":false,"serverOnline":false,"message":"Connection has been revoked. Please reconnect.","reason":"revoked"}"#,
        )) {
            HeartbeatVerdict::End(e) => {
                assert_eq!(e.code, IpcErrorCode::Revoked);
                assert_eq!(e.message, "Connection has been revoked. Please reconnect.");
            }
            other => panic!("{other:?}"),
        }
        // Inside the grace window: a warning, and the tunnel stays.
        assert_eq!(
            heartbeat_verdict(&heartbeat(
                r#"{"valid":true,"quotaExceeded":true,"quotaGraceEndsAt":"2026-10-01T12:15:00Z","quotaGraceSecondsRemaining":540,"message":"Free data allowance used"}"#
            )),
            HeartbeatVerdict::QuotaGrace {
                seconds_remaining: Some(540)
            }
        );
        assert_eq!(
            heartbeat_verdict(&heartbeat(
                r#"{"valid":true,"quotaExceeded":true,"quotaGraceSecondsRemaining":"soon"}"#
            )),
            HeartbeatVerdict::QuotaGrace {
                seconds_remaining: None
            }
        );
        // After it: terminal, and not a revocation.
        for after in [
            r#"{"valid":false,"quotaExceeded":true,"reason":"quota_exceeded","message":"x"}"#,
            r#"{"valid":false,"reason":"quota_exceeded"}"#,
        ] {
            match heartbeat_verdict(&heartbeat(after)) {
                HeartbeatVerdict::End(e) => {
                    assert_eq!(e.code, IpcErrorCode::QuotaExceeded);
                    assert!(!e.retryable);
                    assert!(e.code.is_hard_refusal());
                }
                other => panic!("{other:?}"),
            }
        }
    }

    /// The probe of the old key after a teardown, every row of the table,
    /// against the replies birdo-web sends today (no `reason` except the
    /// quota's) and after WEB-HB (a `reason` on every reply).
    #[test]
    fn the_old_keys_answer_decides_between_ending_and_re_dialling() {
        let ends = |json: &str, alive: bool| after_teardown(Some(&heartbeat(json)), alive);

        // No answer (offline, timed out): never delays a recovery.
        assert_eq!(after_teardown(None, true), None);
        // The key lives: the path failed, not the session.
        for live in [
            r#"{"valid":true,"serverOnline":true,"reason":"ok"}"#,
            r#"{"valid":true,"serverOnline":false,"reason":"server_offline"}"#,
            r#"{"valid":true,"quotaExceeded":true,"quotaGraceSecondsRemaining":60}"#,
            r#"{"valid":true}"#,
        ] {
            assert_eq!(ends(live, true), None, "{live}");
        }
        // The server ended it: stop, whatever the timing.
        for (gone, code) in [
            (
                r#"{"valid":false,"serverOnline":false,"reason":"evicted"}"#,
                IpcErrorCode::Evicted,
            ),
            (
                r#"{"valid":false,"serverOnline":false,"reason":"revoked"}"#,
                IpcErrorCode::Revoked,
            ),
            (
                r#"{"valid":false,"serverOnline":true,"quotaExceeded":true,"reason":"quota_exceeded","message":"x"}"#,
                IpcErrorCode::QuotaExceeded,
            ),
        ] {
            for alive in [true, false] {
                let err = ends(gone, alive).unwrap_or_else(|| panic!("{gone}: re-dialled"));
                assert_eq!(err.code, code, "{gone}");
                assert!(!give_up_keeps_block(err.code, true), "{gone}");
                assert!(!marks_give_up(err.code), "{gone}");
            }
        }
        // Reaped or drained: a re-dial is what the server expects.
        for redial in [
            r#"{"valid":false,"serverOnline":false,"reason":"reaped"}"#,
            r#"{"valid":false,"serverOnline":false,"reason":"server_offline"}"#,
        ] {
            assert_eq!(ends(redial, true), None, "{redial}");
        }
        // MR-2390: ...and when the server left the pool (drained, deleted,
        // or still listed but not ONLINE), on ANOTHER server. Every other
        // answer, and no answer, re-dials the same one.
        let left = |json: &str| server_left(Some(&heartbeat(json)));
        for gone in [
            r#"{"valid":false,"serverOnline":false,"reason":"server_offline"}"#,
            r#"{"valid":true,"serverOnline":false,"reason":"server_offline"}"#,
            r#"{"valid":true,"quotaExceeded":true,"quotaGraceSecondsRemaining":60,"reason":"server_offline"}"#,
        ] {
            assert!(left(gone), "{gone}");
            assert_eq!(ends(gone, true), None, "{gone}");
        }
        assert!(!server_left(None));
        for stays in [
            r#"{"valid":true,"serverOnline":true,"reason":"ok"}"#,
            r#"{"valid":true,"serverOnline":false}"#,
            r#"{"valid":false,"serverOnline":false,"reason":"reaped"}"#,
            r#"{"valid":false,"serverOnline":false,"reason":"not_found"}"#,
            r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect."}"#,
        ] {
            assert!(!left(stays), "{stays}");
        }
        // Not found — and today's server, which says only "not found": taken
        // from a device that was just checking in, reaped from one that was
        // not (or slept).
        for unknown in [
            r#"{"valid":false,"serverOnline":false,"reason":"not_found"}"#,
            r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect."}"#,
            r#"{"valid":false,"serverOnline":false,"reason":"something_newer"}"#,
        ] {
            assert_eq!(
                ends(unknown, true).map(|e| e.code),
                Some(IpcErrorCode::SessionLost),
                "{unknown}"
            );
            assert_eq!(ends(unknown, false), None, "{unknown}");
        }
    }

    /// The eviction ping-pong, end to end through the policy: device A is
    /// evicted by B on a one-device plan. A's dead tunnel is torn down, the
    /// old key answers that it was taken, and A stops — no re-dial, so B is
    /// never evicted back.
    #[test]
    fn an_evicted_device_stops_instead_of_evicting_the_other_one_back() {
        let mut p = ReconnectPolicy::new(budget());
        // An hour ahead: "N s ago" must not reach before boot (a Windows Instant counts
        // from boot, and a fresh CI runner has been up for less than the 5-minute window).
        let now = Instant::now() + Duration::from_secs(3600);
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        let Action::TearDown { cause } = p.decide(&t) else {
            panic!("expected a teardown");
        };
        assert!(asks_the_old_key(cause));
        let alive = recently_alive(
            Some(moment(now - Duration::from_secs(25), wall(), 0)),
            now,
            moment(now, wall() + Duration::from_secs(25), 0),
        );
        let verdict = after_teardown(
            Some(&heartbeat(
                r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect."}"#,
            )),
            alive,
        );
        assert_eq!(verdict.map(|e| e.code), Some(IpcErrorCode::SessionLost));
        // Only a dead peer is worth the question.
        for other in [
            DropCause::PathChanged,
            DropCause::NetworkLost,
            DropCause::TransportDied,
            DropCause::ServerReleased,
        ] {
            assert!(!asks_the_old_key(other), "{other:?}");
        }
    }

    /// Any wall-clock time: 2033-05-18T03:33:20Z.
    fn wall() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(2_000_000_000)
    }

    fn moment(at: Instant, wall: SystemTime, resumes: u64) -> Moment {
        Moment { at, wall, resumes }
    }

    #[test]
    fn alive_means_confirmed_within_the_reap_window_and_no_sleep_since() {
        // An hour ahead: "N s ago" must not reach before boot (a Windows Instant counts
        // from boot, and a fresh CI runner has been up for less than the 5-minute window).
        let now = Instant::now() + Duration::from_secs(3600);
        let s = Duration::from_secs;
        let ago = |n| Some(moment(now - s(n), wall() - s(n), 4));
        let read = moment(now, wall(), 4);
        assert!(recently_alive(ago(30), now, read));
        assert!(recently_alive(ago(299), now, read));
        assert!(!recently_alive(ago(300), now, read));
        assert!(
            !recently_alive(ago(30), now, moment(now, wall(), 5)),
            "a resume since"
        );
        assert!(!recently_alive(None, now, read));
    }

    /// Both clocks count: 30 s by `Instant` and half an hour by the wall clock
    /// is half an hour of silence. Together they add up to the window, a wall
    /// clock set back changes nothing, and what passed between the look
    /// (`now`) and the reading is not counted twice.
    #[test]
    fn time_only_the_wall_clock_counted_is_silence_too() {
        let now = Instant::now() + Duration::from_secs(3600);
        let s = Duration::from_secs;
        let alive = Some(moment(now - s(30), wall(), 0));
        let after = |n| recently_alive(alive, now, moment(now, wall() + s(n), 0));
        assert!(after(30), "both clocks agree");
        assert!(after(299), "just inside the window");
        assert!(!after(300), "30 s counted, 270 s not");
        assert!(!after(30 * 60), "half an hour");
        assert!(
            recently_alive(alive, now, moment(now, wall() - s(3600), 0)),
            "set back an hour"
        );
        // A slow teardown: both clocks ran for another 280 s.
        assert!(recently_alive(
            alive,
            now,
            moment(now + s(280), wall() + s(310), 0)
        ));
    }

    /// Always-on releases its block only for an ending the server
    /// states. A reply that gives no reason (`not_found`, none at all, or one
    /// this build does not know) is none, on either path that reads it: the
    /// session ends with no re-dial and the block stays up. Without always-on
    /// it is released, as for every session that is over.
    #[test]
    fn always_on_keeps_its_block_unless_the_server_states_the_ending() {
        for reply in [
            r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect.","reason":"not_found"}"#,
            r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect."}"#,
            r#"{"valid":false,"serverOnline":false,"reason":"something_newer"}"#,
        ] {
            let answer = heartbeat(reply);
            let probe = after_teardown(Some(&answer), true)
                .unwrap_or_else(|| panic!("the probe re-dialled: {reply}"));
            let HeartbeatVerdict::End(live) = heartbeat_verdict(&answer) else {
                panic!("the check-in did not end it: {reply}");
            };
            for ending in [probe, live] {
                assert!(give_up_keeps_block(ending.code, true), "{reply}");
                assert!(!give_up_keeps_block(ending.code, false), "{reply}");
                assert!(ending.code.is_hard_refusal(), "{reply}");
                assert!(!ending.retryable, "{reply}");
            }
        }
        for stated in [
            r#"{"valid":false,"serverOnline":false,"reason":"revoked"}"#,
            r#"{"valid":false,"serverOnline":false,"reason":"evicted"}"#,
            r#"{"valid":false,"serverOnline":false,"quotaExceeded":true,"reason":"quota_exceeded"}"#,
        ] {
            let answer = heartbeat(stated);
            let probe = after_teardown(Some(&answer), true).expect(stated);
            assert!(!give_up_keeps_block(probe.code, true), "{stated}");
        }
    }

    #[test]
    fn a_used_up_allowance_releases_the_block_even_in_lockdown() {
        assert!(!give_up_keeps_block(IpcErrorCode::QuotaExceeded, true));
        assert!(!give_up_keeps_block(IpcErrorCode::QuotaExceeded, false));
    }

    /// REVIEW-WIN2-002, the path #590 really takes on Windows: the heartbeat's
    /// answer is lost with the removed peer, the dead tunnel is torn down, and
    /// the FIRST re-dial is refused with `quotaExceeded`. Recovery ends there
    /// — no second dial, no backoff — with the allowance's own code, the block
    /// released even under lockdown, and no "stopped reconnecting" mark.
    #[test]
    fn a_quota_refusal_on_the_re_dial_ends_the_session_at_once() {
        let mut p = ReconnectPolicy::new(Budget {
            max_attempts: 10,
            ..budget()
        });
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        assert!(matches!(p.decide(&t), Action::TearDown { .. }));
        assert!(matches!(
            p.decide(&not_connected(now)),
            Action::Dial { attempt: 1, .. }
        ));
        p.on_dial_failed(crate::commands::ipc_error::IpcError::connect_refused(
            "Free-tier data limit reached",
            true,
            None,
        ));
        match p.decide(&not_connected(now)) {
            Action::GiveUp(err) => {
                assert_eq!(err.code, IpcErrorCode::QuotaExceeded);
                assert_eq!(p.attempts(), 1, "no second dial");
                assert!(!give_up_keeps_block(err.code, true));
                assert!(!marks_give_up(err.code));
            }
            other => panic!("expected the session to end, got {other:?}"),
        }
    }

    /// MR-2229: under always-on lockdown an `account_restricted` refusal on the
    /// re-dial ends the recovery on the FIRST attempt and RELEASES the block;
    /// before, it read as `server_unavailable` (retryable), spent the budget
    /// and then kept the machine offline behind its own firewall.
    #[test]
    fn an_account_restriction_on_the_re_dial_ends_it_at_once_and_releases_lockdown() {
        assert!(server_ended(IpcErrorCode::AccountRestricted));
        assert!(!give_up_keeps_block(IpcErrorCode::AccountRestricted, true));
        let mut p = ReconnectPolicy::new(Budget {
            max_attempts: 10,
            ..budget()
        });
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::HandshakeStale);
        assert!(matches!(p.decide(&t), Action::TearDown { .. }));
        assert!(matches!(
            p.decide(&not_connected(now)),
            Action::Dial { attempt: 1, .. }
        ));
        p.on_dial_failed(crate::commands::ipc_error::IpcError::connect_refused(
            "New free-plan connections on this account are paused.",
            false,
            Some("account_restricted"),
        ));
        match p.decide(&not_connected(now)) {
            Action::GiveUp(err) => {
                assert_eq!(err.code, IpcErrorCode::AccountRestricted);
                assert_eq!(p.attempts(), 1, "no second dial");
                assert!(!give_up_keeps_block(err.code, true));
                assert!(
                    !marks_give_up(err.code),
                    "its own banner, not 'keeps dropping'"
                );
            }
            other => panic!("expected the session to end, got {other:?}"),
        }
    }

    const REAPED_REPLY: &str = r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect.","reason":"reaped"}"#;
    const DRAINED_REPLY: &str = r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect.","reason":"server_offline"}"#;

    /// MR-2369: a key the server released on a live check-in is rebuilt at
    /// once, never counted toward the breaker, and its old key is not asked
    /// again (the answer is in hand). The breaker cannot be what stops it:
    /// the cap is.
    #[test]
    fn a_released_key_is_rebuilt_at_once_without_the_breaker() {
        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now() + Duration::from_secs(3600);
        for i in 0..(BREAKER_DROPS + 2) {
            let at = now + Duration::from_secs(i as u64);
            let mut t = tick(at, Observed::Connected);
            t.liveness = Liveness::Dead(DropCause::ServerReleased);
            let Action::TearDown { cause } = p.decide(&t) else {
                panic!("expected a teardown");
            };
            assert_eq!(cause, DropCause::ServerReleased);
            assert!(!asks_the_old_key(cause));
            match p.decide(&not_connected(at)) {
                Action::Dial { delay, .. } => assert!(delay.is_zero(), "{delay:?}"),
                other => panic!("drop {i}: expected an immediate re-dial, got {other:?}"),
            }
            assert!(matches!(
                p.decide(&tick(at, Observed::Connected)),
                Action::Recovered
            ));
        }
    }

    /// MR-2369, the cap: a server that reaps every new key, a few minutes
    /// after each re-dial, gets exactly [`QUIET_REBUILDS_PER_EPISODE`] quiet
    /// rebuild — the contract's "one quiet rebuild is safe". The next reap
    /// ends the session with the release's own ending (`session_lost`:
    /// always-on keeps its block, not a give-up), and so does every
    /// later one: re-dials that succeed and check in valid do not reopen the
    /// cap. Never a loop.
    #[test]
    fn quiet_rebuilds_are_capped_per_episode() {
        assert_eq!(QUIET_REBUILDS_PER_EPISODE, 1, "the contract: one");
        let HeartbeatVerdict::Rebuild {
            ending,
            moves: false,
        } = heartbeat_verdict(&heartbeat(REAPED_REPLY))
        else {
            panic!("reaped is not a rebuild");
        };
        let mut cap = QuietRebuilds::default();
        let mut p = ReconnectPolicy::new(budget());
        let start = Instant::now();
        let mut rebuilt = 0;
        let mut ended = 0;
        for i in 0..20u64 {
            // Reaped six minutes into each tunnel; it checked in valid every
            // 30 s until then.
            let released_at = start + Duration::from_secs(6 * 60 * (i + 1));
            for k in (1..12u64).rev() {
                cap.healthy(released_at - Duration::from_secs(30 * k));
            }
            match cap.on_release(false, true) {
                OnRelease::Rebuild => {
                    rebuilt += 1;
                    let mut t = tick(released_at, Observed::Connected);
                    t.liveness = Liveness::Dead(DropCause::ServerReleased);
                    assert!(matches!(p.decide(&t), Action::TearDown { .. }));
                    assert!(matches!(
                        p.decide(&not_connected(released_at)),
                        Action::Dial { attempt: 1, .. }
                    ));
                    assert_eq!(
                        p.decide(&tick(released_at, Observed::Connected)),
                        Action::Recovered
                    );
                }
                OnRelease::End => ended += 1,
                OnRelease::StandDown => panic!("the user still wants it"),
            }
        }
        assert_eq!(rebuilt, QUIET_REBUILDS_PER_EPISODE);
        assert_eq!(ended, 20 - QUIET_REBUILDS_PER_EPISODE);
        assert_eq!(cap.spent(), QUIET_REBUILDS_PER_EPISODE);
        assert_eq!(ending, session_lost_error());
        assert!(give_up_keeps_block(ending.code, true));
        assert!(!give_up_keeps_block(ending.code, false));
        assert!(!marks_give_up(ending.code));
    }

    fn spent_cap() -> QuietRebuilds {
        let mut cap = QuietRebuilds::default();
        for _ in 0..QUIET_REBUILDS_PER_EPISODE {
            assert_eq!(cap.on_release(false, true), OnRelease::Rebuild);
        }
        assert_eq!(cap.on_release(false, true), OnRelease::End);
        cap
    }

    /// MR-2369, the reset: only a session that stayed healthy for
    /// [`QUIET_REBUILD_EPISODE_RESET`] (every check-in valid, the tunnel up
    /// throughout) gets its quiet rebuild back. Just short of it, or a run
    /// broken by a failed check-in or a tunnel that went down, does not.
    #[test]
    fn the_cap_is_whole_again_only_after_ten_healthy_minutes() {
        assert_eq!(QUIET_REBUILD_EPISODE_RESET, Duration::from_secs(600));
        let s = Duration::from_secs;
        let t0 = Instant::now();

        // An unbroken run: still spent at 9 min 30 s, whole at 10 min.
        let mut cap = spent_cap();
        for k in 0..20u64 {
            cap.healthy(t0 + s(30 * k));
        }
        assert_eq!(cap.spent(), QUIET_REBUILDS_PER_EPISODE, "at 9 min 30 s");
        cap.healthy(t0 + s(600));
        assert_eq!(cap.spent(), 0, "at 10 min");
        for _ in 0..QUIET_REBUILDS_PER_EPISODE {
            assert_eq!(cap.on_release(false, true), OnRelease::Rebuild);
        }
        assert_eq!(cap.on_release(false, true), OnRelease::End);

        // A run broken at 5 min 30 s (a check-in failed, or the tunnel went
        // down and was re-dialled): the ten minutes count from the next valid
        // check-in.
        let mut cap = spent_cap();
        for k in 0..11u64 {
            cap.healthy(t0 + s(30 * k));
        }
        cap.interrupted();
        assert!(!cap.in_healthy_run());
        for k in 12..32u64 {
            cap.healthy(t0 + s(30 * k));
        }
        assert_eq!(
            cap.spent(),
            QUIET_REBUILDS_PER_EPISODE,
            "15 min 30 s after the first check-in, 9 min 30 s into the new run"
        );
        cap.healthy(t0 + s(30 * 32));
        assert_eq!(cap.spent(), 0, "10 min into the new run");

        // A release in the middle of a run ends the run as well.
        let mut cap = QuietRebuilds::default();
        cap.healthy(t0);
        assert_eq!(cap.on_release(false, true), OnRelease::Rebuild);
        cap.healthy(t0 + s(300));
        cap.healthy(t0 + s(600));
        assert_eq!(
            cap.on_release(false, true),
            OnRelease::End,
            "ten minutes since the first check-in, five since the reap"
        );
    }

    /// MR-2369 (review): a healthy run is a run of check-ins, not its first
    /// and last: a gap longer than [`HEALTHY_RUN_MAX_GAP`] between two valid
    /// ones (check-ins that were missed, never answered or never sent) starts
    /// the run over.
    #[test]
    fn a_healthy_run_needs_every_check_in() {
        assert_eq!(HEALTHY_RUN_MAX_GAP, Duration::from_secs(70));
        let s = Duration::from_secs;
        let t0 = Instant::now();

        // Two valid check-ins ten minutes apart are not ten healthy minutes.
        let mut cap = spent_cap();
        cap.healthy(t0);
        cap.healthy(t0 + s(600));
        assert_eq!(cap.spent(), QUIET_REBUILDS_PER_EPISODE);

        // Every 30 s for 5 min, a 75 s hole, then every 30 s again: the ten
        // minutes count from the check-in after the hole (at 375 s).
        let mut cap = spent_cap();
        for k in 0..=10u64 {
            cap.healthy(t0 + s(30 * k));
        }
        let mut t = 300 + 75;
        while t < 375 + 600 {
            cap.healthy(t0 + s(t));
            assert_eq!(cap.spent(), QUIET_REBUILDS_PER_EPISODE, "at {t} s");
            t += 30;
        }
        cap.healthy(t0 + s(375 + 600));
        assert_eq!(cap.spent(), 0, "ten minutes after the hole");

        // Gaps of exactly the limit (a slow answer after a missed one) still
        // continue the run.
        let mut cap = spent_cap();
        let mut t = 0;
        while t <= 600 {
            cap.healthy(t0 + s(t));
            t += 70;
        }
        cap.healthy(t0 + s(600));
        assert_eq!(cap.spent(), 0);
    }

    /// MR-2369: a release that arrives while the user is ending the session
    /// (its loop being stopped: Disconnect, sign-out, quit) re-dials nothing
    /// and spends nothing, whatever the cap holds. With nothing on record and
    /// no one stopping the loop, the session ends with the release's ending
    /// rather than standing over a dead tunnel that reads Connected. And a
    /// rebuild already torn down when the user disconnects is never dialled.
    #[test]
    fn a_session_the_user_is_ending_is_never_rebuilt() {
        let mut cap = QuietRebuilds::default();
        for on_record in [true, false] {
            assert_eq!(cap.on_release(true, on_record), OnRelease::StandDown);
        }
        assert_eq!(cap.spent(), 0);
        assert_eq!(cap.on_release(false, false), OnRelease::End);
        assert_eq!(cap.spent(), 0, "an ending spends nothing");
        let mut cap = spent_cap();
        assert_eq!(
            cap.on_release(true, true),
            OnRelease::StandDown,
            "spent, yet no ending of ours"
        );

        let mut p = ReconnectPolicy::new(budget());
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::ServerReleased);
        assert_eq!(
            p.decide(&t),
            Action::TearDown {
                cause: DropCause::ServerReleased
            }
        );
        let mut disconnected = not_connected(now);
        disconnected.has_target = false;
        for _ in 0..3 {
            assert_eq!(p.decide(&disconnected), Action::Idle);
        }
    }

    /// MR-2390: a server that left the pool gets the episode's ONE quiet
    /// rebuild, the same one a reap spends, and the rebuild names the server
    /// to move off until the move is decided. A second drain, or a drain
    /// after a reap, in the same episode ends. A drain while the user is
    /// ending the session, or with nothing on record, moves nothing.
    #[test]
    fn a_drain_spends_the_one_quiet_rebuild_and_names_the_server_to_leave() {
        let mut cap = QuietRebuilds::default();
        assert_eq!(cap.leaving(), None);
        assert_eq!(
            cap.on_server_left(false, Some("node-1")),
            OnRelease::Rebuild
        );
        assert_eq!(cap.leaving(), Some("node-1"));
        assert_eq!(cap.spent(), 1);
        // The same drain again before the move is decided (a check-in, then
        // the old key's answer after the tunnel died): the same event, so
        // the same rebuild, and nothing more is spent. Not while the user is
        // ending the session.
        assert_eq!(
            cap.on_server_left(false, Some("node-1")),
            OnRelease::Rebuild
        );
        assert_eq!((cap.leaving(), cap.spent()), (Some("node-1"), 1));
        assert_eq!(
            cap.on_server_left(true, Some("node-1")),
            OnRelease::StandDown
        );
        // The move was decided: the next drain (on the server it moved to)
        // finds the episode's rebuild spent.
        cap.left();
        assert_eq!(cap.leaving(), None);
        assert_eq!(cap.on_server_left(false, Some("node-2")), OnRelease::End);
        assert_eq!(cap.leaving(), None, "an ending names nothing to leave");
        assert_eq!(cap.spent(), 1, "one move per episode");

        // A reap spent it first: the drain ends.
        let mut cap = QuietRebuilds::default();
        assert_eq!(cap.on_release(false, true), OnRelease::Rebuild);
        assert_eq!(cap.on_server_left(false, Some("node-1")), OnRelease::End);
        assert_eq!(cap.leaving(), None);
        // ...and a drain spent it first: the reap ends.
        let mut cap = QuietRebuilds::default();
        assert_eq!(
            cap.on_server_left(false, Some("node-1")),
            OnRelease::Rebuild
        );
        assert_eq!(cap.on_release(false, true), OnRelease::End);
        assert_eq!(cap.leaving(), Some("node-1"), "the move is still due");

        // The user is ending it, or nothing is on record: nothing to move.
        let mut cap = QuietRebuilds::default();
        assert_eq!(
            cap.on_server_left(true, Some("node-1")),
            OnRelease::StandDown
        );
        assert_eq!(cap.on_server_left(false, None), OnRelease::End);
        assert_eq!((cap.leaving(), cap.spent()), (None, 0));

        // Ten healthy minutes give the move back, like a reap's rebuild.
        let mut cap = QuietRebuilds::default();
        assert_eq!(
            cap.on_server_left(false, Some("node-1")),
            OnRelease::Rebuild
        );
        cap.left();
        let t0 = Instant::now();
        for k in 0..=20u64 {
            cap.healthy(t0 + Duration::from_secs(30 * k));
        }
        assert_eq!(
            cap.on_server_left(false, Some("node-2")),
            OnRelease::Rebuild
        );
    }

    /// MR-2369 (review): a quiet rebuild waits a random part of
    /// [`RELEASE_REBUILD_MAX_WAIT`] (a fleet-wide reap must not come back as
    /// one burst), and never past the 426 floor: latched, the session ends
    /// instead of halting over a dead tunnel that reads Connected.
    #[test]
    fn a_rebuild_waits_a_random_part_of_fifteen_seconds_and_never_past_the_floor() {
        let s = Duration::from_secs;
        assert_eq!(RELEASE_REBUILD_MAX_WAIT, s(15));
        assert_eq!(release_wait(0.0), Duration::ZERO);
        assert_eq!(release_wait(0.5), Duration::from_millis(7500));
        assert!(release_wait(0.999_999) < s(15));
        assert_eq!(release_wait(7.0), s(15), "clamped");
        assert_eq!(release_wait(-1.0), Duration::ZERO, "clamped");
        let draws: Vec<f64> = (0..64).map(|_| unit_random()).collect();
        assert!(draws.iter().all(|u| (0.0..1.0).contains(u)), "{draws:?}");
        assert!(
            draws.iter().any(|u| (u - draws[0]).abs() > f64::EPSILON),
            "the production source is random"
        );

        let now = Instant::now();
        let due = now + release_wait(0.5);
        assert_eq!(release_look(due, now, false), ReleaseLook::Wait);
        assert_eq!(release_look(due, now + s(7), false), ReleaseLook::Wait);
        assert_eq!(release_look(due, due, false), ReleaseLook::Rebuild);
        assert_eq!(release_look(due, due + s(5), false), ReleaseLook::Rebuild);
        for at in [now, due, due + s(5)] {
            assert_eq!(release_look(due, at, true), ReleaseLook::End);
        }
    }

    /// MR-2369 (review): a backed-off re-dial waits within +-20 % of its
    /// backoff, drawn from the policy's source (injected here): never past
    /// the cap, never sooner than the server asked, and a re-dial that goes
    /// at once still goes at once.
    #[test]
    fn backed_off_redials_are_jittered() {
        assert_eq!(BACKOFF_JITTER, 0.2);
        let jitter = Budget {
            jitter: BACKOFF_JITTER,
            max_attempts: 8,
            ..budget()
        };
        let delays = |rng: fn() -> f64| {
            let mut p = ReconnectPolicy::with_rng(jitter, rng);
            let now = Instant::now();
            (0..8)
                .map(|_| {
                    let Action::Dial { delay, .. } = p.decide(&not_connected(now)) else {
                        panic!("expected a dial");
                    };
                    p.on_dial_failed(IpcError::new(IpcErrorCode::ServerUnreachable, "x"));
                    delay.as_millis()
                })
                .collect::<Vec<_>>()
        };
        // Backoff 1, 2, 4, 8, 16, 32, 60, 60 s.
        assert_eq!(
            delays(|| 0.0),
            [800, 1600, 3200, 6400, 12800, 25600, 48000, 48000]
        );
        assert_eq!(
            delays(|| 0.5),
            [1000, 2000, 4000, 8000, 16000, 32000, 60000, 60000]
        );
        assert_eq!(
            delays(|| 0.75),
            [1100, 2200, 4400, 8800, 17600, 35200, 60000, 60000],
            "never past the cap"
        );

        // The server's wait stays a floor.
        let mut p = ReconnectPolicy::with_rng(jitter, || 0.0);
        let now = Instant::now();
        assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
        p.on_dial_failed(IpcError::new(IpcErrorCode::ServerError, "busy").with_retry_after(30));
        assert_eq!(
            p.decide(&not_connected(now)),
            Action::Dial {
                attempt: 2,
                delay: Duration::from_secs(30)
            }
        );

        // A moved path (or a released key) still re-dials at once.
        let mut p = ReconnectPolicy::with_rng(jitter, || 0.9);
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::PathChanged);
        assert!(matches!(p.decide(&t), Action::TearDown { .. }));
        assert_eq!(
            p.decide(&not_connected(now)),
            Action::Dial {
                attempt: 1,
                delay: Duration::ZERO
            }
        );

        let ten = Duration::from_secs(10);
        assert_eq!(jittered(ten, 0.0, 0.9, Duration::MAX), ten);
    }

    /// MR-2369 (review): a release's teardown that the kill switch could not
    /// cover is asked for again on the next look with its own cause, so the
    /// released key is not probed as a dead peer's; a dead tunnel found with
    /// no teardown decided (W1-001) is still a dead peer's.
    #[test]
    fn a_held_teardown_keeps_its_cause() {
        let mut p = ReconnectPolicy::new(Budget {
            max_attempts: 10,
            ..budget()
        });
        let now = Instant::now();
        let mut t = tick(now, Observed::Connected);
        t.liveness = Liveness::Dead(DropCause::ServerReleased);
        assert_eq!(
            p.decide(&t),
            Action::TearDown {
                cause: DropCause::ServerReleased
            }
        );
        let mut held = not_connected(now);
        held.holds_tunnel = true;
        for spent in 1..=2 {
            assert_eq!(p.on_teardown_held(killswitch_failed_error()), spent);
            let Action::TearDown { cause } = p.decide(&held) else {
                panic!("expected the teardown again");
            };
            assert_eq!(cause, DropCause::ServerReleased, "after {spent} held");
            assert!(!asks_the_old_key(cause));
        }
        // The block went up and the tunnel is gone: on to the dial.
        assert!(matches!(p.decide(&not_connected(now)), Action::Dial { .. }));
        // A dead tunnel found later with no teardown decided is a dead peer's.
        assert_eq!(
            p.decide(&held),
            Action::TearDown {
                cause: DropCause::HandshakeStale
            }
        );
        let mut fresh = ReconnectPolicy::new(budget());
        assert_eq!(
            fresh.decide(&held),
            Action::TearDown {
                cause: DropCause::HandshakeStale
            }
        );
    }

    /// MR-2369: `revoked`, `evicted` and `quota_exceeded` keep their ending
    /// on a live check-in and after a teardown: never a rebuild, whatever the
    /// cap holds. The quota mark outranks a release reason: an account over
    /// its allowance whose key was reaped is not re-dialled into a refusal.
    #[test]
    fn revoked_evicted_and_quota_are_never_rebuilt() {
        for (reply, code) in [
            (
                r#"{"valid":false,"serverOnline":false,"message":"Connection has been revoked. Please reconnect.","reason":"revoked"}"#,
                IpcErrorCode::Revoked,
            ),
            (
                r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect.","reason":"revoked"}"#,
                IpcErrorCode::Revoked,
            ),
            (
                r#"{"valid":false,"serverOnline":false,"message":"Connection not found. Please reconnect.","reason":"evicted"}"#,
                IpcErrorCode::Evicted,
            ),
            (
                r#"{"valid":false,"serverOnline":true,"quotaExceeded":true,"reason":"quota_exceeded","message":"x"}"#,
                IpcErrorCode::QuotaExceeded,
            ),
            (
                r#"{"valid":false,"serverOnline":false,"quotaExceeded":true,"reason":"reaped"}"#,
                IpcErrorCode::QuotaExceeded,
            ),
            (
                r#"{"valid":false,"serverOnline":false,"quotaExceeded":true,"reason":"server_offline"}"#,
                IpcErrorCode::QuotaExceeded,
            ),
        ] {
            match heartbeat_verdict(&heartbeat(reply)) {
                HeartbeatVerdict::End(e) => {
                    assert_eq!(e.code, code, "{reply}");
                    assert!(e.code.is_hard_refusal(), "{reply}");
                }
                other => panic!("{reply}: expected the session to end, got {other:?}"),
            }
            for alive in [true, false] {
                assert_eq!(
                    after_teardown(Some(&heartbeat(reply)), alive).map(|e| e.code),
                    Some(code),
                    "{reply}"
                );
            }
        }
    }

    #[test]
    fn only_a_recovery_that_failed_is_marked_as_a_give_up() {
        for ended in [
            IpcErrorCode::QuotaExceeded,
            IpcErrorCode::Revoked,
            IpcErrorCode::Evicted,
            IpcErrorCode::SessionLost,
            IpcErrorCode::AccountRestricted,
        ] {
            assert!(!marks_give_up(ended), "{ended:?}");
        }
        for failed in [
            IpcErrorCode::ServerUnreachable,
            IpcErrorCode::ServerUnavailable,
            IpcErrorCode::StealthFailed,
            IpcErrorCode::DeviceLimit,
            IpcErrorCode::MultiHopNotInPlan,
        ] {
            assert!(marks_give_up(failed), "{failed:?}");
        }
    }

    /// MR-3510: only the code differs for a route the plan no longer includes.
    /// The server did not end the session, so always-on keeps its block, as for
    /// any other plan refusal.
    #[test]
    fn a_multi_hop_route_outside_the_plan_keeps_the_always_on_block() {
        for code in [
            IpcErrorCode::MultiHopNotInPlan,
            IpcErrorCode::SubscriptionRequired,
        ] {
            assert!(!server_ended(code), "{code:?}");
            assert!(give_up_keeps_block(code, true), "{code:?}");
            assert!(!give_up_keeps_block(code, false), "{code:?}");
        }
    }

    #[test]
    fn revocation_releases_the_block_even_in_lockdown() {
        assert!(!give_up_keeps_block(IpcErrorCode::Revoked, true));
        assert!(give_up_keeps_block(IpcErrorCode::ServerUnreachable, true));
        assert!(!give_up_keeps_block(IpcErrorCode::ServerUnreachable, false));
        assert_eq!(revoked_error(None).code, IpcErrorCode::Revoked);
        assert_eq!(
            revoked_error(Some("Signed in on another device")).message,
            "Signed in on another device"
        );
        assert_eq!(
            revoked_error(Some("  ")).message,
            "Connection has been revoked. Please reconnect."
        );
    }

    #[test]
    fn backoff_is_exponential_and_capped() {
        let b = budget();
        let secs: Vec<u64> = (0..8).map(|n| backoff_delay(n, &b).as_secs()).collect();
        assert_eq!(secs, vec![1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(backoff_delay(10_000, &b), b.max_delay);
    }
}
