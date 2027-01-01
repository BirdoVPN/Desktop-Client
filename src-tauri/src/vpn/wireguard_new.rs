//! WireGuard protocol implementation using boringtun
//!
//! Uses Cloudflare's boringtun for proper WireGuard Noise protocol handling.
//!
//! # Security Notes (MEM-003)
//! - The decoded keys we hold are zeroized once boringtun has its copies
//! - Of boringtun's copies only the private key wipes itself, the preshared
//!   key does not (see [`WireGuardSession`])
//! - Uses `zeroize` crate with `ZeroizeOnDrop` derive for automatic cleanup
//!
//! # Two ways to drive a session
//!
//! macOS and Linux still run the async `send_packet` / `recv_packet` /
//! `update_timers` trio from their own packet loops. Windows drives the
//! synchronous primitives (`seal`, `open`, `next_queued`, `tick_timers`) from
//! the event-driven data plane in `vpn::data_plane` (W1-006). Both paths go
//! through the same primitives, so the protocol handling cannot drift apart.
//!
//! # Only the packet path takes boringtun's lock (WIN-FIX-3 P0)
//!
//! boringtun writes its own log lines while the session lock is held
//! (`HANDSHAKE(REKEY_TIMEOUT)` every 5 s once a relay goes quiet), so a log
//! write that stalls stalls whoever holds the lock — and everyone waiting for
//! it. It used to be taken on tokio worker threads by the status choke point
//! (`get_latency_ms`, polled every 2 s), by the reconnect loop
//! (`handshake_age`, `force_handshake`) and by the packet path itself: one
//! stalled line (T5, 2026-10-01) froze the tunnel, then parked one runtime
//! worker per status poll until IPC, Disconnect and recovery were all dead
//! with the kill switch's block up. Now every timer tick (the packet path's
//! own cadence) publishes what the others need — the last handshake, its
//! round trip and the tick itself — and they read that. What still needs the
//! lock off the packet path (`force_handshake`, `rebind`) waits for it at most
//! [`TUNNEL_LOCK_WAIT`]. And neither log sink makes boringtun's own lines wait
//! any more: the console queues every line, and `birdo.log` queues boringtun's
//! (MR-690, `utils::console_log::lock_free_for_boringtun`).

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use parking_lot::Mutex as FastMutex;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use super::buffer_pool::{MAX_PACKET_SIZE, WIREGUARD_OVERHEAD};

/// The longest anything outside the packet path waits for boringtun's lock.
/// The packet path holds it for microseconds per packet; a holder that keeps
/// it longer is stalled (see the module docs), and the caller skips its step.
const TUNNEL_LOCK_WAIT: Duration = Duration::from_millis(100);

/// The cap on one control datagram (a handshake initiation, a keepalive, a
/// handshake answer). A UDP send that has not gone in this long is not going:
/// waiting on it stopped boringtun's timers along with it.
pub(crate) const CONTROL_SEND_CAP: Duration = Duration::from_secs(1);

/// The packet path ticks boringtun's timers every 250 ms. Silent this long, it
/// has stopped running: a dead tunnel, whatever the relay is doing.
pub(crate) const PACKET_PATH_STALL: Duration = Duration::from_secs(10);

/// No round trip measured yet (`latency_ms`).
const NO_RTT: u32 = u32::MAX;

/// Send one control datagram within [`CONTROL_SEND_CAP`].
pub(crate) async fn send_capped(socket: &UdpSocket, datagram: &[u8]) -> Result<(), SendError> {
    match tokio::time::timeout(CONTROL_SEND_CAP, socket.send(datagram)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(SendError::Io(e)),
        Err(_) => Err(SendError::TimedOut(CONTROL_SEND_CAP)),
    }
}

/// A datagram to the relay that did not leave.
#[derive(Debug)]
pub(crate) enum SendError {
    /// The OS refused it.
    Io(std::io::Error),
    /// The socket did not take it within the cap (a full socket).
    TimedOut(Duration),
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Io(e) => write!(f, "{}", e),
            SendError::TimedOut(cap) => {
                write!(f, "the socket did not take the datagram within {:?}", cap)
            }
        }
    }
}

impl SendError {
    /// The OS error code, when it says the socket's path is gone
    /// ([`is_path_error`]).
    pub(crate) fn path_error(&self) -> Option<i32> {
        match self {
            SendError::Io(e) => e.raw_os_error().filter(|&code| is_path_error(code)),
            SendError::TimedOut(_) => None,
        }
    }
}

/// Windows Sockets errors that say the socket's PATH is gone, not that one
/// datagram was lost.
///
/// Interface loss (device test, 2026-10-07): with the Wi-Fi adapter disabled
/// for 15 s and enabled again, every send failed — WSAENOBUFS while it was
/// down, then WSAEINVAL for as long as the session lived. Windows deletes an
/// interface's routes with it, the endpoint host route among them, and the
/// socket had been connected over that interface; nothing ever made a new
/// one, so the tunnel carried nothing until the user pressed Disconnect.
pub(crate) const PATH_SEND_ERRORS: [i32; 6] = [
    10022, // WSAEINVAL: the socket's source address or route is no longer valid
    10049, // WSAEADDRNOTAVAIL
    10050, // WSAENETDOWN
    10051, // WSAENETUNREACH
    10055, // WSAENOBUFS: the adapter is down
    10065, // WSAEHOSTUNREACH
];

/// Whether `code` is one of [`PATH_SEND_ERRORS`].
pub(crate) fn is_path_error(code: i32) -> bool {
    PATH_SEND_ERRORS.contains(&code)
}

/// A run of sends refused for a path reason with none succeeding since
/// ([`PATH_SEND_ERRORS`]): what the reconnect loop's send-path rule reads.
///
/// The liveness rules all read the relay's side: the handshake age and the
/// answers seen. On a path that still DELIVERS but can no longer SEND, the
/// relay keeps initiating handshakes of its own while it has traffic for us,
/// and boringtun stamps a session it answered as established before the
/// answer has left — so the age read "fresh" and the fast rule saw a relay
/// that answers, for as long as the relay kept trying. What the OS says about
/// our own sends is the signal that cannot be fooled that way.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SendHealth {
    /// The first refusal of the run.
    pub failing_since: Option<Instant>,
    /// Refusals in the run.
    pub failures: u32,
    /// The last refusal's OS error code.
    pub last_code: Option<i32>,
}

impl SendHealth {
    /// One send's outcome. A datagram that left ends the run, a refusal for a
    /// path reason extends it, and any other failure (a full socket) says
    /// nothing either way.
    pub(crate) fn record(&mut self, now: Instant, outcome: &Result<(), SendError>) {
        match outcome {
            Ok(()) => *self = Self::default(),
            Err(e) => {
                if let Some(code) = e.path_error() {
                    self.failing_since.get_or_insert(now);
                    self.failures = self.failures.saturating_add(1);
                    self.last_code = Some(code);
                }
            }
        }
    }
}

/// A run of refusals this long, with nothing sent since it began...
pub(crate) const SEND_PATH_BROKEN_AFTER: Duration = Duration::from_secs(5);
/// ...and at least this many of them, is a broken path, not a blip.
pub(crate) const SEND_PATH_MIN_FAILURES: u32 = 3;

/// Has the socket's path broken (see [`SendHealth`])?
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn send_path_broken(health: &SendHealth, now: Instant) -> bool {
    health.failures >= SEND_PATH_MIN_FAILURES
        && health
            .failing_since
            .is_some_and(|since| now.saturating_duration_since(since) >= SEND_PATH_BROKEN_AFTER)
}

/// Whether a packet path last seen ticking at `last_tick` has stopped. One that
/// has not ticked yet is still starting — the reconnect loop can look before
/// the receive task has first been polled.
pub(crate) fn packet_path_stalled(last_tick: Option<Instant>, now: Instant) -> bool {
    last_tick.is_some_and(|tick| now.saturating_duration_since(tick) >= PACKET_PATH_STALL)
}

/// How far apart two looks that find the same stale tick must be before the
/// stall is believed: time for a receive task that was frozen with the
/// machine to tick again (it ticks every 250 ms).
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) const STALL_CONFIRM: Duration = Duration::from_secs(2);

/// The stall rule across looks (WIN3-003).
///
/// `Instant` on Windows counts the time the machine spent in standby or
/// hibernation, when nothing of ours ran. The first look after a wake read
/// the tick from before the sleep as a path silent for the whole sleep — and
/// the reconnect loop's overdue ticker often runs before the receive task's,
/// so a wake tore the tunnel down and re-dialled instead of re-proving it in
/// place. A stall is now declared only when a second look, at least
/// [`STALL_CONFIRM`] after the first, finds the SAME tick still stale. Looks
/// [`PACKET_PATH_STALL`] or more apart say the looker itself was away
/// (frozen or asleep, the packet path with it): the second starts over.
#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) struct StallWatch {
    /// The stale tick a look found, and when it looked.
    suspect: Option<(Instant, Instant)>,
}

/// The packet path's last sign of progress (WIN3-012): its last timer tick,
/// or — while the send thread holds a packet — when it took that packet, if
/// that is older.
///
/// The two halves run apart: the receive task ticks boringtun's timers, the
/// send thread (adapter → relay) wakes per packet. Watching the tick alone, a
/// send thread stuck with a packet in hand (sealing, or in a log write)
/// stopped all outbound traffic while ticks, keepalives and handshakes went
/// on, and nothing fired: `peer_unresponsive` needs traffic waiting, and the
/// tick looked healthy. The UI stayed Protected.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn packet_path_progress(
    tick: Option<Instant>,
    outbound_since: Option<Instant>,
) -> Option<Instant> {
    match (tick, outbound_since) {
        (Some(tick), Some(held)) => Some(tick.min(held)),
        (tick, held) => tick.or(held),
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl StallWatch {
    /// One look at a packet path whose last progress was at `last_tick`
    /// ([`packet_path_progress`]): has it stalled?
    pub(crate) fn observe(&mut self, last_tick: Option<Instant>, now: Instant) -> bool {
        let Some(tick) = last_tick.filter(|_| packet_path_stalled(last_tick, now)) else {
            self.suspect = None;
            return false;
        };
        match self.suspect {
            Some((seen, since)) if seen == tick => {
                let apart = now.saturating_duration_since(since);
                if apart < PACKET_PATH_STALL {
                    return apart >= STALL_CONFIRM;
                }
            }
            _ => {}
        }
        self.suspect = Some((tick, now));
        false
    }
}

/// Persistent-keepalive bounds (seconds) applied to the server-provided value.
const KEEPALIVE_MIN_SECS: u16 = 15;
const KEEPALIVE_MAX_SECS: u16 = 120;

/// Anything larger than this is not WireGuard traffic we would accept (MTU
/// 1420 + 32 bytes of overhead is the real ceiling; 9000 leaves jumbo-frame
/// headroom). Dropped as anomalous rather than handed to boringtun.
const MAX_ACCEPTED_DATAGRAM: usize = 9000;

// MR-2116 (AUD-1016-DATAPLANE-4). boringtun PANICS — and a release build,
// `panic = "abort"`, exits — when the buffer it decrypts a datagram into is
// shorter than the datagram's ciphertext, and it checks that BEFORE the
// receiver index or the tag (`receive_packet_data`, boringtun 0.7.1
// `session.rs`): one datagram on the relay's 4-tuple would do, from anyone.
// `open` lets nothing larger than MAX_ACCEPTED_DATAGRAM through, so every
// buffer a datagram is received or decrypted into is tied to it: the unix
// `recv_packet` decrypts into a MAX_ACCEPTED_DATAGRAM buffer (the constant,
// not a literal of its own), and the Windows data plane receives and
// decrypts into MAX_PACKET_SIZE ones, as `recv_packet` receives.
const _: () = assert!(
    MAX_PACKET_SIZE >= MAX_ACCEPTED_DATAGRAM,
    "a MAX_PACKET_SIZE buffer must hold any datagram open() accepts"
);

/// How long one establish-time handshake attempt waits for the answer.
const HANDSHAKE_RESPONSE_TIMEOUT: Duration = if cfg!(test) {
    Duration::from_millis(800)
} else {
    Duration::from_secs(5)
};

/// A relay that has let this many initiations in a row go unanswered...
const UNANSWERED_INITIATIONS: u32 = 4;
/// ...for at least this long (the first try plus three REKEY_TIMEOUT
/// retransmits) is not answering at all.
const UNANSWERED_WINDOW: Duration = Duration::from_secs(15);
/// boringtun starts a handshake KEEPALIVE_TIMEOUT + REKEY_TIMEOUT after
/// sending data that got no answer, so the traffic that triggered the first
/// unanswered initiation is up to this much older than it.
const OUTBOUND_LOOKBACK: Duration = Duration::from_secs(15);

/// What the session has seen of the relay's answers, for [`peer_unresponsive`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ResponseWatch {
    /// The first handshake initiation of the current unanswered run.
    pub first_unanswered: Option<Instant>,
    /// Initiations sent since anything came back from the relay.
    pub unanswered: u32,
    /// The last datagram from the relay that boringtun accepted.
    pub last_rx: Option<Instant>,
    /// The last outbound packet or keepalive (sent, or queued behind a
    /// handshake) — not the initiations themselves.
    pub last_tx: Option<Instant>,
    /// The last time the relay answered an initiation of OURS
    /// ([`answers_our_initiation`]): the one proof that our sends arrive.
    pub last_proof: Option<Instant>,
}

impl ResponseWatch {
    fn proven(&mut self, now: Instant) {
        self.last_proof = Some(now);
    }

    fn initiation_sent(&mut self, now: Instant) {
        self.first_unanswered.get_or_insert(now);
        self.unanswered = self.unanswered.saturating_add(1);
    }

    fn outbound(&mut self, now: Instant) {
        self.last_tx = Some(now);
    }

    fn answered(&mut self, now: Instant) {
        self.last_rx = Some(now);
        self.first_unanswered = None;
        self.unanswered = 0;
    }
}

/// The fast dead-path rule: has the relay stopped answering while there is
/// traffic to carry?
///
/// The handshake-age rule (180 s, W1-002) stays the backstop for an idle
/// session; this one exists because with the relay unreachable the tunnel
/// stopped carrying traffic at once while the app said Protected for three
/// more minutes. Every clause is a false-positive guard:
///   * `UNANSWERED_INITIATIONS` in a row over `UNANSWERED_WINDOW` — one lost
///     initiation (or two) is answered by the next retransmit;
///   * nothing received since the run began — a relay that answers anything
///     is alive;
///   * outbound traffic around the run — a quiet healthy tunnel sends no
///     initiations the relay could ignore, and a quiet dead one is left to the
///     idle backstop;
///   * the run is restarted after a resume or a roam
///     ([`WireGuardSession::restart_response_watch`]), so initiations sent
///     before the machine slept cannot count against the path it woke on.
pub(crate) fn peer_unresponsive(watch: &ResponseWatch, now: Instant) -> bool {
    let Some(first) = watch.first_unanswered else {
        return false;
    };
    watch.unanswered >= UNANSWERED_INITIATIONS
        && now.saturating_duration_since(first) >= UNANSWERED_WINDOW
        && watch.last_rx.is_none_or(|rx| rx < first)
        && watch
            .last_tx
            .is_some_and(|tx| tx + OUTBOUND_LOOKBACK >= first)
}

/// A WireGuard handshake initiation: message type 1, 148 bytes.
fn is_initiation(datagram: &[u8]) -> bool {
    datagram.len() == 148 && datagram[0] == 1
}

/// A handshake response (type 2) or a cookie reply (type 3): the relay
/// received an initiation of ours. Anything else it sends — its OWN
/// initiation, data — proves only that its packets reach us.
fn answers_our_initiation(datagram: &[u8]) -> bool {
    matches!(datagram.first(), Some(2 | 3))
}

/// ADAPTIVE TRANSPORT markers — LOAD-BEARING error strings.
///
/// The establish-time handshake below is the desktop's transport probe: on a
/// DPI-filtered network (Iran, Russia) the WireGuard handshake is dropped
/// outright, so `handshake()` times out and the whole connect fails with one of
/// these messages. `commands::vpn::transport_fallback_reason` matches on them
/// (via `contains`, since callers wrap the error) to decide that the failure is
/// transport-shaped and an automatic Xray Reality retry is warranted. Reword
/// them only together with that matcher.
///
/// No response inside the recv timeout — the network silently ate the
/// handshake. The common DPI/UDP-filtering signature.
pub(crate) const ERR_HANDSHAKE_NO_RESPONSE: &str = "Handshake timeout - no response from server";
/// The receive itself errored (ICMP port unreachable, connection reset) — the
/// transport was actively refused rather than silently dropped.
pub(crate) const ERR_HANDSHAKE_RECV: &str = "Failed to receive handshake response";

tokio::task_local! {
    /// Whether the last whole attempt of the establish-time handshake ended
    /// without a word from the relay. For a tunnel build that is cut short:
    /// the error that would have said so ([`ERR_HANDSHAKE_NO_RESPONSE`]) goes
    /// with it.
    pub(crate) static RELAY_SILENT: Arc<AtomicBool>;
}
/// This computer refused to send the handshake: a firewall or a policy forbids
/// UDP to the relay. No answer can come.
pub(crate) const ERR_HANDSHAKE_BLOCKED: &str = "This computer blocked the handshake";
/// This computer has no route to the relay, so nothing was sent either.
pub(crate) const ERR_HANDSHAKE_NO_ROUTE: &str = "This computer has no route for the handshake";
/// As [`ERR_HANDSHAKE_NO_ROUTE`], whose text it starts with, but on macOS, where
/// pf can be the cause: a send that pf drops ends in EHOSTUNREACH there, as one
/// without a route does (XNU, `pf_inet_hook`).
pub(crate) const ERR_HANDSHAKE_NO_ROUTE_OR_PF: &str =
    "This computer has no route for the handshake, or pf dropped it";

/// The text for a failed `connect()` or `send()` towards the relay, with the
/// marker for its cause in front when this computer did not send it:
/// [`ERR_HANDSHAKE_BLOCKED`] for WSAEACCES (EACCES and EPERM elsewhere),
/// [`ERR_HANDSHAKE_NO_ROUTE`] for WSAENETUNREACH and WSAEHOSTUNREACH
/// (ENETUNREACH and EHOSTUNREACH elsewhere), the latter as
/// [`ERR_HANDSHAKE_NO_ROUTE_OR_PF`] on macOS.
fn towards_relay_failed(what: &str, e: &std::io::Error) -> String {
    use std::io::ErrorKind::{HostUnreachable, NetworkUnreachable, PermissionDenied};
    let marker = match e.kind() {
        PermissionDenied => ERR_HANDSHAKE_BLOCKED,
        HostUnreachable if cfg!(target_os = "macos") => ERR_HANDSHAKE_NO_ROUTE_OR_PF,
        NetworkUnreachable | HostUnreachable => ERR_HANDSHAKE_NO_ROUTE,
        _ => return format!("{what}: {e}"),
    };
    format!("{marker}: {what}: {e}")
}

/// What one `encapsulate` means for the send path (W1-002).
#[derive(Debug)]
pub(crate) enum Outbound<'a> {
    /// Put this datagram on the wire (data, or a handshake initiation).
    Send(&'a [u8]),
    /// boringtun queued the packet: there is no session and a handshake is
    /// already in flight. The normal re-handshake path, not an error.
    Queued,
    Failed(String),
}

fn outbound(result: TunnResult<'_>) -> Outbound<'_> {
    match result {
        TunnResult::WriteToNetwork(data) => Outbound::Send(data),
        TunnResult::Done => Outbound::Queued,
        TunnResult::Err(e) => Outbound::Failed(format!("Encryption failed: {:?}", e)),
        _ => Outbound::Failed("Unexpected encapsulate result".to_string()),
    }
}

/// What one received datagram means for the receive path.
#[derive(Debug)]
pub(crate) enum Opened<'a> {
    /// A decrypted IP packet for the adapter.
    Packet(&'a [u8]),
    /// A protocol message for the peer (a handshake answer, a cookie, a
    /// keepalive). boringtun may have queued packets behind it: drain them
    /// with `next_queued` once this has been sent.
    Reply(&'a [u8]),
    /// Nothing to do: a keepalive, a decryption failure during a rekey, or a
    /// datagram too large to be ours.
    Nothing,
}

fn opened(result: TunnResult<'_>) -> Opened<'_> {
    match result {
        TunnResult::WriteToTunnelV4(data, _) | TunnResult::WriteToTunnelV6(data, _) => {
            Opened::Packet(data)
        }
        TunnResult::WriteToNetwork(data) => Opened::Reply(data),
        TunnResult::Done => Opened::Nothing,
        TunnResult::Err(e) => {
            // Expected during rekey transitions; never per-packet noise in
            // the persistent log.
            tracing::trace!("Decryption failed (may be transient): {:?}", e);
            Opened::Nothing
        }
    }
}

/// What a datagram received during the establish-time handshake means (W1-033).
#[derive(Debug)]
enum HandshakeReply<'a> {
    /// A session now exists. `confirm` is the keepalive boringtun emits to
    /// confirm it to the responder.
    Established { confirm: Option<&'a [u8]> },
    /// A cookie reply: the relay is under load and wants the initiation sent
    /// again, now carrying the cookie. NOT a completed handshake.
    CookieReply,
    /// A protocol message for the peer that does not end the exchange.
    Respond(&'a [u8]),
    /// A datagram that could not be used (for example the answer to an
    /// initiation a retry has since replaced). Keep waiting.
    Unusable(String),
}

/// Classify one decapsulate result from the establish-time handshake.
///
/// `session_established` is boringtun's own answer (`time_since_last_handshake`
/// is `Some` only once a session exists). Reading success off the result KIND
/// is what W1-033 was: a cookie reply comes back as `Done`, the same kind a
/// completed handshake used to be assumed to produce, so a relay under load
/// reported "handshake complete" with no session behind it.
fn handshake_reply(result: TunnResult<'_>, session_established: bool) -> HandshakeReply<'_> {
    match result {
        TunnResult::Err(e) => HandshakeReply::Unusable(format!("{:?}", e)),
        TunnResult::WriteToNetwork(data) if session_established => HandshakeReply::Established {
            confirm: Some(data),
        },
        TunnResult::WriteToNetwork(data) => HandshakeReply::Respond(data),
        _ if session_established => HandshakeReply::Established { confirm: None },
        TunnResult::Done => HandshakeReply::CookieReply,
        _ => HandshakeReply::Unusable("data before a session".to_string()),
    }
}

/// The instant the last handshake COMPLETED, carried through a boringtun
/// session expiry (W1-002). `observed_age` is `time_since_last_handshake()`,
/// which goes to `None` when the session is cleared; the previous completion
/// is kept then, so the age keeps growing through an outage instead of
/// vanishing.
fn carry_last_handshake(
    previous: Option<Instant>,
    observed_age: Option<Duration>,
    now: Instant,
) -> Option<Instant> {
    match observed_age.and_then(|age| now.checked_sub(age)) {
        Some(completed) if previous.is_none_or(|prev| completed > prev) => Some(completed),
        _ => previous,
    }
}

/// Wrapper for sensitive key bytes that zeroizes on drop
/// MEM-003: Ensures key material doesn't remain in memory
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
struct SensitiveKey([u8; 32]);

impl SensitiveKey {
    fn new() -> Self {
        Self([0u8; 32])
    }

    fn as_slice(&self) -> &[u8] {
        &self.0
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

// `WireGuardSession::new` wipes the preshared key by dropping it; stop the
// build if the derive goes.
const _: fn() = || {
    fn wipes_itself_on_drop<T: ZeroizeOnDrop>() {}
    wipes_itself_on_drop::<SensitiveKey>();
};

/// MR-822: the client's WireGuard private key, from the moment it is
/// generated to the moment boringtun takes it.
///
/// The key used to be a base64 `String` field of `VpnConfig`, which derived
/// `Clone`, `Serialize` and `Deserialize`. A serializer could write it out (to
/// an IPC payload, a log, a file), a freed copy was not wiped, it was cloned,
/// and the tunnel kept an unwiped copy for the whole session. Now:
///
/// - One owner at a time. It is not `Clone` or `Copy`. It MOVES from
///   `generate_wireguard_keypair` through `VpnManager::connect` and the
///   platform tunnel's `start` into [`WireGuardSession::new`], which hands it
///   to boringtun's `Tunn`. Nothing that outlives the handshake holds it.
/// - The secret lives in ONE heap allocation (the `Box`), so those moves,
///   several of them across `.await`s in heap-allocated tasks, copy only a
///   pointer. Held inline, every move would leave an unwiped 32-byte copy
///   behind in the frame it left (security review of #279).
/// - That heap copy is wiped on drop, on every path. It is x25519-dalek's
///   `StaticSecret`, which zeroizes itself (asserted below), so a connect
///   that fails anywhere on the way frees nothing readable. It is never
///   encoded as base64 or copied into a byte buffer. The only other copies
///   are short synchronous stack temporaries: in `os_rng` as the secret is
///   made, as `Box::new` moves it to the heap, and the clone on its way
///   through `Tunn::new` into the session's `Arc`, where boringtun keeps and
///   wipes its own.
/// - It is not `Serialize` or `Deserialize` (asserted below). Nothing can
///   write it anywhere, and nothing, a server response included, can be read
///   into one. The only way to make one is [`WgPrivateKey::generate`], from
///   the OS CSPRNG (FIX-1-1 / C-24).
/// - `Debug` prints `[REDACTED]`.
pub struct WgPrivateKey(Box<StaticSecret>);

impl WgPrivateKey {
    /// A fresh key from the operating system's CSPRNG.
    pub(crate) fn generate() -> Self {
        Self(Box::new(crate::utils::os_rng::x25519_static_secret()))
    }

    /// The public half: what a connect request sends as `clientPublicKey`.
    pub(crate) fn public_key(&self) -> PublicKey {
        PublicKey::from(&*self.0)
    }
}

impl std::fmt::Debug for WgPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[REDACTED]")
    }
}

// MR-822, held at compile time. `StaticSecret` implements `Zeroize` exactly
// when x25519-dalek's `zeroize` feature is on, and that same feature is what
// makes it wipe itself on drop (x25519-dalek 2.0.1, `x25519.rs`). A dependency
// change that turned the wipe off stops the build here instead of shipping.
const _: fn() = || {
    fn wipes_itself<T: Zeroize>() {}
    wipes_itself::<StaticSecret>();
};
crate::utils::assert_not_impl_any!(
    WgPrivateKey: Clone,
    Copy,
    serde::Serialize,
    serde::de::DeserializeOwned
);

/// MR-2114 (AUD-1016-DATAPLANE-2): the index a session's `Tunn` builds its
/// handshake and data indices from. boringtun makes each one
/// `index << 8 | counter`, the counter going 1, 2, 3, … per handshake, and
/// both the sender index of our initiations and the receiver index of the
/// relay's packets travel in clear. A fixed 0 made every session's first
/// initiation carry sender index 1: a mark of this client on the wire, and a
/// count of its rekeys. A random nonzero 24-bit value (24, so the shift
/// loses none of it) from the OS CSPRNG, as boringtun's own device seeds each
/// peer (`device/mod.rs`, `IndexLfsr`).
fn random_session_index() -> u32 {
    loop {
        let mut bytes = [0u8; 4];
        crate::utils::os_rng::fill(&mut bytes);
        let index = u32::from_le_bytes(bytes) & 0x00ff_ffff;
        if index != 0 {
            return index;
        }
    }
}

/// A UDP socket `connect()`ed to the relay, with the large buffers a VPN
/// needs. The kernel picks the source address when it connects, from the
/// route to `endpoint` at that moment — which is why a roam (W1-003) makes a
/// NEW socket after moving the endpoint host route instead of reusing this one.
async fn connected_socket(endpoint: SocketAddr) -> Result<UdpSocket, String> {
    let socket = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| format!("Failed to create UDP socket: {}", e))?;

    // PERF-002: Set large socket buffers (4MB each) for high-speed VPN
    // Default OS buffers are too small and cause packet drops at high speeds
    let sock_ref = socket2::SockRef::from(&socket);
    let buffer_size = 4 * 1024 * 1024; // 4MB
    if let Err(e) = sock_ref.set_recv_buffer_size(buffer_size) {
        tracing::warn!("Failed to set recv buffer size: {}", e);
    }
    if let Err(e) = sock_ref.set_send_buffer_size(buffer_size) {
        tracing::warn!("Failed to set send buffer size: {}", e);
    }

    // FIX-2-2: The WireGuard UDP socket is bound to the physical interface via
    // connect() to the endpoint IP, which establishes the route before tunnel
    // routes are installed. IP_UNICAST_IF is not needed — connect() already
    // pins the socket to the correct interface.
    // P6-CLI-D-03 sibling: never write the exit node raw, at any level. `debug!`
    // is below the release default of `info`, but `RUST_LOG` overrides that
    // default, and setting `RUST_LOG=debug` is exactly what a user does when
    // collecting a support log they then SEND US.
    tracing::debug!(
        "WG UDP socket will connect directly to {}",
        crate::utils::redact_endpoint(&endpoint.to_string())
    );
    socket
        .connect(&endpoint)
        .await
        .map_err(|e| towards_relay_failed("Failed to connect to endpoint", &e))?;
    // `socket.local_addr()` is deliberately not logged: after connect() it is
    // the PHYSICAL NIC the tunnel rides, i.e. the user's real network address.
    Ok(socket)
}

/// WireGuard session using boringtun
///
/// Uses parking_lot::Mutex instead of std::sync::Mutex for better performance
/// in async contexts (no priority inversion, smaller size, faster operations)
///
/// # Security (MEM-003)
/// The keys of a running session are in the boringtun `Tunn`, and nowhere else
/// in this struct. The private key in there wipes itself on drop. The
/// preshared key does not: boringtun keeps it as a plain array for the whole
/// session and frees it as it is.
pub struct WireGuardSession {
    tunnel: Arc<FastMutex<Tunn>>,
    /// The socket to the relay. A watch rather than a plain field because a
    /// roam (W1-003) replaces it under a running data plane: the receive task
    /// is woken by the change, and the send thread picks the new one up with
    /// an atomic version check per packet.
    socket: watch::Sender<Arc<UdpSocket>>,
    endpoint: SocketAddr,
    /// Set by `close()`. The ONLY thing that stops outbound packets.
    ///
    /// W1-002: this used to be an `is_connected` flag that `update_timers`
    /// latched false on `ConnectionExpired`, and `send_packet` refused to run
    /// while it was false. boringtun re-handshakes when handed an outbound
    /// packet, so the gate is what made every outage longer than ~90 s
    /// permanent: the packet that would have restarted the handshake never
    /// reached `encapsulate`.
    closed: AtomicBool,
    /// Timer errors since the last handshake ([`Self::timer_failed`]).
    timer_errors: AtomicU64,
    /// Track session creation for debugging/metrics
    created_at: Instant,
    /// When the last handshake COMPLETED, as last observed. boringtun forgets
    /// it when it expires a session (`time_since_last_handshake()` goes to
    /// `None`), so it is carried here to keep the age growing through an
    /// outage — the same semantics as wg-go's `last_handshake_time_sec`, which
    /// is what the iOS and Android liveness rules read. Published by every
    /// timer tick, so reading it never needs boringtun's lock.
    last_handshake: FastMutex<Option<Instant>>,
    /// The last handshake's round trip in ms ([`NO_RTT`] until there is one),
    /// published with `last_handshake`.
    latency_ms: AtomicU32,
    /// When the packet path last ticked boringtun's timers.
    last_tick: FastMutex<Option<Instant>>,
    /// While the send thread holds a packet, when it took it (WIN3-012).
    outbound_since: FastMutex<Option<Instant>>,
    /// Answers seen from the relay, for the fast dead-path rule.
    responses: FastMutex<ResponseWatch>,
    /// Sends the OS refused for a path reason ([`SendHealth`]).
    send_health: FastMutex<SendHealth>,
    /// A refusal run is open: a send that succeeds reads this one atomic, and
    /// takes the lock only to end a run.
    send_failing: AtomicBool,
    /// MR-3225: the Windows packet path lost its adapter
    /// ([`Self::mark_adapter_lost`]). Never cleared: nothing rebuilds a
    /// Wintun session under a live tunnel, so only a teardown and a re-dial,
    /// with a session of their own, get past it.
    adapter_lost: AtomicBool,
}

impl WireGuardSession {
    /// Create a new WireGuard session with boringtun
    ///
    /// # Security (MEM-003, MR-822)
    /// `private_key` is moved in as a `Box`: the one heap copy of the secret,
    /// wiped on drop. An error return drops it. On success the `Tunn` gets a
    /// clone (a short synchronous stack temporary on the way in; boringtun
    /// keeps and wipes its own), and the heap copy is dropped, and so wiped,
    /// at once. The preshared key is decoded into a heap copy of the same
    /// kind, handed over and wiped the same way, but boringtun does not wipe
    /// the one it keeps. The base64 text stays the caller's.
    pub async fn new(
        private_key: WgPrivateKey,
        server_public_key_b64: &str,
        endpoint: &str,
        preshared_key_b64: Option<&str>,
        persistent_keepalive: u16,
    ) -> Result<Self, String> {
        // Decode server public key with zeroization
        let server_key_bytes = BASE64
            .decode(server_public_key_b64)
            .map_err(|e| format!("Invalid server public key: {}", e))?;

        if server_key_bytes.len() != 32 {
            return Err(format!(
                "Invalid server key length: {}",
                server_key_bytes.len()
            ));
        }

        let mut server_public_key = SensitiveKey::new();
        server_public_key
            .as_mut_slice()
            .copy_from_slice(&server_key_bytes);
        let mut temp_server_bytes = server_key_bytes;
        temp_server_bytes.zeroize();

        // Decode preshared key if provided with zeroization
        // On the heap and filled in place, like the private key (MR-822): held
        // inline, every move (`drop` is one) would leave a copy behind.
        let psk: Option<Box<SensitiveKey>> = if let Some(psk_b64) = preshared_key_b64 {
            if psk_b64.is_empty() {
                None
            } else {
                // Wiped on every way out: a refused text can be most of a key.
                let mut psk_bytes = Zeroizing::new(Vec::<u8>::new());
                BASE64
                    .decode_vec(psk_b64, &mut psk_bytes)
                    .map_err(|e| format!("Invalid preshared key: {}", e))?;
                if psk_bytes.len() != 32 {
                    return Err(format!("Invalid preshared key length: {}", psk_bytes.len()));
                }
                let mut psk_key = Box::new(SensitiveKey::new());
                psk_key.as_mut_slice().copy_from_slice(&psk_bytes);
                Some(psk_key)
            }
        } else {
            None
        };

        // Parse endpoint
        // L-7: Prefer a pre-resolved IP address to avoid DNS leaks during tunnel setup.
        // If a hostname is provided, resolve it but log a warning — the caller
        // should ideally pass an IP:port obtained via DoH before the tunnel starts.
        let endpoint_addr: SocketAddr = match endpoint.parse::<SocketAddr>() {
            Ok(addr) => addr,
            Err(_) => {
                // L-7 FIX: Use DNS-over-HTTPS to prevent plain DNS leak of VPN server hostname
                tracing::warn!(
                    "Endpoint '{}' is not a pre-resolved IP:port — resolving via DoH",
                    crate::utils::redact_endpoint(endpoint)
                );
                // Extract host and port from the endpoint string
                // P6-CLI-D-03: these Err strings are logged verbatim by the catch-all
                // handlers (manager.rs, auto_reconnect.rs) at levels release builds
                // write, so the endpoint must be redacted HERE — the warn! above
                // already does it, and an unredacted sibling defeats it.
                let (host, port) = {
                    let parts: Vec<&str> = endpoint.rsplitn(2, ':').collect();
                    if parts.len() != 2 {
                        return Err(format!(
                            "Invalid endpoint format: {}",
                            crate::utils::redact_endpoint(endpoint)
                        ));
                    }
                    let port: u16 = parts[0].parse().map_err(|_| {
                        format!(
                            "Invalid port in endpoint: {}",
                            crate::utils::redact_endpoint(endpoint)
                        )
                    })?;
                    (parts[1].to_string(), port)
                };
                let ip = super::doh::resolve_via_doh(&host).await.map_err(|e| {
                    format!(
                        "DoH resolution failed for '{}': {}. Pre-resolve endpoints to IP:port to avoid this.",
                        crate::utils::redact_endpoint(endpoint),
                        e
                    )
                })?;
                SocketAddr::from((ip, port))
            }
        };

        tracing::info!("Resolved endpoint to server");

        // Create boringtun tunnel
        // MEM-003: Extract the raw array and let the SensitiveKey wrapper zeroize
        let server_key_arr = {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(server_public_key.as_slice());
            server_public_key.zeroize();
            arr
        };

        // The server-provided keepalive was previously computed, plumbed through
        // ReconnectInfo, and then DROPPED — Tunn::new got a hardcoded 25s. Honour
        // it: 0 is WireGuard's "keepalive disabled" and is passed through as such
        // (never promoted to a floor, and never as Some(0), which boringtun would
        // not read as disabled); any other value is clamped, because under 15s the
        // keepalives themselves keep the NIC/radio busy and over 120s a NAT mapping
        // typically expires before the next one arrives.
        let keepalive = match persistent_keepalive {
            0 => None,
            n => Some(n.clamp(KEEPALIVE_MIN_SECS, KEEPALIVE_MAX_SECS)),
        };

        // boringtun 0.7: Tunn::new is infallible (0.6 returned Result).
        // MR-822: the only place a `WgPrivateKey` is opened. The Tunn takes a
        // clone (by value: a short synchronous stack temporary; boringtun
        // keeps and wipes its own), and the Box is dropped at once, which
        // wipes the one heap copy. NOT `*private_key.0`: moving the secret out
        // of the Box would free the heap copy without running its wipe.
        // The preshared key goes in by value too. No binding for the array: it
        // is `Copy`, and each binding would be one more copy to wipe.
        // Into its Arc in the same step: a `Tunn` that lives across an `.await`
        // is part of the future, and a move out of there leaves its keys behind.
        let tunnel = Arc::new(FastMutex::new(Tunn::new(
            StaticSecret::clone(&private_key.0),
            PublicKey::from(server_key_arr),
            psk.as_deref().map(|p| p.0), // Preshared key for additional security
            keepalive,                   // Persistent keepalive (seconds); None = disabled
            random_session_index(),      // MR-2114: never a fixed index
            None,                        // Rate limiter
        )));
        drop(private_key);

        // MEM-003: Zeroize our copies of keys after tunnel creation
        // The Tunn struct has its own
        let mut server_key_arr = server_key_arr;
        server_key_arr.zeroize();
        // psk SensitiveKey wrapper auto-zeroizes on drop via ZeroizeOnDrop
        drop(psk);

        tracing::trace!("Our decoded copies of the keys are wiped");

        let socket = connected_socket(endpoint_addr).await?;
        tracing::debug!(
            "Created WireGuard session to {}",
            crate::utils::redact_endpoint(&endpoint_addr.to_string())
        );

        let session = Self {
            tunnel,
            socket: watch::Sender::new(Arc::new(socket)),
            endpoint: endpoint_addr,
            closed: AtomicBool::new(false),
            timer_errors: AtomicU64::new(0),
            created_at: Instant::now(),
            last_handshake: FastMutex::new(None),
            latency_ms: AtomicU32::new(NO_RTT),
            last_tick: FastMutex::new(None),
            outbound_since: FastMutex::new(None),
            responses: FastMutex::new(ResponseWatch::default()),
            send_health: FastMutex::new(SendHealth::default()),
            send_failing: AtomicBool::new(false),
            adapter_lost: AtomicBool::new(false),
        };

        // Perform initial handshake with retry logic (NEW-001 fix)
        session.handshake_with_retry().await?;

        Ok(session)
    }

    /// Maximum number of handshake retry attempts
    const MAX_HANDSHAKE_RETRIES: u32 = 3;

    /// Minimum handshake duration for timing attack protection (CRYPTO-001)
    /// A failed handshake to a wrong public key completes in ~1ms locally,
    /// while a correct key takes ~50ms network round-trip. 170ms hides the
    /// difference while keeping connection snappy.
    const MIN_HANDSHAKE_DURATION_MS: u64 = 170;

    /// Perform WireGuard handshake with automatic retry
    /// NEW-001: Improves reliability on poor/unstable networks
    /// CRYPTO-001: Constant-time failure handling to prevent timing attacks
    async fn handshake_with_retry(&self) -> Result<(), String> {
        let start = Instant::now();

        let result = self.do_handshake_with_retry_internal().await;

        // CRYPTO-001: Ensure minimum duration to prevent timing attacks
        let elapsed = start.elapsed();
        let min_duration = Duration::from_millis(Self::MIN_HANDSHAKE_DURATION_MS);
        if elapsed < min_duration {
            tokio::time::sleep(min_duration - elapsed).await;
        }

        result
    }

    /// Internal handshake retry logic
    async fn do_handshake_with_retry_internal(&self) -> Result<(), String> {
        for attempt in 1..=Self::MAX_HANDSHAKE_RETRIES {
            let tried = self.handshake().await;
            let silent = matches!(&tried, Err(e) if e == ERR_HANDSHAKE_NO_RESPONSE);
            // `Err`: no build is asking.
            let _ = RELAY_SILENT.try_with(|mark| mark.store(silent, Ordering::SeqCst));
            match tried {
                Ok(_) => {
                    // Record successful handshake time
                    *self.last_handshake.lock() = Some(Instant::now());
                    return Ok(());
                }
                Err(e) if attempt < Self::MAX_HANDSHAKE_RETRIES => {
                    let delay_ms = 500 * attempt as u64;
                    tracing::warn!(
                        "Handshake attempt {}/{} failed: {}, retrying in {}ms...",
                        attempt,
                        Self::MAX_HANDSHAKE_RETRIES,
                        e,
                        delay_ms
                    );
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                Err(e) => {
                    tracing::error!(
                        "All {} handshake attempts failed. Last error: {}",
                        Self::MAX_HANDSHAKE_RETRIES,
                        e
                    );
                    return Err(format!(
                        "Handshake failed after {} attempts: {}",
                        Self::MAX_HANDSHAKE_RETRIES,
                        e
                    ));
                }
            }
        }
        Err("Handshake retry loop exited unexpectedly".to_string())
    }

    /// Send a FRESH handshake initiation (`force_resend`).
    ///
    /// Forced on purpose. Without it boringtun answers `Done` while the
    /// previous initiation is still "in progress" — and it stays in progress
    /// until an answer arrives, because no timer runs before the data plane
    /// starts. So retries 2 and 3 never sent anything: they failed at once
    /// with "Failed to generate handshake: Done", and that string (not the
    /// no-response marker) became the connect's error, which is why a silently
    /// filtered network never triggered the stealth fallback.
    async fn send_initiation(&self, socket: &UdpSocket) -> Result<(), String> {
        let mut dst = [0u8; WIREGUARD_OVERHEAD];
        let initiation = {
            let mut tunnel = self.tunnel.lock();
            match tunnel.format_handshake_initiation(&mut dst, true) {
                TunnResult::WriteToNetwork(data) => Ok(data.len()),
                other => Err(format!("Failed to generate handshake: {:?}", other)),
            }
        }?;
        tracing::debug!("Sending handshake initiation ({} bytes)", initiation);
        socket
            .send(&dst[..initiation])
            .await
            .map_err(|e| towards_relay_failed("Failed to send handshake", &e))?;
        Ok(())
    }

    /// One establish-time handshake attempt: an initiation, then answers until
    /// a session exists or `HANDSHAKE_RESPONSE_TIMEOUT` runs out. A cookie
    /// reply re-sends the initiation within the same attempt (W1-033).
    async fn handshake(&self) -> Result<(), String> {
        tracing::debug!("Initiating WireGuard handshake");
        let socket = self.socket();
        self.send_initiation(&socket).await?;

        let deadline = tokio::time::Instant::now() + HANDSHAKE_RESPONSE_TIMEOUT;
        let mut last_unusable: Option<String> = None;
        let mut buf = [0u8; 2048];
        loop {
            let n = match tokio::time::timeout_at(deadline, socket.recv(&mut buf)).await {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => return Err(format!("{}: {}", ERR_HANDSHAKE_RECV, e)),
                // Something DID answer, just nothing usable: that is not the
                // silent-drop signature the stealth fallback keys on.
                Err(_) => {
                    return Err(match last_unusable {
                        Some(e) => format!("Handshake failed: {}", e),
                        None => ERR_HANDSHAKE_NO_RESPONSE.to_string(),
                    })
                }
            };
            tracing::debug!("Received {} bytes response", n);

            let mut out = [0u8; 2048];
            let (reply, rtt) = {
                let mut tunnel = self.tunnel.lock();
                let result = tunnel.decapsulate(None, &buf[..n], &mut out);
                let established = tunnel.time_since_last_handshake().is_some();
                (handshake_reply(result, established), tunnel.stats().4)
            };
            match reply {
                HandshakeReply::Established { confirm } => {
                    if let Some(rtt) = rtt {
                        self.latency_ms.store(rtt, Ordering::SeqCst);
                    }
                    if let Some(keepalive) = confirm {
                        socket
                            .send(keepalive)
                            .await
                            .map_err(|e| format!("Failed to send response: {}", e))?;
                    }
                    self.drain_queued_packets(&socket).await;
                    self.responses.lock().proven(Instant::now());
                    tracing::info!("WireGuard handshake complete");
                    return Ok(());
                }
                HandshakeReply::CookieReply => {
                    tracing::info!("Relay is under load (cookie reply) — resending the handshake");
                    self.send_initiation(&socket).await?;
                }
                HandshakeReply::Respond(data) => {
                    let _ = socket.send(data).await;
                }
                HandshakeReply::Unusable(e) => {
                    tracing::debug!("Ignoring an unusable handshake datagram: {}", e);
                    last_unusable = Some(e);
                }
            }
        }
    }

    /// P1-dk-boringtun-queue-never-drained: boringtun queues packets that
    /// arrive during a handshake/rekey and its contract requires the caller,
    /// after any `WriteToNetwork` from decapsulate, to loop on
    /// `decapsulate(None, &[], ..)` sending each result until `Done` —
    /// otherwise the first packets after every connect/rekey are stranded.
    async fn drain_queued_packets(&self, socket: &UdpSocket) {
        let mut dst = vec![0u8; super::buffer_pool::MAX_PACKET_SIZE];
        while let Some(queued) = self.next_queued(&mut dst) {
            let _ = socket.send(queued).await;
        }
    }

    // ── Synchronous primitives (both packet loops) ──────────────────────

    /// The socket to the relay right now.
    pub(crate) fn socket(&self) -> Arc<UdpSocket> {
        self.socket.borrow().clone()
    }

    /// Follow the socket across a roam (see the `socket` field).
    #[cfg(target_os = "windows")]
    pub(crate) fn subscribe_socket(&self) -> watch::Receiver<Arc<UdpSocket>> {
        self.socket.subscribe()
    }

    /// Encrypt one IP packet into `dst`.
    pub(crate) fn seal<'a>(&self, packet: &[u8], dst: &'a mut [u8]) -> Outbound<'a> {
        if self.closed.load(Ordering::SeqCst) {
            return Outbound::Failed("Session closed".to_string());
        }
        let result = outbound(self.tunnel.lock().encapsulate(packet, dst));
        let now = Instant::now();
        match &result {
            Outbound::Send(data) if is_initiation(data) => {
                // boringtun opened a handshake for this packet and queued it.
                let mut watch = self.responses.lock();
                watch.initiation_sent(now);
                watch.outbound(now);
            }
            Outbound::Send(_) | Outbound::Queued => self.responses.lock().outbound(now),
            Outbound::Failed(_) => {}
        }
        result
    }

    /// Decrypt one datagram from the relay into `dst`.
    pub(crate) fn open<'a>(&self, datagram: &[u8], dst: &'a mut [u8]) -> Opened<'a> {
        if datagram.len() > MAX_ACCEPTED_DATAGRAM {
            tracing::trace!(
                recv_len = datagram.len(),
                "Oversized UDP datagram — dropping"
            );
            return Opened::Nothing;
        }
        let result = self.tunnel.lock().decapsulate(None, datagram, dst);
        if !matches!(result, TunnResult::Err(_)) {
            let now = Instant::now();
            let mut watch = self.responses.lock();
            watch.answered(now);
            if answers_our_initiation(datagram) {
                watch.proven(now);
            }
        }
        opened(result)
    }

    /// The next packet boringtun queued behind a handshake, if any.
    pub(crate) fn next_queued<'a>(&self, dst: &'a mut [u8]) -> Option<&'a [u8]> {
        match self.tunnel.lock().decapsulate(None, &[], dst) {
            TunnResult::WriteToNetwork(data) => Some(data),
            _ => None,
        }
    }

    /// Run boringtun's timers; `Ok(Some(..))` is a keepalive or a rekey
    /// initiation to send. boringtun expects this every ~250 ms.
    ///
    /// Each tick also publishes what is read outside the packet path (the
    /// module docs): the last handshake, its round trip, and the tick itself.
    pub(crate) fn tick_timers<'a>(&self, dst: &'a mut [u8]) -> Result<Option<&'a [u8]>, String> {
        let (result, observed_age, rtt) = {
            let mut tunnel = self.tunnel.lock();
            let result = tunnel.update_timers(dst);
            (result, tunnel.time_since_last_handshake(), tunnel.stats().4)
        };
        self.publish(observed_age, rtt, Instant::now());
        match result {
            TunnResult::WriteToNetwork(data) => {
                let now = Instant::now();
                if is_initiation(data) {
                    self.responses.lock().initiation_sent(now);
                } else {
                    self.responses.lock().outbound(now);
                }
                Ok(Some(data))
            }
            TunnResult::Err(e) => {
                // ConnectionExpired means boringtun gave up on the CURRENT
                // handshake attempt (REKEY_ATTEMPT_TIME without an answer, or
                // no new keys for REJECT_AFTER_TIME*3). It is not terminal:
                // the next outbound packet starts a fresh handshake, and an
                // idle session is re-handshaked by the auto-reconnect loop's
                // nudge (`force_handshake`). Whether the session is DEAD is
                // decided from `handshake_age()` (W1-002), not from this.
                if let Some(line) = self.timer_failed(&e) {
                    tracing::warn!("{}", line);
                }
                Err(format!("Timer update failed: {:?}", e))
            }
            _ => Ok(None),
        }
    }

    /// What to log for a failed timer tick (MR-848): the first one since the
    /// last handshake. An expired session fails every tick, four a second, so
    /// the rest are counted, and `publish` reports them with the next
    /// handshake. The callers on all three systems pass the error on.
    fn timer_failed(&self, e: &boringtun::noise::errors::WireGuardError) -> Option<String> {
        use boringtun::noise::errors::WireGuardError;
        if self.timer_errors.fetch_add(1, Ordering::SeqCst) > 0 {
            return None;
        }
        Some(match e {
            WireGuardError::ConnectionExpired => {
                "WireGuard session expired — waiting for traffic or a nudge to re-handshake".into()
            }
            e => format!("WireGuard timer error: {e:?}"),
        })
    }

    /// Record one timer tick's reading of the session (see `tick_timers`).
    fn publish(&self, observed_age: Option<Duration>, rtt: Option<u32>, now: Instant) {
        {
            let mut last = self.last_handshake.lock();
            let carried = carry_last_handshake(*last, observed_age, now);
            if carried != *last {
                // A new handshake completed: the next timer error is news again.
                match self.timer_errors.swap(0, Ordering::SeqCst) {
                    0 | 1 => {}
                    n => tracing::info!("WireGuard: a new handshake after {} timer errors", n),
                }
                *last = carried;
            }
        }
        if let Some(rtt) = rtt {
            self.latency_ms.store(rtt, Ordering::SeqCst);
        }
        *self.last_tick.lock() = Some(now);
    }

    /// Move the session onto a new socket after the path changed (W1-003).
    ///
    /// The caller has ALREADY moved the endpoint host route to the new
    /// gateway, so the new socket's `connect()` picks the new interface's
    /// source address. The boringtun session is kept: WireGuard roams by
    /// design, and the relay follows the peer's newest authenticated source
    /// address. A forced handshake then proves the path.
    ///
    /// Also what rebuilds the socket on the SAME path after an interface loss
    /// (`WintunTunnel::repath`): the new socket starts with a clean send
    /// record, so what the old one was refused says nothing about it.
    #[cfg(target_os = "windows")]
    pub(crate) async fn rebind(&self) -> Result<(), String> {
        let socket = connected_socket(self.endpoint).await?;
        self.socket.send_replace(Arc::new(socket));
        self.reset_send_health();
        self.restart_response_watch();
        let mut dst = [0u8; WIREGUARD_OVERHEAD];
        let initiation = {
            let mut tunnel = self
                .tunnel
                .try_lock_for(TUNNEL_LOCK_WAIT)
                .ok_or("the tunnel's packet path is stalled")?;
            match tunnel.format_handshake_initiation(&mut dst, true) {
                TunnResult::WriteToNetwork(data) => Some(data.len()),
                _ => None,
            }
        };
        if let Some(len) = initiation {
            self.responses.lock().initiation_sent(Instant::now());
            let sent = send_capped(&self.socket(), &dst[..len]).await;
            self.note_send(Instant::now(), &sent);
            // The new socket is kept even so. Just after an interface comes
            // back its first send can be refused while the address settles
            // (WSAEADDRNOTAVAIL), and failing the rebuild on that one
            // datagram re-dialled a path that was about to work. The caller's
            // re-prove window (no answer in 10 s) and the send-path rule
            // (still refused) judge the new socket instead.
            if let Err(e) = sent {
                tracing::warn!(
                    "The handshake on the rebuilt socket could not be sent yet ({}) — the \
                     re-prove window decides",
                    e
                );
            }
        }
        Ok(())
    }

    /// Record one send's outcome ([`SendHealth`]). Called for every datagram
    /// the Windows packet path and the control sends put on the socket.
    pub(crate) fn note_send(&self, now: Instant, outcome: &Result<(), SendError>) {
        match outcome {
            // The common case: nothing open, nothing to end.
            Ok(()) if !self.send_failing.load(Ordering::Acquire) => {}
            // A full socket says nothing about the path.
            Err(e) if e.path_error().is_none() => {}
            _ => {
                let mut health = self.send_health.lock();
                health.record(now, outcome);
                self.send_failing
                    .store(health.failing_since.is_some(), Ordering::Release);
            }
        }
    }

    /// The current run of refused sends, if any (see [`SendHealth`]).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) fn send_health(&self) -> SendHealth {
        *self.send_health.lock()
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    fn reset_send_health(&self) {
        *self.send_health.lock() = SendHealth::default();
        self.send_failing.store(false, Ordering::Release);
    }

    // ── The async packet API (macOS / Linux packet loops) ───────────────

    /// Encrypt and send an IP packet
    /// PERF-001: Uses stack allocation for normal-sized packets (≤ MTU 1420 + overhead)
    /// to eliminate per-packet heap allocations. Falls back to heap for jumbo frames.
    ///
    /// `Ok(0)` means boringtun QUEUED the packet: there is no session right now
    /// and a handshake is already in flight. That is the normal re-handshake
    /// path after an outage (W1-002), not an error.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub async fn send_packet(&self, packet: &[u8]) -> Result<usize, String> {
        let total_size = packet.len() + WIREGUARD_OVERHEAD;
        let mut stack = [0u8; 1600];
        let mut heap: Vec<u8>;
        let dst: &mut [u8] = if total_size <= stack.len() {
            &mut stack
        } else {
            heap = vec![0u8; total_size];
            &mut heap
        };
        match self.seal(packet, dst) {
            Outbound::Send(data) => self
                .socket()
                .send(data)
                .await
                .map_err(|e| format!("Failed to send: {}", e)),
            Outbound::Queued => Ok(0),
            Outbound::Failed(e) => Err(e),
        }
    }

    /// Receive and decrypt a packet without waiting (`Ok(None)` when nothing
    /// is ready or the datagram carried no IP packet).
    /// Returns Vec<u8> for cross-boundary compatibility with the unix loops.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub async fn recv_packet(&self) -> Result<Option<Vec<u8>>, String> {
        let socket = self.socket();
        let mut raw = [0u8; super::buffer_pool::MAX_PACKET_SIZE];
        let n = match socket.try_recv(&mut raw) {
            Ok(n) => n,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(None),
            // An oversized datagram (larger than our recv buffer) surfaces as
            // WSAEMSGSIZE (Windows, 10040) / EMSGSIZE (unix, 90). Real WireGuard
            // traffic is ≤ MTU + overhead and this socket is connect()ed to the
            // server, so such a datagram is malformed/spoofed — drop it rather
            // than tearing down the tunnel over it.
            Err(ref e) if matches!(e.raw_os_error(), Some(10040) | Some(90)) => {
                tracing::debug!(error = %e, "Dropping oversized UDP datagram (message too long)");
                return Ok(None);
            }
            Err(e) => return Err(format!("Receive error: {}", e)),
        };
        // FIX-R2: sized for any decapsulated output, jumbo frames included.
        // MR-2116: from the cap `open` enforces, never a literal: boringtun
        // panics on a destination shorter than the ciphertext.
        let mut dst = [0u8; MAX_ACCEPTED_DATAGRAM];
        match self.open(&raw[..n], &mut dst) {
            Opened::Packet(data) => Ok(Some(data.to_vec())),
            Opened::Reply(data) => {
                let _ = socket.send(data).await;
                self.drain_queued_packets(&socket).await;
                Ok(None)
            }
            Opened::Nothing => Ok(None),
        }
    }

    /// Update timers and send keepalives as needed
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub async fn update_timers(&self) -> Result<(), String> {
        // The LARGEST message a timer tick emits is a handshake initiation
        // (148 bytes on a rekey) — WIREGUARD_OVERHEAD is sized for exactly
        // that, and a const assertion in buffer_pool.rs keeps it so.
        let mut dst = [0u8; WIREGUARD_OVERHEAD];
        if let Some(data) = self.tick_timers(&mut dst)? {
            send_capped(&self.socket(), data)
                .await
                .map_err(|e| format!("Failed to send keepalive: {}", e))?;
        }
        Ok(())
    }

    // ── Session facts ───────────────────────────────────────────────────

    /// Get the resolved endpoint IP address the socket is connected to
    pub fn endpoint_ip(&self) -> std::net::IpAddr {
        self.endpoint.ip()
    }

    /// Time since the last COMPLETED handshake (W1-002). Survives boringtun
    /// expiring the session — see the `last_handshake` field. Before the first
    /// handshake it is the session's age, which the liveness grace covers.
    ///
    /// As of the last timer tick, never from boringtun itself (the module
    /// docs): a packet path that stopped ticking reads as an age that keeps
    /// growing, never as a reader that waits for it.
    pub fn handshake_age(&self) -> Duration {
        self.last_handshake
            .lock()
            .unwrap_or(self.created_at)
            .elapsed()
    }

    /// When the packet path last showed progress ([`packet_path_progress`];
    /// `None`: not yet). What the stall rule reads ([`StallWatch`]).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn last_progress(&self) -> Option<Instant> {
        let tick = *self.last_tick.lock();
        packet_path_progress(tick, *self.outbound_since.lock())
    }

    /// The send thread took a packet off the adapter at `at` (WIN3-012).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) fn outbound_taken(&self, at: Instant) {
        *self.outbound_since.lock() = Some(at);
    }

    /// The send thread is done with its packet.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) fn outbound_done(&self) {
        *self.outbound_since.lock() = None;
    }

    /// MR-3225: the packet path lost its adapter — the send thread ended
    /// without being asked to, or Wintun refused a write because the adapter
    /// is going away (`ERROR_HANDLE_EOF`, a disabled or removed adapter).
    /// `true` for the first report only, so the data plane logs it and wakes
    /// the reconnect loop once.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub(crate) fn mark_adapter_lost(&self) -> bool {
        !self.adapter_lost.swap(true, Ordering::SeqCst)
    }

    /// Has the packet path lost its adapter ([`Self::mark_adapter_lost`])?
    /// What the reconnect loop's adapter rule reads.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn adapter_lost(&self) -> bool {
        self.adapter_lost.load(Ordering::SeqCst)
    }

    /// Start a handshake now unless one is already in flight.
    ///
    /// For an IDLE session: with persistent keepalive off nothing would ever
    /// rekey it, so its handshake age would grow past the liveness limit on a
    /// perfectly healthy peer. Also what re-handshakes an expired session that
    /// has no traffic queued, and what proves the path after a resume.
    ///
    /// Skipped when boringtun's lock is not free within [`TUNNEL_LOCK_WAIT`]:
    /// its holder has stalled, and the packet-path stall rule is what answers
    /// that, not a nudge.
    pub async fn force_handshake(&self) {
        // WIREGUARD_OVERHEAD is sized for exactly this message (148 bytes).
        let mut dst = [0u8; WIREGUARD_OVERHEAD];
        let initiation = {
            let Some(mut tunnel) = self.tunnel.try_lock_for(TUNNEL_LOCK_WAIT) else {
                tracing::debug!("Forced handshake skipped: the packet path holds the session");
                return;
            };
            match tunnel.format_handshake_initiation(&mut dst, false) {
                TunnResult::WriteToNetwork(packet) => Some(packet.len()),
                _ => None,
            }
        };
        if let Some(len) = initiation {
            self.responses.lock().initiation_sent(Instant::now());
            let sent = send_capped(&self.socket(), &dst[..len]).await;
            self.note_send(Instant::now(), &sent);
            if let Err(e) = sent {
                tracing::debug!("Forced handshake could not be sent: {}", e);
            }
        }
    }

    /// Time since the relay last answered an initiation of ours
    /// ([`answers_our_initiation`]; before the first, the session's age):
    /// what a re-prove window waits for.
    ///
    /// Not `handshake_age`: a relay that has traffic for us and hears nothing
    /// back initiates handshakes of its own, and boringtun stamps a session
    /// it RESPONDED to as established before its answer has left. On a path
    /// that still delivers but no longer sends (the interface-loss outage),
    /// the age kept reading fresh and closed every re-prove window.
    pub fn proof_age(&self) -> Duration {
        self.responses
            .lock()
            .last_proof
            .unwrap_or(self.created_at)
            .elapsed()
    }

    /// Has the relay stopped answering while there is traffic to carry? See
    /// [`peer_unresponsive`].
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn peer_unresponsive(&self) -> bool {
        peer_unresponsive(&self.responses.lock(), Instant::now())
    }

    /// Start counting unanswered initiations afresh: after a resume or a roam,
    /// what went unanswered on the old path says nothing about the new one.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn restart_response_watch(&self) {
        let mut watch = self.responses.lock();
        watch.first_unanswered = None;
        watch.unanswered = 0;
    }

    /// Round-trip time of the last handshake, in ms: a real measurement of the
    /// path to the relay, taken by boringtun itself. (W1-032: the explicit
    /// probe that used to back this up was never called, and would have stolen
    /// datagrams from the packet loop if it had been.) As of the last timer
    /// tick: the status choke point reads this every 2 s and must never wait
    /// for boringtun (the module docs).
    pub async fn get_latency_ms(&self) -> Option<u32> {
        match self.latency_ms.load(Ordering::SeqCst) {
            NO_RTT => None,
            rtt => Some(rtt),
        }
    }

    /// Close the WireGuard session
    ///
    /// Called by the Windows teardown (tunnel.rs). The Linux and macOS
    /// teardowns drop the session instead (`*wg_session = None`).
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub async fn close(&self) {
        tracing::debug!("Closing WireGuard session");
        self.closed.store(true, Ordering::SeqCst);
        // Socket will be dropped when session is dropped
    }
}

/// MEM-003: logs whether the `Tunn`, and the keys in it, go with this session.
/// It wipes nothing itself; the struct docs say what boringtun wipes.
impl Drop for WireGuardSession {
    fn drop(&mut self) {
        tracing::debug!(
            session_duration_secs = self.created_at.elapsed().as_secs(),
            "Dropping WireGuardSession"
        );

        // Log the Arc reference count for debugging
        let strong_count = Arc::strong_count(&self.tunnel);

        if strong_count == 1 {
            // We have the only reference - tunnel will be dropped after this
            tracing::trace!("WireGuard tunnel will be dropped (sole owner)");
        } else {
            // Arc has other references - log warning for debugging
            // The tunnel will be cleaned up when last reference drops
            tracing::warn!(
                strong_count,
                "WireGuard session dropped but tunnel has {} references - \
                 its keys stay until the last reference drops",
                strong_count
            );
        }

        // The Arc<FastMutex<Tunn>> will be dropped automatically after this,
        // which drops the Tunn when refcount hits 0

        tracing::trace!("WireGuardSession drop complete");
    }
}

#[cfg(test)]
mod liveness_tests {
    use super::*;

    fn fresh_tunn() -> Tunn {
        let ours = crate::utils::os_rng::x25519_static_secret();
        let theirs = PublicKey::from(&crate::utils::os_rng::x25519_static_secret());
        Tunn::new(ours, theirs, None, None, 0, None)
    }

    /// W1-002: with no session (never established, or cleared by an expiry)
    /// an outbound packet still reaches `encapsulate`, which starts a new
    /// handshake; a second packet while it is in flight is QUEUED, not an
    /// error. The old gate refused both with "Not connected", so the handshake
    /// that would have recovered the session was never sent.
    #[test]
    fn a_session_without_keys_starts_a_handshake_and_queues() {
        let mut tunn = fresh_tunn();
        let mut dst = [0u8; 1600];
        match outbound(tunn.encapsulate(b"payload", &mut dst)) {
            Outbound::Send(initiation) => assert_eq!(initiation.len(), 148),
            other => panic!("expected a handshake initiation, got {other:?}"),
        }
        assert!(matches!(
            outbound(tunn.encapsulate(b"payload", &mut dst)),
            Outbound::Queued
        ));
    }

    #[test]
    fn the_last_handshake_survives_a_session_expiry() {
        let now = Instant::now();
        let s = Duration::from_secs;
        // A handshake 10 s ago.
        let last = carry_last_handshake(None, Some(s(10)), now);
        assert_eq!(last, now.checked_sub(s(10)));
        // The session expires: boringtun reports no handshake at all. The
        // completion is kept, so the age keeps growing past the limit.
        let later = now + s(200);
        let carried = carry_last_handshake(last, None, later);
        assert_eq!(carried, last);
        assert!(later.duration_since(carried.unwrap()) > s(180));
        // A fresh handshake replaces it; an older reading never does.
        assert_eq!(
            carry_last_handshake(carried, Some(s(1)), later),
            later.checked_sub(s(1))
        );
        assert_eq!(carry_last_handshake(carried, Some(s(500)), later), carried);
    }
}

/// The fast dead-path rule, as the live run described it: the relay blocked,
/// traffic dead at once, the app still Protected minutes later.
#[cfg(test)]
mod response_watch_tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    /// Traffic keeps flowing out, the relay has gone silent, and boringtun
    /// retransmits every REKEY_TIMEOUT (5 s) from +15 s.
    fn dead_path(t0: Instant) -> ResponseWatch {
        let mut w = ResponseWatch::default();
        w.answered(t0);
        for k in 0..20u64 {
            w.outbound(t0 + s(1) + Duration::from_millis(500 * k));
        }
        for retry in 0..4u64 {
            w.initiation_sent(t0 + s(15) + s(5 * retry));
        }
        w
    }

    #[test]
    fn a_silent_relay_with_traffic_is_dead_after_four_initiations_and_fifteen_seconds() {
        let t0 = Instant::now();
        let w = dead_path(t0);
        assert!(
            !peer_unresponsive(&w, t0 + s(29)),
            "not before 15 s of trying"
        );
        assert!(peer_unresponsive(&w, t0 + s(30)));
    }

    #[test]
    fn one_lost_initiation_does_not_trip_it() {
        let t0 = Instant::now();
        let mut w = ResponseWatch::default();
        w.outbound(t0);
        w.initiation_sent(t0 + s(1));
        w.initiation_sent(t0 + s(6)); // the retransmit is answered
        w.answered(t0 + s(6));
        w.outbound(t0 + s(7));
        assert!(!peer_unresponsive(&w, t0 + s(60)));
    }

    #[test]
    fn three_unanswered_initiations_are_not_enough() {
        let t0 = Instant::now();
        let mut w = ResponseWatch::default();
        w.outbound(t0);
        for k in 0..3u64 {
            w.initiation_sent(t0 + s(5 * k));
        }
        assert!(!peer_unresponsive(&w, t0 + s(40)));
    }

    /// Nothing to carry: an idle session whose nudge goes unanswered is left
    /// to the 180 s handshake-age backstop.
    #[test]
    fn a_quiet_tunnel_does_not_trip_it() {
        let t0 = Instant::now();
        let mut w = ResponseWatch::default();
        w.outbound(t0);
        // Minutes later, the idle nudge and its retransmits.
        for k in 0..6u64 {
            w.initiation_sent(t0 + s(150) + s(5 * k));
        }
        assert!(!peer_unresponsive(&w, t0 + s(200)));
    }

    #[test]
    fn anything_from_the_relay_resets_the_run() {
        let t0 = Instant::now();
        let mut w = dead_path(t0);
        w.answered(t0 + s(31));
        assert!(!peer_unresponsive(&w, t0 + s(32)));
        assert_eq!(w.unanswered, 0);
    }

    /// Initiations sent before a sleep must not count against the path the
    /// machine wakes on — the resume's own 10 s re-prove window decides that.
    #[test]
    fn a_restarted_watch_needs_a_fresh_run() {
        let t0 = Instant::now();
        let mut w = dead_path(t0);
        // What restart_response_watch does, then two initiations after resume.
        w.first_unanswered = None;
        w.unanswered = 0;
        let resumed = t0 + s(3600);
        w.outbound(resumed);
        w.initiation_sent(resumed);
        w.initiation_sent(resumed + s(5));
        assert!(!peer_unresponsive(&w, resumed + s(9)));
    }

    #[test]
    fn only_a_type_one_148_byte_datagram_is_an_initiation() {
        let mut init = [0u8; 148];
        init[0] = 1;
        assert!(is_initiation(&init));
        let mut data = [0u8; 148];
        data[0] = 4;
        assert!(!is_initiation(&data));
        assert!(!is_initiation(&init[..32]));
    }

    /// A relay that answered and then went silent again is dead by
    /// its second run alone. Counted from the first one, the answer in between
    /// would hide the second for good, and the app would say Protected until
    /// the 180 s rule.
    #[test]
    fn a_relay_that_goes_silent_again_is_dead_again() {
        let t0 = Instant::now();
        let mut w = dead_path(t0);
        w.answered(t0 + s(31));
        w.outbound(t0 + s(40));
        for retry in 0..4u64 {
            w.initiation_sent(t0 + s(50) + s(5 * retry));
        }
        assert!(!peer_unresponsive(&w, t0 + s(64)));
        assert!(peer_unresponsive(&w, t0 + s(65)));
    }
}

/// Interface loss (device test, 2026-10-07): which send errors mean the
/// socket's path is gone, and when a run of them is a broken path.
#[cfg(test)]
mod send_health_tests {
    use super::*;

    fn s(n: u64) -> Duration {
        Duration::from_secs(n)
    }

    fn refused(code: i32) -> Result<(), SendError> {
        Err(SendError::Io(std::io::Error::from_raw_os_error(code)))
    }

    #[test]
    fn which_send_errors_mean_the_path_is_gone() {
        for code in [10022, 10049, 10050, 10051, 10055, 10065] {
            assert_eq!(
                refused(code).unwrap_err().path_error(),
                Some(code),
                "{code}"
            );
        }
        // A reset after an ICMP port-unreachable (the relay's problem, the
        // fast rule's to judge), an oversized datagram, a full buffer, a
        // firewall refusal: not the socket's path.
        for code in [10054, 10040, 10035, 10013] {
            assert_eq!(refused(code).unwrap_err().path_error(), None, "{code}");
        }
        assert_eq!(SendError::TimedOut(CONTROL_SEND_CAP).path_error(), None);
    }

    /// The log line keeps the OS's own sentence: `Tunnel send failures:
    /// Failed to send: <it>`, exactly as before.
    #[test]
    fn a_send_error_reads_as_the_os_said_it() {
        let io = std::io::Error::from_raw_os_error(10022);
        let expected = io.to_string();
        assert_eq!(SendError::Io(io).to_string(), expected);
        assert!(SendError::TimedOut(CONTROL_SEND_CAP)
            .to_string()
            .contains("did not take the datagram"));
    }

    /// The live run: WSAENOBUFS as the adapter goes down, then WSAEINVAL on
    /// every send. Broken once refused for the window with enough refusals;
    /// one datagram that leaves ends the run.
    #[test]
    fn a_run_of_refusals_breaks_the_path_and_one_send_ends_it() {
        let t0 = Instant::now();
        let mut h = SendHealth::default();
        h.record(t0, &refused(10055));
        h.record(t0 + s(1), &refused(10022));
        assert!(!send_path_broken(&h, t0 + s(9)), "two refusals: a blip");
        h.record(t0 + s(2), &refused(10022));
        assert!(!send_path_broken(&h, t0 + s(4)), "not for the window yet");
        assert!(send_path_broken(&h, t0 + SEND_PATH_BROKEN_AFTER));
        assert_eq!(h.failing_since, Some(t0));
        assert_eq!(h.failures, 3);
        assert_eq!(h.last_code, Some(10022));

        h.record(t0 + s(6), &Ok(()));
        assert_eq!(h, SendHealth::default());
        assert!(!send_path_broken(&h, t0 + s(60)));
    }

    /// A full socket, or a failure that is not the path's, neither starts,
    /// extends nor ends a run.
    #[test]
    fn other_failures_say_nothing_about_the_path() {
        let t0 = Instant::now();
        let mut h = SendHealth::default();
        h.record(t0, &Err(SendError::TimedOut(CONTROL_SEND_CAP)));
        h.record(t0, &refused(10054));
        assert_eq!(h, SendHealth::default());
        for k in 0..3 {
            h.record(t0 + s(k), &refused(10022));
        }
        h.record(t0 + s(4), &Err(SendError::TimedOut(CONTROL_SEND_CAP)));
        h.record(t0 + s(5), &refused(10054));
        assert_eq!(h.failures, 3);
        assert!(send_path_broken(&h, t0 + s(5)));
    }

    #[test]
    fn only_a_response_or_a_cookie_answers_our_initiation() {
        for (kind, answers) in [(1u8, false), (2, true), (3, true), (4, false)] {
            let mut datagram = [0u8; 92];
            datagram[0] = kind;
            assert_eq!(answers_our_initiation(&datagram), answers, "type {kind}");
        }
        assert!(!answers_our_initiation(&[]));
    }
}

/// The establish-time handshake against a real in-process responder on
/// loopback — boringtun on both ends, no mocks.
#[cfg(test)]
pub(crate) mod handshake_tests {
    use super::*;
    #[cfg(target_os = "windows")]
    use crate::vpn::data_plane::{Counters, DataPlane};
    use boringtun::noise::rate_limiter::RateLimiter;
    use std::sync::atomic::AtomicUsize;

    pub(crate) struct Responder {
        endpoint: String,
        server_public_b64: String,
        client_secret: StaticSecret,
        pub(crate) initiations_seen: Arc<AtomicUsize>,
        /// The sender index of every initiation, as it crossed the wire
        /// (bytes 4..8, little-endian).
        sender_indices: Arc<FastMutex<Vec<u32>>>,
    }

    /// A WireGuard responder on 127.0.0.1. `under_load` makes it demand a
    /// cookie (rate-limit limit 0) — the path W1-033 is about. `ignore_first`
    /// drops that many initiations unanswered — a lossy or filtering network.
    pub(crate) async fn responder(under_load: bool, ignore_first: usize) -> Responder {
        let server_secret = crate::utils::os_rng::x25519_static_secret();
        let server_public = PublicKey::from(&server_secret);
        let client_secret = crate::utils::os_rng::x25519_static_secret();
        let client_public = PublicKey::from(&client_secret);
        let limiter = under_load.then(|| Arc::new(RateLimiter::new(&server_public, 0)));
        let mut tunn = Tunn::new(server_secret, client_public, None, None, 1, limiter);

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap().to_string();
        let seen = Arc::new(AtomicUsize::new(0));
        let seen_task = Arc::clone(&seen);
        let indices = Arc::new(FastMutex::new(Vec::new()));
        let indices_task = Arc::clone(&indices);
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut out = [0u8; 2048];
            loop {
                let Ok((n, from)) = socket.recv_from(&mut buf).await else {
                    return;
                };
                if n == 148 {
                    let index = u32::from_le_bytes(buf[4..8].try_into().unwrap());
                    indices_task.lock().push(index);
                }
                if n == 148 && seen_task.fetch_add(1, Ordering::SeqCst) < ignore_first {
                    continue;
                }
                if let TunnResult::WriteToNetwork(reply) =
                    tunn.decapsulate(Some(from.ip()), &buf[..n], &mut out)
                {
                    let _ = socket.send_to(reply, from).await;
                }
            }
        });
        Responder {
            endpoint,
            server_public_b64: BASE64.encode(server_public.as_bytes()),
            client_secret,
            initiations_seen: seen,
            sender_indices: indices,
        }
    }

    pub(crate) async fn connect(r: &Responder) -> Result<WireGuardSession, String> {
        WireGuardSession::new(
            WgPrivateKey(Box::new(r.client_secret.clone())),
            &r.server_public_b64,
            &r.endpoint,
            None,
            0,
        )
        .await
    }

    /// A session with the relay it shook hands with. The relay is run by hand
    /// from there on: it reads and says nothing unless the test makes it.
    /// Its one caller, `over_a_real_session` in auto_reconnect.rs, is Linux's.
    #[cfg(target_os = "linux")]
    pub(crate) async fn a_session_and_its_relay_by_hand() -> (WireGuardSession, Tunn, UdpSocket) {
        let server_secret = crate::utils::os_rng::x25519_static_secret();
        let server_public = PublicKey::from(&server_secret);
        let client_secret = crate::utils::os_rng::x25519_static_secret();
        let client_public = PublicKey::from(&client_secret);
        let mut relay = Tunn::new(server_secret, client_public, None, None, 1, None);
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap().to_string();
        let public_b64 = BASE64.encode(server_public.as_bytes());
        let private_key = WgPrivateKey(Box::new(client_secret));

        let connecting = WireGuardSession::new(private_key, &public_b64, &endpoint, None, 0);
        let answering = async {
            let (mut buf, mut out) = ([0u8; 2048], [0u8; 2048]);
            let (n, from) = socket.recv_from(&mut buf).await.unwrap();
            match relay.decapsulate(Some(from.ip()), &buf[..n], &mut out) {
                TunnResult::WriteToNetwork(answer) => socket.send_to(answer, from).await.unwrap(),
                _ => panic!("the relay did not answer"),
            }
        };
        let (session, _) = tokio::join!(connecting, answering);
        (session.expect("handshake"), relay, socket)
    }

    #[tokio::test]
    async fn a_session_exists_when_the_handshake_reports_success() {
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        assert!(session.tunnel.lock().time_since_last_handshake().is_some());
    }

    #[tokio::test]
    async fn a_key_of_another_length_is_refused_before_anything_is_sent() {
        let r = responder(false, 0).await;
        let good = r.server_public_b64.as_str();
        for len in [1, 31, 33, 64] {
            let odd = BASE64.encode(vec![7u8; len]);
            for (server, preshared, whose) in [
                (good, Some(odd.as_str()), "preshared"),
                (odd.as_str(), None, "server"),
            ] {
                let key = WgPrivateKey::generate();
                let refused = WireGuardSession::new(key, server, &r.endpoint, preshared, 0).await;
                let want = format!("Invalid {whose} key length: {len}");
                assert_eq!(refused.err(), Some(want));
            }
        }
        assert_eq!(r.initiations_seen.load(Ordering::SeqCst), 0);
    }

    /// MR-2114: a session's first initiation carries a sender index of its
    /// own, read off the wire. With boringtun's index fixed at 0 it was 1 in
    /// every session (`0 << 8 | 1`), which marked this client to anyone on
    /// the path and counted its rekeys.
    #[tokio::test]
    async fn every_session_starts_from_a_random_sender_index() {
        let mut first = Vec::new();
        for _ in 0..2 {
            let r = responder(false, 0).await;
            let _session = connect(&r).await.expect("handshake");
            let index = r.sender_indices.lock().first().copied();
            first.push(index.expect("the responder saw no initiation"));
        }
        assert!(
            first.iter().all(|&index| index != 1),
            "a fixed first sender index: {first:#x?}"
        );
        // Two random 24-bit indices collide with probability 2^-24.
        assert_ne!(first[0], first[1], "two sessions, one sender index");
    }

    /// boringtun gets the preshared key as it was given, before our copy is
    /// wiped: the relay's answer opens only with the key the relay holds. An
    /// empty text is no key.
    #[tokio::test]
    async fn a_session_runs_on_the_preshared_key_it_is_given() {
        let key = [0x5Au8; 32];
        let text = BASE64.encode(key);
        for (relays, ours) in [(Some(key), text.as_str()), (None, "")] {
            let server_secret = crate::utils::os_rng::x25519_static_secret();
            let server_public = PublicKey::from(&server_secret);
            let private_key = WgPrivateKey::generate();
            let client_public = private_key.public_key();
            let tunn = Tunn::new(server_secret, client_public, relays, None, 1, None);
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let endpoint = socket.local_addr().unwrap().to_string();
            let _relay = relay(tunn, socket, 1);
            let session = WireGuardSession::new(
                private_key,
                &BASE64.encode(server_public.as_bytes()),
                &endpoint,
                Some(ours),
                0,
            )
            .await
            .expect("handshake");
            assert!(session.tunnel.lock().time_since_last_handshake().is_some());
        }
    }

    /// A text with one wrong character, or a key of another length, is
    /// refused with its reason before anything is sent.
    #[tokio::test]
    async fn a_text_that_is_no_preshared_key_is_refused() {
        let r = responder(false, 0).await;
        let key = |length: usize| BASE64.encode(vec![0x5Au8; length]);
        for (text, refusal) in [
            (key(32).replace('=', "!"), "Invalid preshared key: "),
            (key(31), "Invalid preshared key length: 31"),
            (key(33), "Invalid preshared key length: 33"),
        ] {
            let refused = WireGuardSession::new(
                WgPrivateKey::generate(),
                &r.server_public_b64,
                &r.endpoint,
                Some(text.as_str()),
                0,
            )
            .await;
            let err = refused.err().expect("refused");
            assert!(err.starts_with(refusal), "{err}");
        }
        assert_eq!(r.initiations_seen.load(Ordering::SeqCst), 0);
    }

    /// W1-033: a relay under load answers the first initiation with a cookie
    /// reply. That used to count as a completed handshake (`Done`), so the
    /// connect reported success with no session. Now the initiation is sent
    /// again with the cookie, and success means a session exists.
    #[tokio::test]
    async fn a_cookie_reply_is_not_a_handshake() {
        let r = responder(true, 0).await;
        let session = connect(&r).await.expect("handshake through the cookie");
        assert!(
            session.tunnel.lock().time_since_last_handshake().is_some(),
            "success was reported without a session"
        );
        assert!(
            r.initiations_seen.load(Ordering::SeqCst) >= 2,
            "the initiation was not re-sent with the cookie"
        );
    }

    /// The retries really re-send. They used to fail on the spot with
    /// "Failed to generate handshake: Done", because boringtun refuses a new
    /// initiation while the unanswered one is still in progress.
    #[tokio::test]
    async fn a_lost_initiation_is_retried_for_real() {
        let r = responder(false, 1).await;
        let session = connect(&r).await.expect("second attempt answered");
        assert!(session.tunnel.lock().time_since_last_handshake().is_some());
        assert_eq!(r.initiations_seen.load(Ordering::SeqCst), 2);
    }

    /// A network that eats every initiation ends in the no-response marker the
    /// stealth fallback classifies on — not in the retry's own error.
    #[tokio::test]
    async fn a_silent_network_ends_in_the_transport_marker() {
        let r = responder(false, usize::MAX).await;
        let err = connect(&r).await.err().expect("nothing answers");
        assert!(err.contains(ERR_HANDSHAKE_NO_RESPONSE), "{err}");
        assert_eq!(
            r.initiations_seen.load(Ordering::SeqCst),
            WireGuardSession::MAX_HANDSHAKE_RETRIES as usize
        );
    }

    /// A build cut short knows whether the relay was silent: after one whole
    /// attempt without an answer it does, inside the first it does not.
    #[tokio::test(start_paused = true)]
    async fn a_build_cut_short_knows_that_the_relay_was_silent() {
        for (limit, silent) in [
            (HANDSHAKE_RESPONSE_TIMEOUT / 2, false),
            (
                HANDSHAKE_RESPONSE_TIMEOUT + Duration::from_millis(100),
                true,
            ),
        ] {
            let r = responder(false, usize::MAX).await;
            let mark = Arc::new(AtomicBool::new(false));
            let build = tokio::time::timeout(limit, connect(&r));
            let built = RELAY_SILENT.scope(Arc::clone(&mark), build).await;
            assert!(built.is_err(), "not cut short after {limit:?}");
            assert_eq!(mark.load(Ordering::SeqCst), silent, "after {limit:?}");
        }
    }

    /// A relay that answers a later attempt is not silent: what takes long
    /// after its handshake is the setup.
    #[tokio::test]
    async fn an_answer_takes_the_silence_back() {
        let r = responder(false, 1).await;
        let mark = Arc::new(AtomicBool::new(false));
        RELAY_SILENT
            .scope(Arc::clone(&mark), connect(&r))
            .await
            .expect("second attempt answered");
        assert_eq!(r.initiations_seen.load(Ordering::SeqCst), 2);
        assert!(!mark.load(Ordering::SeqCst));
    }

    /// A relay run by hand: it answers handshakes and hands back the IP
    /// packets it decrypts — `want` of them, or what arrived before it heard
    /// nothing for two seconds.
    fn relay(
        mut tunn: Tunn,
        socket: UdpSocket,
        want: usize,
    ) -> tokio::task::JoinHandle<Vec<Vec<u8>>> {
        tokio::spawn(async move {
            let (mut buf, mut out) = ([0u8; 2048], [0u8; 2048]);
            let mut packets = Vec::new();
            while packets.len() < want {
                let Ok(Ok((n, from))) =
                    tokio::time::timeout(Duration::from_secs(2), socket.recv_from(&mut buf)).await
                else {
                    break;
                };
                match tunn.decapsulate(Some(from.ip()), &buf[..n], &mut out) {
                    TunnResult::WriteToNetwork(reply) => {
                        let _ = socket.send_to(reply, from).await;
                    }
                    TunnResult::WriteToTunnelV4(packet, _) => packets.push(packet.to_vec()),
                    _ => {}
                }
            }
            packets
        })
    }

    /// An IPv4 packet the relay's boringtun accepts (it reads the version,
    /// the total length and the source address).
    fn ipv4_packet(tag: u8) -> Vec<u8> {
        let mut packet = vec![0u8; 24];
        packet[0] = 0x45;
        packet[3] = 24;
        packet[12..16].copy_from_slice(&[10, 7, 0, 2]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        packet[20..].copy_from_slice(&[tag; 4]);
        packet
    }

    /// A session connected to a hand-run relay, then put back into the state
    /// in which boringtun QUEUES what it is asked to send: no keys. A fresh
    /// `Tunn` with the same keys stands in for an expired session (boringtun
    /// drops its keys 540 s after the last handshake), which a test cannot
    /// wait for.
    async fn a_session_without_keys(
        want: usize,
    ) -> (WireGuardSession, tokio::task::JoinHandle<Vec<Vec<u8>>>) {
        let server_secret = crate::utils::os_rng::x25519_static_secret();
        let server_public = PublicKey::from(&server_secret);
        let client_secret = crate::utils::os_rng::x25519_static_secret();
        let tunn = Tunn::new(
            server_secret,
            PublicKey::from(&client_secret),
            None,
            None,
            1,
            None,
        );
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap().to_string();
        let relay = relay(tunn, socket, want);
        let session = WireGuardSession::new(
            WgPrivateKey(Box::new(client_secret.clone())),
            &BASE64.encode(server_public.as_bytes()),
            &endpoint,
            None,
            0,
        )
        .await
        .expect("handshake");
        *session.tunnel.lock() = Tunn::new(client_secret, server_public, None, None, 2, None);
        (session, relay)
    }

    /// P1-dk-boringtun-queue-never-drained (MR-792), the connect's handshake:
    /// packets sent while the handshake is still in flight are queued by
    /// boringtun, and reach the relay once it completes. Without the drain
    /// they stayed in boringtun's queue and the relay saw only the keepalive.
    #[tokio::test]
    async fn packets_queued_behind_the_handshake_reach_the_relay_after_it() {
        let (session, relay) = a_session_without_keys(2).await;
        let mut dst = [0u8; 2048];
        assert!(
            matches!(session.seal(&ipv4_packet(1), &mut dst), Outbound::Send(_)),
            "an initiation"
        );
        assert!(matches!(
            session.seal(&ipv4_packet(2), &mut dst),
            Outbound::Queued
        ));

        session.handshake().await.expect("the relay answers");

        assert_eq!(relay.await.unwrap(), vec![ipv4_packet(1), ipv4_packet(2)]);
    }

    /// The same contract on the receive path (`recv_packet`, the unix
    /// loops), where a rekey's handshake answer arrives: the reply goes out
    /// and the packets queued behind it follow.
    #[tokio::test]
    async fn packets_queued_behind_a_rekey_reach_the_relay_after_its_answer() {
        let (session, relay) = a_session_without_keys(2).await;
        let mut dst = [0u8; 2048];
        let Outbound::Send(initiation) = session.seal(&ipv4_packet(1), &mut dst) else {
            panic!("no initiation");
        };
        session.socket().send(initiation).await.unwrap();
        assert!(matches!(
            session.seal(&ipv4_packet(2), &mut dst),
            Outbound::Queued
        ));

        // `readable` can report a readiness that is already spent, and
        // `recv_packet` does not wait, so read until the answer is in.
        let answered = tokio::time::timeout(Duration::from_secs(2), async {
            while session.tunnel.lock().time_since_last_handshake().is_none() {
                session.socket().readable().await.unwrap();
                assert_eq!(
                    session.recv_packet().await,
                    Ok(None),
                    "a handshake answer, not a packet"
                );
            }
        });
        answered.await.expect("the relay answers the rekey");

        assert_eq!(relay.await.unwrap(), vec![ipv4_packet(1), ipv4_packet(2)]);
    }

    /// W1-003: a roam swaps the socket in place — the receive loop's
    /// subscription sees the new one — and proves the new path with a forced
    /// initiation on the SAME session, which the relay answers at the new
    /// source address. The response watch starts the new path clean.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn a_rebind_moves_the_session_to_a_new_socket_and_proves_the_path() {
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        let mut follower = session.subscribe_socket();
        let old = session.socket().local_addr().unwrap();

        session.rebind().await.expect("rebind");

        let new = session.socket().local_addr().unwrap();
        assert_ne!(old.port(), new.port(), "a fresh socket, not the old one");
        assert!(follower.has_changed().unwrap(), "the receive loop is told");
        assert_eq!(
            follower.borrow_and_update().local_addr().unwrap(),
            new,
            "and it gets the new socket"
        );

        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), session.socket().recv(&mut buf))
            .await
            .expect("the relay answers on the new path")
            .unwrap();
        let mut out = [0u8; 2048];
        assert!(
            matches!(session.open(&buf[..n], &mut out), Opened::Reply(_)),
            "a handshake response, confirmed with a keepalive"
        );
        assert_eq!(
            r.initiations_seen.load(Ordering::SeqCst),
            2,
            "one initiation for the connect, one for the new path"
        );
        assert!(!session.peer_unresponsive());
    }

    /// MR-3225: an adapter loss is reported once (the first report is the one
    /// the data plane logs and wakes the reconnect loop for), and the session
    /// never forgets it. A rebuilt socket does not bring the Wintun session
    /// back: only the teardown and re-dial the loss leads to do.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn an_adapter_loss_is_reported_once_and_outlives_a_rebind() {
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        assert!(!session.adapter_lost(), "a new session has its adapter");

        assert!(session.mark_adapter_lost(), "the first report");
        assert!(!session.mark_adapter_lost(), "a second report");
        assert!(session.adapter_lost());

        session.rebind().await.expect("rebind");
        assert!(
            session.adapter_lost(),
            "a rebuilt socket forgot the lost adapter"
        );
    }

    /// A running packet path on an adapter of its own: the real Wintun driver
    /// below it, a WireGuard responder on 127.0.0.1 above it. No route, address
    /// or DNS server is set, so no traffic of the machine goes through it.
    #[cfg(target_os = "windows")]
    async fn plane_on(name: &str) -> (DataPlane, Arc<WireGuardSession>, Responder) {
        let dll = std::env::var("BIRDO_TEST_WINTUN_DLL")
            .expect("BIRDO_TEST_WINTUN_DLL: the full path of the pinned wintun.dll");
        // SAFETY: the caller names a wintun.dll whose archive it checked
        // against the pin (tests.yml's step does).
        let wintun = unsafe { wintun::load_from_path(&dll) }.expect("load wintun.dll");
        let adapter = wintun::Adapter::create(&wintun, name, "BirdoTest", None)
            .expect("create a Wintun adapter (needs an administrator)");
        let ring = adapter
            .start_session(wintun::MAX_RING_CAPACITY)
            .expect("start a Wintun session");
        let relay = responder(false, 0).await;
        let session = Arc::new(connect(&relay).await.expect("handshake"));
        let counters = Counters {
            bytes_sent: Arc::default(),
            bytes_received: Arc::default(),
            packets_sent: Arc::default(),
            packets_received: Arc::default(),
        };
        let plane = DataPlane::start(Arc::new(ring), Arc::clone(&session), counters)
            .expect("start the data plane");
        (plane, session, relay)
    }

    /// MR-3225 on the real driver: an adapter that is disabled under a running
    /// packet path is reported, and the reconnect loop is woken, within seconds
    /// and without one received packet.
    #[cfg(target_os = "windows")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs an administrator and the Wintun driver: run by tests.yml's adapter step"]
    async fn real_adapter_disabled_is_reported() {
        const NAME: &str = "BirdoTest loss";
        let (plane, session, _relay) = plane_on(NAME).await;
        let mut wakes = crate::vpn::network_events::subscribe();
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert!(!session.adapter_lost(), "lost before it was disabled");
        let before = *wakes.borrow_and_update();

        // By its name: ours and no other.
        let out = tokio::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!("Disable-NetAdapter -Name '{NAME}' -Confirm:$false"))
            .output()
            .await
            .expect("run Disable-NetAdapter");
        assert!(out.status.success(), "Disable-NetAdapter failed: {out:?}");

        let disabled = Instant::now();
        while !session.adapter_lost() && disabled.elapsed() < Duration::from_secs(10) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (lost, after) = (session.adapter_lost(), disabled.elapsed());
        let now = *wakes.borrow_and_update();
        plane.stop().await;
        assert!(lost, "the adapter is gone and nothing reported it");
        assert_ne!(now, before, "the loss did not wake the reconnect loop");
        println!("adapter loss reported {after:?} after the disable returned");
    }

    /// The control: our own stop on the same kind of adapter is not a loss.
    #[cfg(target_os = "windows")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    #[ignore = "needs an administrator and the Wintun driver: run by tests.yml's adapter step"]
    async fn real_adapter_stopped_by_us_is_not_a_loss() {
        let (plane, session, _relay) = plane_on("BirdoTest stop").await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        plane.stop().await;
        assert!(!session.adapter_lost(), "a clean stop read as a loss");
    }

    fn refused(code: i32) -> Result<(), SendError> {
        Err(SendError::Io(std::io::Error::from_raw_os_error(code)))
    }

    /// Interface loss (device test, 2026-10-07), on loopback: the OS refuses
    /// the socket's sends with WSAEINVAL — recorded exactly as the packet path
    /// records them — until the send-path rule reads the path broken. The
    /// rebuild gives a fresh socket with a clean record; its forced initiation
    /// reaches the relay and is answered, which is the proof a re-prove window
    /// waits for; and sends go out again.
    #[cfg(target_os = "windows")]
    #[tokio::test]
    async fn a_socket_the_os_refuses_is_rebuilt_and_sends_resume() {
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        let old = session.socket().local_addr().unwrap();
        let t0 = Instant::now();
        for k in 0..4u64 {
            session.note_send(t0 + Duration::from_secs(2 * k), &refused(10022));
        }
        let health = session.send_health();
        assert_eq!((health.failures, health.last_code), (4, Some(10022)));
        assert!(send_path_broken(&health, t0 + Duration::from_secs(6)));
        let proven_before = session.responses.lock().last_proof;

        session.rebind().await.expect("rebuilt");

        assert_ne!(session.socket().local_addr().unwrap().port(), old.port());
        assert_eq!(
            session.send_health(),
            SendHealth::default(),
            "the new socket starts with a clean record"
        );
        let mut buf = [0u8; 2048];
        let n = tokio::time::timeout(Duration::from_secs(2), session.socket().recv(&mut buf))
            .await
            .expect("the relay answers the rebuilt socket")
            .unwrap();
        let mut out = [0u8; 2048];
        assert!(matches!(
            session.open(&buf[..n], &mut out),
            Opened::Reply(_)
        ));
        assert!(
            session.responses.lock().last_proof > proven_before,
            "the answer to our initiation is proof"
        );
        assert_eq!(r.initiations_seen.load(Ordering::SeqCst), 2);

        let sent = send_capped(&session.socket(), &[0u8; 32]).await;
        assert!(sent.is_ok(), "sends go out again");
        session.note_send(Instant::now(), &sent);
        assert_eq!(session.send_health(), SendHealth::default());
    }

    /// The send record on a live session: a send that leaves with nothing
    /// open touches nothing, refusals open a run, a full socket is ignored,
    /// and the next datagram that leaves ends the run.
    #[tokio::test]
    async fn a_send_that_leaves_ends_a_run_of_refusals() {
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        let t0 = Instant::now();
        session.note_send(t0, &Ok(()));
        assert_eq!(session.send_health(), SendHealth::default());
        for k in 0..3 {
            session.note_send(t0 + Duration::from_secs(k), &refused(10051));
        }
        session.note_send(
            t0 + Duration::from_secs(4),
            &Err(SendError::TimedOut(CONTROL_SEND_CAP)),
        );
        assert_eq!(session.send_health().failures, 3);
        session.note_send(t0 + Duration::from_secs(5), &Ok(()));
        assert_eq!(session.send_health(), SendHealth::default());
    }

    /// Interface loss, the trap itself: a relay with traffic for us and no
    /// answer from us initiates handshakes of its own, and boringtun answers
    /// them and reads the session as freshly handshaked — whether or not the
    /// answer ever leaves. That reset the age every re-prove window and the
    /// 180 s backstop read. Only the relay's answer to an initiation of OURS
    /// is proof.
    #[tokio::test]
    async fn only_an_answer_to_our_initiation_proves_the_path() {
        let server_secret = crate::utils::os_rng::x25519_static_secret();
        let server_public = PublicKey::from(&server_secret);
        let client_secret = crate::utils::os_rng::x25519_static_secret();
        let mut relay = Tunn::new(
            server_secret,
            PublicKey::from(&client_secret),
            None,
            None,
            1,
            None,
        );
        let relay_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = relay_socket.local_addr().unwrap().to_string();
        let private_key = WgPrivateKey(Box::new(client_secret));
        let public_b64 = BASE64.encode(server_public.as_bytes());
        let connecting = tokio::spawn(async move {
            WireGuardSession::new(private_key, &public_b64, &endpoint, None, 0).await
        });
        let mut buf = [0u8; 2048];
        let mut out = [0u8; 2048];
        let (n, from) = relay_socket.recv_from(&mut buf).await.unwrap();
        if let TunnResult::WriteToNetwork(reply) =
            relay.decapsulate(Some(from.ip()), &buf[..n], &mut out)
        {
            relay_socket.send_to(reply, from).await.unwrap();
        }
        let session = connecting.await.unwrap().expect("handshake");
        let proven_at_connect = session.responses.lock().last_proof;
        assert!(
            proven_at_connect.is_some(),
            "the connect's handshake is proof"
        );

        // The relay initiates; we answer (and the answer may never leave).
        // boringtun's `handle_handshake_init` stamps the session it answered
        // as established right here — what reset the age.
        let init = match relay.format_handshake_initiation(&mut buf, true) {
            TunnResult::WriteToNetwork(init) => init.to_vec(),
            _ => panic!("the relay could not initiate"),
        };
        let mut plain = [0u8; 2048];
        assert!(matches!(session.open(&init, &mut plain), Opened::Reply(_)));
        let watch = *session.responses.lock();
        assert_eq!(watch.last_proof, proven_at_connect, "that is no proof");
        assert!(watch.last_rx.is_some(), "though the relay is heard");

        // An initiation of ours, answered by the relay: proof.
        let mut dst = [0u8; WIREGUARD_OVERHEAD];
        let len = match session
            .tunnel
            .lock()
            .format_handshake_initiation(&mut dst, true)
        {
            TunnResult::WriteToNetwork(ours) => ours.len(),
            _ => panic!("no initiation"),
        };
        let answer = match relay.decapsulate(None, &dst[..len], &mut out) {
            TunnResult::WriteToNetwork(answer) => answer.to_vec(),
            _ => panic!("the relay did not answer"),
        };
        assert!(answers_our_initiation(&answer));
        assert!(matches!(
            session.open(&answer, &mut plain),
            Opened::Reply(_)
        ));
        assert!(session.responses.lock().last_proof > proven_at_connect);
        assert!(session.proof_age() < Duration::from_secs(1));
    }

    /// MR-848: a failed timer tick is logged once, on every system (the
    /// callers only pass it on); the rest are counted, until a new handshake
    /// makes the next one news again.
    #[tokio::test]
    async fn a_timer_error_is_logged_once_per_handshake_and_the_rest_are_counted() {
        use boringtun::noise::errors::WireGuardError;
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        let first = session.timer_failed(&WireGuardError::InvalidPacket);
        assert!(first
            .expect("the first is logged")
            .contains("InvalidPacket"));
        for _ in 0..3 {
            assert_eq!(
                session.timer_failed(&WireGuardError::ConnectionExpired),
                None
            );
        }
        assert_eq!(session.timer_errors.load(Ordering::SeqCst), 4);

        let later = Instant::now() + Duration::from_secs(60);
        session.publish(Some(Duration::ZERO), None, later);
        let next = session.timer_failed(&WireGuardError::ConnectionExpired);
        assert!(next.expect("news again").contains("session expired"));

        let source = include_str!("wireguard_new.rs");
        let tick = &source[source
            .find("pub(crate) fn tick_timers<")
            .expect("tick_timers")..];
        let tick = &tick[..tick.find("\n    }").expect("end of fn")];
        assert!(tick.contains("if let Some(line) = self.timer_failed(&e) {"));
    }

    /// WIN-FIX-3 P0, reproduced. boringtun stalls inside its own lock — it
    /// logs from there, and in T5 a log write did not return — while the
    /// status choke point, the stats poll and the reconnect loop go on asking
    /// the session how it is. Before the fix each of them took that lock on a
    /// tokio worker: `handshake_age` and `get_latency_ms` here never returned,
    /// one worker was lost per 2 s stats poll, and once they were all gone
    /// IPC, Disconnect and recovery went with them while the kill switch held
    /// the block. Now they read what the last timer tick published, and a
    /// nudge that needs the lock gives up on it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn nothing_outside_the_packet_path_waits_for_a_stalled_session() {
        let r = responder(false, 0).await;
        let session = Arc::new(connect(&r).await.expect("handshake"));
        let mut timer = [0u8; WIREGUARD_OVERHEAD];
        let _ = session.tick_timers(&mut timer);

        let stalled = session.tunnel.lock();
        let (tx, rx) = std::sync::mpsc::channel();
        let reader = Arc::clone(&session);
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let readings = runtime.block_on(async {
                let age = reader.handshake_age();
                let rtt = reader.get_latency_ms().await;
                let unresponsive = reader.peer_unresponsive();
                let stalled_path = packet_path_stalled(reader.last_progress(), Instant::now());
                reader.force_handshake().await;
                (age, rtt, unresponsive, stalled_path)
            });
            let _ = tx.send(readings);
        });
        let readings = rx.recv_timeout(Duration::from_secs(3));
        drop(stalled);
        thread.join().unwrap();

        let (age, rtt, unresponsive, stalled_path) =
            readings.expect("a reader waited on boringtun's lock");
        assert!(age < Duration::from_secs(5), "{age:?}");
        assert!(rtt.is_some(), "the handshake's round trip is published");
        assert!(!unresponsive);
        assert!(!stalled_path, "it ticked just now");
    }

    /// The tick is what the stall rule reads, and a session that has not
    /// ticked yet is starting, not stalled.
    #[test]
    fn a_packet_path_is_stalled_only_after_ticking_and_falling_silent() {
        let t0 = Instant::now();
        assert!(!packet_path_stalled(None, t0 + Duration::from_secs(600)));
        assert!(!packet_path_stalled(Some(t0), t0 + Duration::from_secs(9)));
        assert!(packet_path_stalled(Some(t0), t0 + PACKET_PATH_STALL));
        assert_eq!(PACKET_PATH_STALL, Duration::from_secs(10));
    }

    /// WIN3-003: a sleep is not a stall. The first look after an hour in
    /// standby finds the tick from before it — `Instant` counted the hour —
    /// and the receive task ticks again a moment later. Judged on that one
    /// look, the tunnel was torn down and re-dialled on every such wake.
    #[test]
    fn a_sleep_is_not_a_stalled_packet_path() {
        let s = Duration::from_secs;
        let t0 = Instant::now();
        let mut watch = StallWatch::default();
        let woke = t0 + s(3600);
        assert!(!watch.observe(Some(t0), woke), "judged on one look");
        let ticked = woke + Duration::from_millis(250);
        assert!(!watch.observe(Some(ticked), woke + s(5)));
        assert!(!watch.observe(Some(woke + s(9)), woke + s(10)));

        // A path that stops after that is still found, on the second look.
        let last = woke + s(10);
        assert!(!watch.observe(Some(last), last + PACKET_PATH_STALL));
        assert!(watch.observe(Some(last), last + PACKET_PATH_STALL + s(5)));
    }

    /// Linux and Windows refuse to connect a UDP socket to the broadcast address
    /// (no permission for it, or no route), so this needs no network. Not on
    /// macOS: it may refuse only the send, which this test does not make.
    #[cfg(any(windows, target_os = "linux"))]
    #[tokio::test]
    async fn a_relay_this_computer_refuses_to_reach_ends_in_the_transport_marker() {
        let err = connected_socket("255.255.255.255:51820".parse().unwrap())
            .await
            .expect_err("a broadcast address is refused");
        assert!(
            err.starts_with(ERR_HANDSHAKE_BLOCKED) || err.starts_with(ERR_HANDSHAKE_NO_ROUTE),
            "{err}"
        );
        assert!(err.contains(": Failed to connect to endpoint: "), "{err}");
    }

    #[test]
    fn only_a_handshake_this_computer_did_not_send_gets_a_marker() {
        use std::io::{Error, ErrorKind};
        let text = |e: Error| towards_relay_failed("Failed to send handshake", &e);
        for (kind, marker) in [
            (ErrorKind::PermissionDenied, ERR_HANDSHAKE_BLOCKED),
            (ErrorKind::NetworkUnreachable, ERR_HANDSHAKE_NO_ROUTE),
            (ErrorKind::HostUnreachable, ERR_HANDSHAKE_NO_ROUTE),
        ] {
            let text = text(Error::from(kind));
            assert!(text.starts_with(marker), "{text}");
            assert!(text.contains(": Failed to send handshake: "), "{text}");
            assert_eq!(
                text.starts_with(ERR_HANDSHAKE_NO_ROUTE_OR_PF),
                cfg!(target_os = "macos") && kind == ErrorKind::HostUnreachable,
                "{text}"
            );
        }
        for kind in [
            ErrorKind::TimedOut,
            ErrorKind::ConnectionReset,
            ErrorKind::AddrNotAvailable,
            ErrorKind::NotConnected,
        ] {
            let text = text(Error::from(kind));
            assert!(text.starts_with("Failed to send handshake: "), "{text}");
        }
        #[cfg(windows)]
        for (code, marker) in [
            (10013, ERR_HANDSHAKE_BLOCKED),
            (10051, ERR_HANDSHAKE_NO_ROUTE),
            (10065, ERR_HANDSHAKE_NO_ROUTE),
        ] {
            let text = text(Error::from_raw_os_error(code));
            assert!(text.starts_with(marker), "{code}: {text}");
        }
        // The send of the handshake itself: no socket refuses it on demand.
        let source = include_str!("wireguard_new.rs");
        let body = &source[source.find("async fn send_initiation(").expect("fn")..];
        let body = &body[..body.find("\n    }").expect("end of fn")];
        assert!(body.contains("towards_relay_failed(\"Failed to send handshake\", &e)"));
    }

    /// WIN3-013: the sends off the packet path are capped like the ones on
    /// it (`data_plane`'s pin covers the receive loop). A forced handshake,
    /// a rebind or a timer tick whose UDP send waited unbounded held up the
    /// reconnect loop's step, or the unix packet loop, with it.
    #[test]
    fn every_control_send_off_the_packet_path_is_capped() {
        let source = include_str!("wireguard_new.rs");
        for signature in [
            "pub async fn force_handshake(&self)",
            "pub(crate) async fn rebind(&self)",
            "pub async fn update_timers(&self)",
        ] {
            let body = &source[source.find(signature).expect(signature)..];
            let body = &body[..body.find("\n    }").expect("end of fn")];
            assert!(body.contains("send_capped(&self.socket(), "), "{signature}");
            assert!(!body.contains(".send("), "{signature}");
        }
    }

    /// Review of #254: one refused handshake send on the rebuilt socket — an
    /// address still settling just after the Wi-Fi returns — does not fail
    /// the rebuild into a full re-dial. It is recorded, and the socket kept
    /// for the re-prove window and the send-path rule to judge.
    #[test]
    fn a_refused_first_send_does_not_fail_the_rebuild() {
        let source = include_str!("wireguard_new.rs").replace('\r', "");
        let body = &source[source
            .find("pub(crate) async fn rebind(&self)")
            .expect("rebind")..];
        let body = &body[..body.find("\n    }").expect("end of fn")];
        let send = body
            .find("let sent = send_capped(&self.socket(), &dst[..len]).await;")
            .expect("the forced initiation");
        let after = &body[send..];
        assert!(after.contains("self.note_send(Instant::now(), &sent);"));
        assert!(after.contains("if let Err(e) = sent {"));
        assert!(
            !after.contains('?'),
            "a failed send must not end the rebuild: {after}"
        );
    }

    /// WIN3-012: a send thread stuck with a packet in hand is a stalled
    /// packet path, however freshly the receive task ticks; one that is done
    /// with its packet is not judged by it.
    #[test]
    fn a_send_thread_stuck_on_a_packet_stalls_the_path() {
        let s = Duration::from_secs;
        let t0 = Instant::now();
        assert_eq!(packet_path_progress(None, None), None);
        assert_eq!(packet_path_progress(Some(t0), None), Some(t0));
        assert_eq!(packet_path_progress(None, Some(t0)), Some(t0));
        assert_eq!(packet_path_progress(Some(t0 + s(9)), Some(t0)), Some(t0));
        assert_eq!(packet_path_progress(Some(t0), Some(t0 + s(1))), Some(t0));

        let mut watch = StallWatch::default();
        let look = |at: Duration| (packet_path_progress(Some(t0 + at), Some(t0)), t0 + at);
        let (progress, now) = look(PACKET_PATH_STALL);
        assert!(!watch.observe(progress, now));
        let (progress, now) = look(PACKET_PATH_STALL + STALL_CONFIRM);
        assert!(
            watch.observe(progress, now),
            "ticks went on; the send did not"
        );

        let mut watch = StallWatch::default();
        let done = packet_path_progress(Some(t0 + s(12)), None);
        assert!(!watch.observe(done, t0 + s(12)));
        assert!(!watch.observe(done, t0 + s(14)));
    }

    /// The second look must give the path [`STALL_CONFIRM`] to tick, and a
    /// looker that was itself away as long as the rule's window starts over.
    #[test]
    fn a_stall_needs_two_looks_at_the_same_tick() {
        let s = Duration::from_secs;
        let t0 = Instant::now();
        let mut watch = StallWatch::default();
        let first = t0 + PACKET_PATH_STALL;
        assert!(!watch.observe(Some(t0), first));
        assert!(!watch.observe(Some(t0), first + s(1)), "too soon to tell");
        assert!(watch.observe(Some(t0), first + STALL_CONFIRM));

        // The looker froze between its looks: no verdict from that pair.
        let mut watch = StallWatch::default();
        assert!(!watch.observe(Some(t0), first));
        assert!(!watch.observe(Some(t0), first + PACKET_PATH_STALL));
        assert!(watch.observe(Some(t0), first + PACKET_PATH_STALL + s(5)));

        // Not ticked yet, or ticking: nothing to suspect.
        assert!(!watch.observe(None, first + s(60)));
        assert!(!watch.observe(Some(first + s(59)), first + s(60)));
        assert_eq!(STALL_CONFIRM, s(2));
    }

    #[test]
    fn done_without_a_session_is_a_cookie_reply() {
        assert!(matches!(
            handshake_reply(TunnResult::Done, false),
            HandshakeReply::CookieReply
        ));
        assert!(matches!(
            handshake_reply(TunnResult::Done, true),
            HandshakeReply::Established { confirm: None }
        ));
    }

    /// A message boringtun wants sent ends the handshake only with a session
    /// behind it: without one the connect would report a tunnel it has not.
    #[test]
    fn a_message_for_the_relay_is_not_a_session() {
        let mut message = [2u8; 92];
        assert!(matches!(
            handshake_reply(TunnResult::WriteToNetwork(&mut message), false),
            HandshakeReply::Respond(_)
        ));
        assert!(matches!(
            handshake_reply(TunnResult::WriteToNetwork(&mut message), true),
            HandshakeReply::Established { confirm: Some(_) }
        ));
    }

    /// The fast dead-path rule counts our initiations until the relay answers
    /// one: the first, which a packet opens, and those boringtun's timer sends
    /// after it. Uncounted, a relay that is gone reads healthy for three
    /// minutes. A packet queued behind one is none, and a nudge sends no
    /// second one while the first is on its way: the relay's answer to that
    /// would fit neither.
    #[tokio::test]
    async fn every_unanswered_initiation_counts_and_nothing_else() {
        let (session, _relay) = a_session_without_keys(1).await;
        let count = || session.responses.lock().unanswered;
        let (mut dst, before) = ([0u8; 2048], Instant::now());
        assert_eq!(count(), 0);

        let opened = session.seal(&ipv4_packet(1), &mut dst);
        assert!(matches!(opened, Outbound::Send(data) if is_initiation(data)));
        let queued = session.seal(&ipv4_packet(2), &mut dst);
        assert!(matches!(queued, Outbound::Queued));
        session.force_handshake().await;
        assert_eq!(count(), 1);
        let watch = *session.responses.lock();
        assert!(watch.first_unanswered >= Some(before) && watch.last_tx >= Some(before));

        // boringtun's REKEY_TIMEOUT, on a clock of its own.
        tokio::time::sleep(Duration::from_millis(5_100)).await;
        let again = session.tick_timers(&mut dst).expect("no error");
        assert!(again.is_some_and(is_initiation));
        assert_eq!(count(), 2);
    }

    /// With keys a packet is traffic, not an initiation: counted as one, a
    /// few packets the relay need not answer would read as a dead relay, and
    /// a healthy tunnel would be torn down.
    #[tokio::test]
    async fn a_packet_sent_with_keys_is_no_initiation() {
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        let (mut dst, before) = ([0u8; 2048], Instant::now());
        for tag in 0..4 {
            let sent = session.seal(&ipv4_packet(tag), &mut dst);
            assert!(matches!(sent, Outbound::Send(_)));
        }
        let watch = *session.responses.lock();
        assert_eq!((watch.unanswered, watch.first_unanswered), (0, None));
        assert!(watch.last_tx >= Some(before));
    }

    /// Each timer tick is the packet path's sign of life, which the stall
    /// rule reads. A path that never showed one would never count as stalled.
    #[tokio::test]
    async fn a_timer_tick_is_the_packet_paths_sign_of_life() {
        let r = responder(false, 0).await;
        let session = connect(&r).await.expect("handshake");
        assert_eq!(session.last_progress(), None, "still starting");
        let before = Instant::now();
        let mut dst = [0u8; WIREGUARD_OVERHEAD];
        session.tick_timers(&mut dst).expect("no error");
        assert!(session.last_progress() >= Some(before));
    }

    /// A network that answers with something else is not one that swallows
    /// the handshake: only silence is what the Stealth Mode retry is for.
    #[tokio::test]
    async fn an_answer_that_is_no_handshake_is_not_silence() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = socket.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            while let Ok((_, from)) = socket.recv_from(&mut buf).await {
                let _ = socket.send_to(b"not WireGuard", from).await;
            }
        });
        let relay = BASE64.encode([9u8; 32]);
        let key = WgPrivateKey::generate();
        let refused = WireGuardSession::new(key, &relay, &endpoint, None, 0).await;
        let error = refused.err().expect("no handshake");
        assert!(!error.contains(ERR_HANDSHAKE_NO_RESPONSE), "{error}");
        assert!(error.contains("Handshake failed: "), "{error}");
    }

    /// The relay's endpoint comes from the server. One that is none is an
    /// error that says what is wrong with it, before anything is looked up: a
    /// port alone used as if a host stood in front of it would end the app
    /// (`panic = "abort"`).
    #[tokio::test]
    async fn an_endpoint_that_is_none_is_an_error() {
        let relay = BASE64.encode([9u8; 32]);
        for (endpoint, wrong) in [
            ("51820", "Invalid endpoint format"),
            ("relay", "Invalid endpoint format"),
            ("relay:port", "Invalid port in endpoint"),
            ("[2001:db8::1]:port", "Invalid port in endpoint"),
        ] {
            let key = WgPrivateKey::generate();
            let refused = WireGuardSession::new(key, &relay, endpoint, None, 0).await;
            let error = refused.err().expect(endpoint);
            assert!(error.starts_with(wrong), "{endpoint}: {error}");
        }
    }
}

/// MR-822. The type-level half (no `Clone`, `Copy`, `Serialize` or
/// `Deserialize`; a self-wiping secret) is asserted at compile time beside
/// [`WgPrivateKey`]; these cover what a type cannot say.
#[cfg(test)]
mod private_key_tests {
    use super::*;

    /// The key's bytes in every spelling a careless log line could use.
    fn spellings(key: &WgPrivateKey) -> Vec<String> {
        let bytes = key.0.to_bytes();
        vec![
            BASE64.encode(bytes),
            bytes.iter().map(|b| format!("{b:02x}")).collect(),
            format!("{bytes:?}"),
        ]
    }

    #[test]
    fn debug_prints_only_redacted() {
        let key = WgPrivateKey::generate();
        let printed = format!("{key:?}");
        assert_eq!(printed, "[REDACTED]");
        let pretty = format!("{key:#?}");
        for spelling in spellings(&key) {
            assert!(!printed.contains(&spelling) && !pretty.contains(&spelling));
        }
    }

    /// `generate_wireguard_keypair` sends `public_key()` as `clientPublicKey`;
    /// it must be the public half of the key the tunnel is then built with.
    #[test]
    fn the_public_key_is_the_public_half() {
        let key = WgPrivateKey::generate();
        let peer = crate::utils::os_rng::x25519_static_secret();
        assert_eq!(
            key.0.diffie_hellman(&PublicKey::from(&peer)).as_bytes(),
            peer.diffie_hellman(&key.public_key()).as_bytes()
        );
    }

    #[test]
    fn every_key_is_fresh() {
        let a = WgPrivateKey::generate();
        let b = WgPrivateKey::generate();
        assert_ne!(a.public_key().as_bytes(), b.public_key().as_bytes());
    }

    /// The wipe itself, not only the `Zeroize` impl the compile-time check
    /// stands on: dropping a `StaticSecret` in place leaves zeros where the
    /// secret was. A `WgPrivateKey`'s one heap copy relies on exactly this
    /// when its `Box` is dropped.
    #[test]
    fn dropping_a_static_secret_wipes_its_bytes() {
        // One `[u8; 32]` field in 32 bytes: the field is every byte.
        assert_eq!(std::mem::size_of::<StaticSecret>(), 32);
        let mut slot = std::mem::MaybeUninit::new(StaticSecret::from([0xA5; 32]));
        // SAFETY: `slot` holds an initialised `StaticSecret`. It is dropped
        // exactly once, here, and never used as a `StaticSecret` again.
        unsafe { std::ptr::drop_in_place(slot.as_mut_ptr()) };
        // SAFETY: the storage is still live (it is `slot`, on this frame), and
        // all 32 bytes are initialised: the drop just wrote them. `[u8; 32]`
        // has alignment 1 and no invalid bit patterns.
        let left: [u8; 32] = unsafe { std::ptr::read(slot.as_ptr().cast::<[u8; 32]>()) };
        assert_eq!(left, [0u8; 32]);
    }
}

/// That [`SensitiveKey`] wipes itself on drop is asserted at compile time
/// beside it. Whether every copy we make of the preshared key is in something
/// that does, no test can see after the fact, so the shape is pinned here, the
/// way `birdo_pq` pins the wipe of its PRK (MR-2112).
#[cfg(test)]
mod preshared_key_tests {
    /// The code of `WireGuardSession::new`, without its comment lines.
    fn code_of_new() -> String {
        let source = include_str!("wireguard_new.rs").replace('\r', "");
        let body = &source[source.find("pub async fn new(").expect("fn")..];
        let body = &body[..body.find("\n    }").expect("end of fn")];
        body.lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// We hold one decoded copy, on the heap, and it is gone before the next
    /// `.await`. boringtun gets the bytes straight from there: a plain array
    /// in between would be a copy of its own.
    #[test]
    fn our_preshared_key_is_one_heap_copy_gone_before_the_next_await() {
        let new = code_of_new();
        // Its bytes are read once, by value, as an argument.
        let reads: Vec<&str> = new.lines().filter(|l| l.contains("psk.")).collect();
        assert_eq!(reads.len(), 1, "{reads:#?}");
        assert!(
            reads[0]
                .trim_start()
                .starts_with("psk.as_deref().map(|p| p.0),"),
            "the key is copied into something that is not wiped: {}",
            reads[0]
        );
        assert!(
            new.contains("let psk: Option<Box<SensitiveKey>> = "),
            "held inline, the key is left behind by every move: {new}"
        );
        let handed_over = new.find("Tunn::new(").expect("boringtun's tunnel");
        let wiped = new.find("drop(psk);").expect("our copy is dropped");
        let next_await = new[handed_over..].find(".await").expect("the socket") + handed_over;
        assert!(handed_over < wiped && wiped < next_await, "{new}");
    }

    /// boringtun's copies of both keys are made in the `Arc` they stay in. As
    /// a local across an `.await`, the `Tunn` would be part of the future, and
    /// its move into the `Arc` would leave the keys behind there.
    #[test]
    fn the_tunnel_is_built_in_its_arc() {
        let new = code_of_new();
        assert!(
            new.contains("let tunnel = Arc::new(FastMutex::new(Tunn::new("),
            "the tunnel, with both keys, is a local first: {new}"
        );
        assert_eq!(new.matches("Tunn::new(").count(), 1, "{new}");
    }

    /// The decode buffer wipes itself on every way out, a refusal included: a
    /// text refused for its length, or for one wrong character, can hold most
    /// of a key.
    #[test]
    fn a_refused_preshared_key_is_wiped_too() {
        let new = code_of_new();
        assert!(
            !new.contains(".decode(psk_b64)"),
            "`decode` frees its own buffer unwiped when it refuses: {new}"
        );
        let buffer = new
            .find("let mut psk_bytes = Zeroizing::new(Vec::<u8>::new());")
            .expect("a buffer that wipes itself");
        let decoded = new
            .find(".decode_vec(psk_b64, &mut psk_bytes)")
            .expect("decoded into that buffer");
        assert!(buffer < decoded, "{new}");
    }
}
