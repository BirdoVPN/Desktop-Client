//! What the OS knows about the network, for the reconnect engine — without
//! sending a single packet.
//!
//! REPLACES `network_monitor.rs` (W1-011, probe half; W1-018). That module
//! TCP-connected to 1.1.1.1, 9.9.9.9 and 8.8.8.8 every 5 s:
//!   * the probes were routed by a dead tunnel's own /1 routes into that dead
//!     tunnel, read "offline", and parked auto-reconnect forever (W1-001);
//!   * during every reconnect gap they left the physical NIC — through the
//!     kill switch's own-process permit — showing three third parties the
//!     user's real address, and ~17k handshakes a day went to Cloudflare while
//!     connected;
//!   * `stop()`/`start()` raced and left duplicate probe loops behind.
//!
//! The signal now is the ROUTING TABLE: "is there a physical IPv4 default
//! route?". It is local state, costs no traffic, is unaffected by our WFP
//! block-all, and is never ours — the tunnel installs 0.0.0.0/1 + 128.0.0.0/1,
//! never a /0. Reachability of Birdo is then tested by the only thing that can
//! answer it honestly: the WireGuard handshake of the next dial.
//!
//! Why not `GetNetworkConnectivityHint`: its level comes from NCSI's active
//! probe, which runs in another process. While our block-all is engaged (the
//! whole reconnect gap) that probe is blocked, so the hint degrades to
//! LocalAccess and would read "offline" in exactly the window it is consulted
//! — the W1-001 trap again, one layer down.
//!
//! Events (Windows): `NotifyRouteChange2` for default-route changes
//! (Wi-Fi ⇄ Ethernet, a dock, a lost lease) and
//! `PowerRegisterSuspendResumeNotification` for resume. Both are registered
//! once per process and never cancelled (Vista+ / Windows 8+; the app requires
//! Windows 10). There is no per-session loop to start or stop, so nothing can
//! be duplicated.
//!
//! Linux reads `/proc/net/route` (a file read, zero packets) when asked, and
//! macOS reads the IPv4 routing table with a `NET_RT_DUMP` sysctl (a read of
//! kernel state: zero packets, no subprocess). Until MR-688 macOS reported
//! `Unknown`, which the reconnect engine treats as online, so a network change
//! there waited for the handshake to go stale.
//!
//! Events (Linux, macOS; MA-DESK-010): see `os_events`. An rtnetlink (Linux) or
//! `PF_ROUTE` (macOS) socket reports default-route changes, and a clock-gap
//! detector reports a resume, through the same channel and counter as the
//! Windows callbacks. Worst case without them was the liveness tick plus the
//! handshake; with them a change or a wake is seen within about a second
//! (debounce) and a resume within [`os_events::CLOCK_POLL`].

mod os_events;

use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use tokio::sync::watch;

use super::reconnect_policy::Connectivity;

/// The physical default route a session is built over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PhysicalRoute {
    pub gateway: Ipv4Addr,
    pub interface: u32,
}

/// One IPv4 default route (0.0.0.0/0 via a real next hop) as the routing
/// table reports it.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefaultRouteCandidate {
    pub gateway: Ipv4Addr,
    pub interface: u32,
    /// The route's own metric (`MIB_IPFORWARD_ROW2::Metric`).
    pub route_metric: u32,
    /// The interface's metric (`MIB_IPINTERFACE_ROW::Metric`); `None` when it
    /// could not be read.
    pub interface_metric: Option<u32>,
}

/// The default route Windows itself prefers (REVIEW-WIN-005), with a tie-break
/// that does not depend on table order.
///
/// Windows routes by route metric PLUS interface metric. Ranking by the route
/// metric alone, first-found wins, made the pick follow `GetIpForwardTable2`'s
/// row order whenever two DHCP defaults both carried route metric 0 — the
/// normal case for a docked laptop on Ethernet and Wi-Fi at once. A Wi-Fi
/// renew that reordered the table flipped the pick, the session read that as
/// `Dead(PathChanged)` and tore a healthy tunnel down, a blackout the breaker
/// does not count and so could repeat indefinitely. The pinned host route
/// could equally land on the interface Windows was not using.
///
/// Ties on the effective metric go to the lowest interface index, then the
/// lowest gateway, so the same table always yields the same route whatever
/// order it is read in. An interface whose metric cannot be read ranks last:
/// it is usually going away.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub fn preferred_default_route(candidates: &[DefaultRouteCandidate]) -> Option<PhysicalRoute> {
    candidates
        .iter()
        .min_by_key(|c| {
            let effective = c
                .interface_metric
                .map_or(u32::MAX, |m| m.saturating_add(c.route_metric));
            (effective, c.interface, u32::from(c.gateway))
        })
        .map(|c| PhysicalRoute {
            gateway: c.gateway,
            interface: c.interface,
        })
}

static RESUMES: AtomicU64 = AtomicU64::new(0);
static EVENTS: OnceLock<watch::Sender<u64>> = OnceLock::new();

fn events() -> &'static watch::Sender<u64> {
    EVENTS.get_or_init(|| watch::channel(0).0)
}

/// Wakes on every (debounced) default-route change and every resume, and on
/// [`wake`].
pub fn subscribe() -> watch::Receiver<u64> {
    events().subscribe()
}

/// Wake every subscriber now (MR-3225). The Windows packet path calls it
/// when it loses its adapter: none of the OS sources here reports that (only
/// default routes and resumes are watched), and the reconnect loop must not
/// wait for its next health tick while the tunnel's routes are gone.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub(crate) fn wake() {
    events().send_modify(|n| *n = n.wrapping_add(1));
}

/// How many times the machine has resumed from sleep since start-up.
pub fn resume_count() -> u64 {
    RESUMES.load(Ordering::SeqCst)
}

/// Whether this platform provides the default-route signal at all (macOS
/// since MR-688).
const HAS_ROUTE_SIGNAL: bool = cfg!(any(windows, target_os = "linux", target_os = "macos"));

/// The lowest-metric physical IPv4 default route, read live.
pub fn default_route() -> Option<PhysicalRoute> {
    #[cfg(target_os = "windows")]
    {
        super::tunnel::default_route_native()
            .map(|(gateway, interface)| PhysicalRoute { gateway, interface })
    }
    #[cfg(target_os = "linux")]
    {
        let table = std::fs::read_to_string("/proc/net/route").ok()?;
        let (gateway, iface) = parse_proc_net_route(&table, |card| {
            std::fs::read_to_string(format!("/sys/class/net/{card}/flags"))
                .is_ok_and(|flags| one_other_end(&flags))
        })?;
        let name = std::ffi::CString::new(iface).ok()?;
        // SAFETY: `name` is a valid NUL-terminated C string for the call.
        let interface = unsafe { libc::if_nametoindex(name.as_ptr()) };
        Some(PhysicalRoute { gateway, interface })
    }
    #[cfg(target_os = "macos")]
    {
        let table = os_events::route_table_v4()?;
        let (gateway, interface) = os_events::default_route_in_dump(&table)?;
        Some(PhysicalRoute { gateway, interface })
    }
    #[cfg(not(any(target_os = "windows", target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

/// The address this machine reaches its physical default gateway from: what
/// a request bound to leave AROUND the tunnel uses (REVIEW-WIN2-007). `None`
/// without a default route. The tunnel's /1 routes do not capture the gateway
/// (it is on the physical interface's own, more specific subnet).
#[cfg(target_os = "windows")]
pub fn physical_source_address() -> Option<std::net::IpAddr> {
    source_address_toward(std::net::IpAddr::V4(default_route()?.gateway))
}

/// The local address the routing table picks to reach `to`. A connected UDP
/// socket reports it, and connecting one sends nothing.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
fn source_address_toward(to: std::net::IpAddr) -> Option<std::net::IpAddr> {
    if to.is_unspecified() {
        return None;
    }
    let any: std::net::IpAddr = match to {
        std::net::IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        std::net::IpAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = std::net::UdpSocket::bind((any, 0)).ok()?;
    socket.connect((to, 9)).ok()?;
    let local = socket.local_addr().ok()?.ip();
    (!local.is_unspecified()).then_some(local)
}

/// `route` as a connectivity reading (see the module docs).
pub fn connectivity_of(route: Option<&PhysicalRoute>) -> Connectivity {
    if !HAS_ROUTE_SIGNAL {
        Connectivity::Unknown
    } else if route.is_some() {
        Connectivity::Online
    } else {
        Connectivity::Offline
    }
}

/// Do a card's flags (`/sys/class/net/<card>/flags`, hex) say that it leads to
/// one other end and to nobody else? POINTOPOINT or NOARP: PPPoE, a tunnel,
/// many mobile modems.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn one_other_end(flags: &str) -> bool {
    const IFF_POINTOPOINT: u32 = 0x10;
    const IFF_NOARP: u32 = 0x80;
    let digits = flags.trim().trim_start_matches("0x");
    u32::from_str_radix(digits, 16).is_ok_and(|f| f & (IFF_POINTOPOINT | IFF_NOARP) != 0)
}

/// The default route in a `/proc/net/route` dump: destination and mask
/// 0.0.0.0, up, not our own `birdo0`. Fields are little-endian hex. Lowest
/// metric wins. One without a gateway (printed as 0.0.0.0) counts only on a
/// card that `leads_to_one`: such a link has no other default route, and a
/// machine on it read as offline. On any other card it is what avahi-autoipd
/// and dhcpcd put in when no DHCP server answers, and leads nowhere.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_route(
    table: &str,
    leads_to_one: impl Fn(&str) -> bool,
) -> Option<(Ipv4Addr, String)> {
    const RTF_UP: u32 = 0x1;
    const RTF_GATEWAY: u32 = 0x2;
    let mut best: Option<(u32, Ipv4Addr, String)> = None;
    for line in table.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        // `*`: a default route that refuses or drops, and names no interface.
        if f.len() < 8 || f[0] == "birdo0" || f[0] == "*" {
            continue;
        }
        let hex = |s: &str| u32::from_str_radix(s, 16).ok();
        let (Some(dest), Some(gw), Some(flags), Some(metric), Some(mask)) = (
            hex(f[1]),
            hex(f[2]),
            hex(f[3]),
            f[6].parse::<u32>().ok(),
            hex(f[7]),
        ) else {
            continue;
        };
        if dest != 0 || mask != 0 || flags & RTF_UP == 0 {
            continue;
        }
        if flags & RTF_GATEWAY == 0 && !leads_to_one(f[0]) {
            continue;
        }
        let gateway = Ipv4Addr::from(gw.to_le_bytes());
        if best.as_ref().is_none_or(|(m, _, _)| metric < *m) {
            best = Some((metric, gateway, f[0].to_string()));
        }
    }
    best.map(|(_, gateway, iface)| (gateway, iface))
}

/// Register the OS notifications. Idempotent; call once at start-up.
pub fn start() {
    #[cfg(target_os = "windows")]
    windows_events::start();
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    os_events::start(publish_unix_burst);
}

/// One debounced burst from the Linux / macOS sources: count a resume, wake
/// every subscriber.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn publish_unix_burst(resumed: bool) {
    if resumed {
        RESUMES.fetch_add(1, Ordering::SeqCst);
        tracing::info!("System resumed — the tunnel will be re-verified");
    } else {
        tracing::debug!("Default route changed");
    }
    events().send_modify(|n| *n = n.wrapping_add(1));
}

#[cfg(target_os = "windows")]
mod windows_events {
    use std::sync::mpsc;
    use std::sync::{Mutex, OnceLock};
    use std::time::Duration;

    use windows::Win32::Foundation::{HANDLE, WIN32_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        NotifyRouteChange2, MIB_IPFORWARD_ROW2, MIB_NOTIFICATION_TYPE,
    };
    use windows::Win32::Networking::WinSock::AF_INET;
    use windows::Win32::System::Power::{
        PowerRegisterSuspendResumeNotification, DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS,
    };
    use windows::Win32::UI::WindowsAndMessaging::{DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC};

    use super::{events, RESUMES};

    /// Changes arrive in bursts (a dock brings several interfaces and routes
    /// up at once); one re-evaluation per burst is enough.
    const DEBOUNCE: Duration = Duration::from_secs(1);

    enum Event {
        RouteChanged,
        Resumed,
    }

    static SENDER: OnceLock<Mutex<mpsc::Sender<Event>>> = OnceLock::new();
    static STARTED: OnceLock<()> = OnceLock::new();

    fn notify(event: Event) {
        if let Some(tx) = SENDER.get() {
            let _ = tx.lock().map(|tx| tx.send(event));
        }
    }

    /// `PIPFORWARD_CHANGE_CALLBACK`, on a thread-pool thread. Only default
    /// routes matter: our own /1 and host routes change on every connect.
    unsafe extern "system" fn on_route_change(
        _context: *const core::ffi::c_void,
        row: *const MIB_IPFORWARD_ROW2,
        _kind: MIB_NOTIFICATION_TYPE,
    ) {
        // SAFETY: `row` is either null (initial notification, which we do not
        // request) or valid for the duration of the callback.
        if let Some(row) = unsafe { row.as_ref() } {
            if row.DestinationPrefix.PrefixLength == 0 {
                notify(Event::RouteChanged);
            }
        }
    }

    /// `PDEVICE_NOTIFY_CALLBACK_ROUTINE`. Must return ERROR_SUCCESS.
    unsafe extern "system" fn on_power(
        _context: *const core::ffi::c_void,
        kind: u32,
        _setting: *const core::ffi::c_void,
    ) -> u32 {
        if kind == PBT_APMRESUMEAUTOMATIC {
            notify(Event::Resumed);
        }
        0
    }

    pub(super) fn start() {
        if STARTED.set(()).is_err() {
            return;
        }
        let (tx, rx) = mpsc::channel::<Event>();
        let _ = SENDER.set(Mutex::new(tx));

        // One thread for the process lifetime: coalesce, then publish.
        std::thread::spawn(move || {
            while let Ok(first) = rx.recv() {
                let mut resumed = matches!(first, Event::Resumed);
                std::thread::sleep(DEBOUNCE);
                while let Ok(more) = rx.try_recv() {
                    resumed |= matches!(more, Event::Resumed);
                }
                if resumed {
                    RESUMES.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    tracing::info!("System resumed — the tunnel will be re-verified");
                } else {
                    tracing::debug!("Default route changed");
                }
                events().send_modify(|n| *n = n.wrapping_add(1));
                // An interface that just got its gateway is an uplink now, not
                // a host-only network the inbound block may exempt.
                crate::vpn::wfp::refresh_after_network_change();
            }
        });

        let mut route_handle = HANDLE::default();
        // SAFETY: the callback is a plain `extern "system"` fn with the
        // documented signature, it touches only process-global state, and the
        // registration is never cancelled, so no context pointer can dangle.
        let rc: WIN32_ERROR = unsafe {
            NotifyRouteChange2(
                AF_INET,
                Some(on_route_change),
                std::ptr::null(),
                false, // InitialNotification: BOOLEAN FALSE (windows 0.62 binds it as bool)
                &mut route_handle,
            )
        };
        if rc.0 != 0 {
            tracing::warn!(
                "Route-change notifications unavailable (rc={}) — network changes are \
                 caught by the handshake-age rule instead",
                rc.0
            );
        }

        // The subscribe parameters must outlive the registration, which lasts
        // for the process: leak one small struct deliberately.
        let params: &'static mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS =
            Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                Callback: Some(on_power),
                Context: std::ptr::null_mut(),
            }));
        let mut power_handle: *mut core::ffi::c_void = std::ptr::null_mut();
        // SAFETY: with DEVICE_NOTIFY_CALLBACK the recipient is a pointer to a
        // DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS (documented contract), valid for
        // the process lifetime (leaked above).
        let rc = unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                HANDLE(params as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS as *mut _),
                &mut power_handle,
            )
        };
        if rc.0 != 0 {
            tracing::warn!(
                "Resume notifications unavailable (rc={}) — a resume is caught by the \
                 handshake-age rule instead",
                rc.0
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// REVIEW-WIN2-007: the source address is what the routing table picks,
    /// read off a connected UDP socket that sends nothing (loopback here).
    #[test]
    fn the_source_address_is_the_one_the_route_picks() {
        let loopback = std::net::IpAddr::V4(Ipv4Addr::LOCALHOST);
        assert_eq!(source_address_toward(loopback), Some(loopback));
        assert_eq!(
            source_address_toward(std::net::IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
            None,
            "an on-link default route has no gateway to aim at"
        );
    }

    /// MR-3225: the packet path's call wakes the reconnect loop. Without it a
    /// lost adapter is seen only at the loop's next health tick, with the
    /// tunnel's routes gone and nothing blocked until then.
    #[tokio::test]
    async fn a_wake_reaches_everyone_who_waits() {
        let mut waiting = [subscribe(), subscribe()];
        wake();
        for one in &mut waiting {
            let woken = tokio::time::timeout(std::time::Duration::from_secs(5), one.changed());
            assert!(matches!(woken.await, Ok(Ok(()))), "still asleep");
        }
    }

    const TABLE: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
        birdo0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\t0\t0\t0\n\
        wlan0\t00000000\t0102A8C0\t0003\t0\t0\t600\t00000000\t0\t0\t0\n\
        eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
        eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";

    #[test]
    fn proc_net_route_yields_the_lowest_metric_physical_default() {
        assert_eq!(
            parse_proc_net_route(TABLE, |_| false),
            Some((Ipv4Addr::new(192, 168, 1, 1), "eth0".to_string()))
        );
    }

    /// PPPoE: the default route has no gateway, and the machine is online. A
    /// cable on which no DHCP server answered has one too, and is not.
    #[test]
    fn a_default_route_without_a_gateway_is_one() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
            birdo0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n\
            ppp0\t00000000\t00000000\t0001\t0\t0\t50\t00000000\n\
            eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\n";
        let leads_to_one = |card: &str| card == "ppp0";
        assert_eq!(
            parse_proc_net_route(table, leads_to_one),
            Some((Ipv4Addr::UNSPECIFIED, "ppp0".to_string()))
        );
        let no_answer = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
            eth0\t00000000\t00000000\t0001\t0\t0\t1002\t00000000\n\
            eth0\t0000FEA9\t00000000\t0001\t0\t0\t1002\t0000FFFF\n";
        assert_eq!(parse_proc_net_route(no_answer, leads_to_one), None);
        // An `unreachable` and a `blackhole` default are no way out.
        let refused = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
            *\t00000000\t00000000\t0201\t0\t0\t0\t00000000\n\
            *\t00000000\t00000000\t0001\t0\t0\t9\t00000000\n";
        assert_eq!(parse_proc_net_route(refused, |_| true), None);
    }

    /// The flags as the kernel prints them for a cable, for PPPoE and for a
    /// modem that carries plain IP packets.
    #[test]
    fn a_card_with_one_other_end_is_told_by_its_flags() {
        assert!(!one_other_end("0x1003\n"));
        assert!(one_other_end("0x1011\n"));
        assert!(one_other_end("0x1081\n"));
        assert!(!one_other_end(""));
    }

    #[test]
    fn no_default_route_reads_as_none() {
        let table = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n\
            eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\n\
            birdo0\t00000000\t00000000\t0001\t0\t0\t0\t00000000\n";
        assert_eq!(parse_proc_net_route(table, |_| true), None);
    }

    #[test]
    fn connectivity_is_the_presence_of_a_route() {
        let route = PhysicalRoute {
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            interface: 7,
        };
        if HAS_ROUTE_SIGNAL {
            assert_eq!(connectivity_of(Some(&route)), Connectivity::Online);
            assert_eq!(connectivity_of(None), Connectivity::Offline);
        } else {
            assert_eq!(connectivity_of(None), Connectivity::Unknown);
        }
    }

    /// REVIEW-WIN-005: a docked laptop with Ethernet and Wi-Fi defaults both at
    /// route metric 0 must pick the same route whichever order the table is
    /// read in — the one Windows uses (lower interface metric) — and an exact
    /// tie must break on a stable key, not on row order.
    #[test]
    fn the_default_route_is_the_one_windows_uses_in_any_table_order() {
        let ethernet = DefaultRouteCandidate {
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            interface: 12,
            route_metric: 0,
            interface_metric: Some(25),
        };
        let wifi = DefaultRouteCandidate {
            gateway: Ipv4Addr::new(192, 168, 1, 1),
            interface: 7,
            route_metric: 0,
            interface_metric: Some(35),
        };
        let want = Some(PhysicalRoute {
            gateway: ethernet.gateway,
            interface: 12,
        });
        assert_eq!(preferred_default_route(&[ethernet, wifi]), want);
        assert_eq!(preferred_default_route(&[wifi, ethernet]), want);

        // The route metric counts too: a manual high route metric on the
        // Ethernet default hands the session to Wi-Fi, as Windows would.
        let heavy = DefaultRouteCandidate {
            route_metric: 50,
            ..ethernet
        };
        assert_eq!(
            preferred_default_route(&[heavy, wifi]).map(|r| r.interface),
            Some(7)
        );

        // Equal effective metrics: lowest interface index, in either order.
        let twin = DefaultRouteCandidate {
            interface_metric: Some(25),
            ..wifi
        };
        assert_eq!(
            preferred_default_route(&[ethernet, twin]).map(|r| r.interface),
            Some(7)
        );
        assert_eq!(
            preferred_default_route(&[twin, ethernet]).map(|r| r.interface),
            Some(7)
        );

        // An interface whose metric could not be read ranks last.
        let unknown = DefaultRouteCandidate {
            interface_metric: None,
            ..twin
        };
        assert_eq!(
            preferred_default_route(&[unknown, ethernet]).map(|r| r.interface),
            Some(12)
        );
        assert_eq!(preferred_default_route(&[]), None);
    }

    /// W1-011: nothing in the reconnect engine may send a packet to find out
    /// whether the network is up. Pins that the third-party probe targets are
    /// gone from the source that decides connectivity.
    #[test]
    fn no_connectivity_probe_targets_remain() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vpn");
        for file in [
            "network_events.rs",
            "auto_reconnect.rs",
            "reconnect_policy.rs",
        ] {
            let text = std::fs::read_to_string(dir.join(file)).expect("read source");
            // Built at run time so this file does not match its own needles.
            for host in ["1.1.1.1", "9.9.9.9", "8.8.8.8"] {
                let target = [host, ":443"].concat();
                assert!(
                    !text.contains(&target),
                    "{file} probes {target} again (W1-011)"
                );
            }
            assert!(
                !text.contains(&["TcpStream", "::connect"].concat()),
                "{file}"
            );
        }
        assert!(
            !dir.join("network_monitor.rs").exists(),
            "the probing monitor is back"
        );
    }

    /// Google and Quad9 are retired, so no resolv.conf we write may name
    /// them either: the Linux restore's last resort (tunnel_linux.rs
    /// `FALLBACK_NAMESERVERS`) wrote 1.1.1.1 + 8.8.8.8 until it became
    /// Cloudflare's 1.1.1.1 + 1.0.0.1. Read as text because tunnel_linux.rs
    /// compiles only on Linux, and this test runs in the Windows job too
    /// (tunnel_linux.rs's own test of the content runs on the Linux leg).
    #[test]
    fn no_retired_public_resolver_in_the_resolv_conf_we_write() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/vpn");
        let linux = std::fs::read_to_string(dir.join("tunnel_linux.rs")).expect("read source");
        let fallback = linux
            .lines()
            .find(|line| line.starts_with("const FALLBACK_NAMESERVERS"))
            .expect("tunnel_linux.rs declares FALLBACK_NAMESERVERS");
        assert!(fallback.contains("\"1.1.1.1\", \"1.0.0.1\""), "{fallback}");
        for host in ["8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112"] {
            assert!(!fallback.contains(host), "{fallback}");
            let line = ["nameserver ", host].concat();
            assert!(
                !linux.contains(&line),
                "tunnel_linux.rs writes `{line}` into resolv.conf"
            );
        }
    }
}

/// MR-688: macOS reads its default route as Windows and Linux do, instead of
/// reporting `Unknown`. The route [`default_route`] returns must be the one
/// `route -n get default` reports (its gateway and interface), and it must
/// read as online. Run by the macOS leg of the cross-platform job (tests.yml
/// FILTER). No address is printed, pass or fail.
#[cfg(all(test, target_os = "macos"))]
mod macos_route_tests {
    use super::*;

    /// `route -n get default`: the gateway and the interface name.
    fn route_get_default() -> Option<(Ipv4Addr, String)> {
        let out = std::process::Command::new("/sbin/route")
            .args(["-n", "get", "default"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);
        let field = |name: &str| {
            text.lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.trim() == name)
                .map(|(_, v)| v.trim().to_string())
        };
        let gateway = field("gateway")?.parse().ok()?;
        Some((gateway, field("interface")?))
    }

    #[test]
    fn the_default_route_is_the_one_route_get_reports() {
        let Some((gateway, name)) = route_get_default() else {
            panic!("`route -n get default` names no gateway and interface");
        };
        let c_name = std::ffi::CString::new(name.as_str()).expect("no NUL");
        // SAFETY: `c_name` is a valid NUL-terminated C string for the call.
        let interface = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        assert_ne!(interface, 0, "{name} has no interface index");
        assert!(
            default_route() == Some(PhysicalRoute { gateway, interface }),
            "default_route() is not the route `route -n get default` reports on {name}"
        );
    }

    #[test]
    fn a_default_route_reads_as_online() {
        let route = default_route();
        assert!(
            route.is_some(),
            "no default route read from the routing table"
        );
        assert_eq!(connectivity_of(route.as_ref()), Connectivity::Online);
        assert_eq!(connectivity_of(None), Connectivity::Offline);
    }
}
