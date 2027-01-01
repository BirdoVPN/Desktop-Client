//! What the Linux kill switch's iptables chains contain, as plain data.
//!
//! `vpn/firewall_linux.rs` runs `iptables` / `ip6tables` and owns the
//! two-generation swap. WHAT each chain permits is decided here instead, free
//! of any process spawn, so it is unit-tested on every OS (the Windows job runs
//! these tests): the twin of `pf_policy` on macOS. The Linux CI runner then
//! builds the chains for real, never hooked into a built-in chain, and reads
//! the kernel's own listing back through the same checker
//! (`firewall_linux::iptables_chain_tests`, run by tests.yml's root step).
//!
//! # What the block-all permits (IPv4, outbound)
//!
//! | rule                                            | why                          |
//! |-------------------------------------------------|------------------------------|
//! | `-o lo`                                         | local IPC, the stealth helper|
//! | udp from port 68 to port 67                     | DHCP: the lease outlives the block |
//! | `-d <relay>`                                    | the re-dial (WireGuard, stealth) |
//! | `-o birdo0`                                     | traffic already in the tunnel |
//! | the LAN ranges, with Local Network Sharing      | printers, NAS, SSH           |
//! | our uid's tcp/443 to each control-plane address | the control plane: API and DoH |
//!
//! The LAN ranges carry no DNS, except to a name server there that the user
//! typed in.
//!
//! Everything else meets `-j DROP`. IPv6 permits nothing but loopback, the
//! tunnel, DHCPv6 to its servers' group and link-local ICMPv6: the control
//! plane is reached over IPv4 only.
//!
//! # What it lets the machine forward
//!
//! Containers, virtual machines and the guests of a hotspot send their packets
//! through FORWARD, not OUTPUT. [`forward`] has a chain of its own for them:
//! into and out of the tunnel, and with Local Network Sharing between private
//! addresses, plain and encrypted DNS excepted. Everything else meets the DROP.

use std::net::Ipv4Addr;

/// The tunnel interface `tunnel_linux` creates.
const TUNNEL_INTERFACE: &str = "birdo0";

/// HTTPS: the API, the web origin's client config and DoH. The relay has its
/// own permit; nothing else of the app's needs a way out while the block is
/// up (the macOS and Windows twins scope it the same way).
const CONTROL_PLANE_PORT: &str = "443";

/// All_DHCP_Relay_Agents_and_Servers (RFC 8415): the link-scoped group a
/// DHCPv6 client sends Solicit, Request, Renew and Rebind to.
const DHCPV6_SERVERS: &str = "ff02::1:2";

/// RFC 1918 plus 169.254/16, which carries mDNS discovery.
const LAN_RANGES: [&str; 4] = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
];

/// The inputs the block-all is built from, all read at (re-)arm time so every
/// generation carries the current relay, addresses and preference.
pub(crate) struct BlockAll<'a> {
    /// The relay the tunnel dials (VPN_SERVER_IP). `None` permits no relay.
    pub relay: Option<Ipv4Addr>,
    /// Where our uid's tcp/443 may go: `doh_resolver::control_plane`.
    pub control_plane: &'a [Ipv4Addr],
    /// The effective uid the app runs as.
    pub euid: u32,
    /// Local Network Sharing.
    pub lan_sharing: bool,
    /// The user's own name servers on the local network ([`lan_resolvers`]):
    /// with `lan_sharing`, the only ones there a lookup may go to.
    pub lan_resolvers: &'a [Ipv4Addr],
}

/// One rule: the arguments that follow `-A <chain>`.
pub(crate) type Rule = Vec<String>;

/// The six chains of one generation, rule by rule, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Chains {
    /// IPv4, hooked into OUTPUT.
    pub out_v4: Vec<Rule>,
    /// IPv4, hooked into INPUT.
    pub in_v4: Vec<Rule>,
    /// IPv4, hooked into FORWARD.
    pub fwd_v4: Vec<Rule>,
    /// IPv6, hooked into OUTPUT.
    pub out_v6: Vec<Rule>,
    /// IPv6, hooked into INPUT.
    pub in_v6: Vec<Rule>,
    /// IPv6, hooked into FORWARD.
    pub fwd_v6: Vec<Rule>,
}

fn rule(args: &[&str]) -> Rule {
    args.iter().map(|a| (*a).to_string()).collect()
}

/// Plain DNS, DNS-over-TLS and DNS-over-QUIC, dropped ahead of the
/// permits for the LAN ranges: the ports of `dns_hold::DNS_HOLD_PORTS`. The
/// name server at a private address is as a rule the router, which passes the
/// question on to the provider.
fn dns_drops() -> Vec<Rule> {
    let mut drops = Vec::new();
    for port in crate::vpn::dns_hold::DNS_HOLD_PORTS {
        for proto in ["udp", "tcp"] {
            drops.push(rule(&["-p", proto, "--dport", port, "-j", "DROP"]));
        }
    }
    drops
}

/// Of the name servers the user typed in (Custom DNS), the ones on
/// the local network (a Pi-hole). Always inside [`LAN_RANGES`], so a permit
/// for one adds nothing to what Local Network Sharing lets out but its DNS.
pub(crate) fn lan_resolvers(typed_in: &[String]) -> Vec<Ipv4Addr> {
    typed_in
        .iter()
        .filter_map(|ip| ip.parse::<Ipv4Addr>().ok())
        .filter(|ip| ip.is_private() || ip.is_link_local())
        .collect()
}

/// What the block-all lets this machine forward for others: containers, virtual
/// machines, the guests of a hotspot. With `lan`, between these private ranges.
///
/// A chain of its own, not the IN chain's rules: those permit a packet by its
/// source, and a forwarded one has to be judged by where it goes.
///
/// - A permit is RETURN, not ACCEPT: the packet goes on to the host's own
///   FORWARD rules (Docker's isolation, the user's firewall), which an ACCEPT
///   at the top of FORWARD would skip. A kill switch only takes away.
/// - No permit for established connections: both directions of every forwarded
///   connection match it, and one through the tunnel needs none.
/// - Private to private looks at both ends. DNS is dropped ahead of it
///   ([`dns_drops`]).
fn forward(lan: &[&str]) -> Vec<Rule> {
    let mut rules = vec![
        rule(&["-o", TUNNEL_INTERFACE, "-j", "RETURN"]),
        rule(&["-i", TUNNEL_INTERFACE, "-j", "RETURN"]),
    ];
    if !lan.is_empty() {
        rules.extend(dns_drops());
    }
    for src in lan {
        for dst in lan {
            rules.push(rule(&["-s", src, "-d", dst, "-j", "RETURN"]));
        }
    }
    rules.push(rule(&["-j", "DROP"]));
    rules
}

/// The kill switch's block-all for `b`.
pub(crate) fn block_all(b: &BlockAll<'_>) -> Chains {
    // ---------------------------------------------------------------- IPv4 OUT
    let mut out_v4 = vec![
        rule(&["-o", "lo", "-j", "ACCEPT"]),
        // DHCP client -> server, so the machine can keep its lease. From the
        // client's port as well as to the server's (MR-2087): `--dport 67`
        // alone let any process send udp/67 to any host from the real
        // address. Port 68 is below 1024, so only root (or a holder of
        // CAP_NET_BIND_SERVICE) can send from it: the DHCP client. The
        // destination stays open: a renewal is unicast to the server that
        // granted the lease (RFC 2131 §4.4.5), which this module does not
        // know and which need not be on the LAN — an ISP's, behind a bridged
        // modem. Limiting it to the broadcast address and the LAN ranges
        // would push those renewals out to the rebinding broadcast at 7/8 of
        // the lease.
        rule(&[
            "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT",
        ]),
    ];
    // The relay: WireGuard handshake and the stealth fallback.
    if let Some(ip) = b.relay {
        out_v4.push(rule(&["-d", &ip.to_string(), "-j", "ACCEPT"]));
    }
    out_v4.push(rule(&["-o", TUNNEL_INTERFACE, "-j", "ACCEPT"]));
    // LAN PERMIT: honour Local Network Sharing while the block is engaged, so
    // a dropped tunnel does not also take out the printer, the NAS and SSH.
    //
    // But no lookup, except to the name server there that the user
    // typed in. This block is up for the whole session
    // (`holds_block_while_connected`), also while the app reconnects and the
    // resolvers are the machine's own again, as a rule the router.
    if b.lan_sharing {
        for ip in b.lan_resolvers {
            out_v4.push(rule(&["-d", &ip.to_string(), "-j", "ACCEPT"]));
        }
        out_v4.extend(dns_drops());
        for cidr in LAN_RANGES {
            out_v4.push(rule(&["-d", cidr, "-j", "ACCEPT"]));
        }
    }
    // SELF-PERMIT: let OUR OWN process reach the control plane.
    //
    // Without it the kill switch makes reconnection impossible:
    // auto_reconnect arms the block and then asks https://api.birdo.app for
    // a fresh config — a different host from the permitted relay — with DoH
    // (tcp/443) for name resolution, because port-53 DNS is blocked too.
    //
    // iptables has no application identity (Windows keys this permit on the
    // executable's ALE app id), so it matches the euid we run as. The client
    // runs as ROOT, so `--uid-owner 0` on its own exempts every root-owned
    // process. bf8af6d4 narrowed it to tcp/443, but to ANY destination: every
    // root daemon, anything run under sudo, could still open HTTPS to any
    // host from the real address through the block. The destination is now
    // each control-plane address, one rule apiece, as macOS's
    // `<birdo_control>` table (pf_policy): the DoH provider the app dials by
    // address and every address a DoH answer gave our own hosts. No ipset and
    // no nftables set — neither is guaranteed on the distros we ship to, and a
    // handful of `-d` rules needs nothing new at runtime.
    //
    // That is narrower than `any`, but it is NOT narrow (P3-2 on macOS):
    // these are shared Cloudflare edge addresses, which serve every
    // Cloudflare-hosted site by SNI, so a root process can most likely still
    // reach other Cloudflare-hosted HTTPS sites through them. Only
    // per-process scoping closes that (a cgroup2 match is the follow-up).
    // With no address there is no permit at all, and the re-dial fails
    // closed rather than falling back to `any`.
    let euid = b.euid.to_string();
    for ip in b.control_plane {
        out_v4.push(rule(&[
            "-d",
            &format!("{ip}/32"),
            "-p",
            "tcp",
            "--dport",
            CONTROL_PLANE_PORT,
            "-m",
            "owner",
            "--uid-owner",
            &euid,
            "-j",
            "ACCEPT",
        ]));
    }
    out_v4.push(rule(&["-j", "DROP"]));

    // ---------------------------------------------------------------- IPv4 IN
    let mut in_v4 = vec![
        rule(&["-i", "lo", "-j", "ACCEPT"]),
        // DHCP server -> client: from the server's port to the client's.
        rule(&[
            "-p", "udp", "--sport", "67", "--dport", "68", "-j", "ACCEPT",
        ]),
    ];
    if let Some(ip) = b.relay {
        in_v4.push(rule(&["-s", &ip.to_string(), "-j", "ACCEPT"]));
    }
    in_v4.push(rule(&["-i", TUNNEL_INTERFACE, "-j", "ACCEPT"]));
    if b.lan_sharing {
        for cidr in LAN_RANGES {
            in_v4.push(rule(&["-s", cidr, "-j", "ACCEPT"]));
        }
    }
    // Replies to traffic permitted outbound (control plane, relay, LAN).
    // INBOUND only: an unscoped ESTABLISHED accept in OUTPUT let plaintext
    // flows opened before the block keep running through it.
    in_v4.push(rule(&[
        "-m",
        "conntrack",
        "--ctstate",
        "ESTABLISHED",
        "-j",
        "ACCEPT",
    ]));
    in_v4.push(rule(&["-j", "DROP"]));

    // ---------------------------------------------------------------- IPv6
    // AUDIT-N5: dual-stack hosts must not leak IPv6 around the tunnel.
    //
    // This chain and tunnel_linux's BIRDO_IPV6_LEAK_BLOCK (and the cover a
    // re-install puts above it, with the same rules: MR-2128) all go in at the
    // top of OUTPUT, so either can sit first, and an ACCEPT here is final:
    // whenever this chain is first, whatever it accepts never meets the leak
    // block. So off the tunnel it accepts nothing the leak block refuses —
    // loopback, link-local and link-scoped multicast only. ICMPv6 (NDP / RA
    // / RS) is scoped that way: a blanket `-p ipv6-icmp` accept re-permitted
    // ICMPv6 to GLOBAL destinations. And so is DHCPv6 (MR-2087): `--dport
    // 547` alone let any process send udp/547 to any IPv6 host.
    let mut out_v6 = vec![
        rule(&["-o", "lo", "-j", "ACCEPT"]),
        // DHCPv6 client -> its servers' group, from the client's port.
        rule(&[
            "-d",
            DHCPV6_SERVERS,
            "-p",
            "udp",
            "--sport",
            "546",
            "--dport",
            "547",
            "-j",
            "ACCEPT",
        ]),
        // MR-2086: IPv6 inside the tunnel. tunnel_linux routes it there on a
        // dual-stack node (configure_ipv6), and with no permit the kill
        // switch dropped it for the whole session. What leaves through
        // birdo0 is encrypted to the relay — inside the tunnel, not around
        // it — so this is the one permit the leak block has no say in.
        rule(&["-o", TUNNEL_INTERFACE, "-j", "ACCEPT"]),
    ];
    for dst in ["fe80::/10", "ff02::/16"] {
        out_v6.push(rule(&["-p", "ipv6-icmp", "-d", dst, "-j", "ACCEPT"]));
    }
    out_v6.push(rule(&["-j", "DROP"]));

    let mut in_v6 = vec![
        rule(&["-i", "lo", "-j", "ACCEPT"]),
        // DHCPv6 server or relay -> client: from the server's port to the
        // client's, at the link-local address the client sends from.
        rule(&[
            "-d",
            "fe80::/10",
            "-p",
            "udp",
            "--sport",
            "547",
            "--dport",
            "546",
            "-j",
            "ACCEPT",
        ]),
        // MR-2086: what comes back through the tunnel.
        rule(&["-i", TUNNEL_INTERFACE, "-j", "ACCEPT"]),
    ];
    for src in ["fe80::/10", "ff02::/16"] {
        in_v6.push(rule(&["-p", "ipv6-icmp", "-s", src, "-j", "ACCEPT"]));
    }
    in_v6.push(rule(&["-j", "DROP"]));

    Chains {
        out_v4,
        in_v4,
        fwd_v4: forward(if b.lan_sharing { &LAN_RANGES } else { &[] }),
        out_v6,
        in_v6,
        // Local Network Sharing is IPv4 only, as in the OUT chain.
        fwd_v6: forward(&[]),
    }
}

/// MR-2255: the IPv4 half of a server switch's hold (`tunnel_linux`'s mangle
/// chain, after its DNS rules), for the incoming session `hold` with Local
/// Network Sharing `lan_sharing`.
///
/// It is the block-all's IPv4 OUT, rule for rule, with RETURN for ACCEPT: a
/// RETURN ends the hold's chain and the packet goes on to the filter table
/// (where an armed kill switch still has its say), and the closing DROP
/// drops it in mangle, before filter is reached. So with the kill switch off
/// the gap between two tunnels lets out exactly what it would let out with
/// the kill switch on, and nothing new needs reviewing as a permit.
pub(crate) fn switch_hold_v4(
    hold: &crate::vpn::dns_hold::Ipv4Hold,
    lan_sharing: bool,
) -> Vec<Rule> {
    block_all(&BlockAll {
        relay: hold.relay,
        control_plane: &hold.control_plane,
        euid: hold.euid,
        lan_sharing,
        // The hold's own DNS rules come first and let the user's through.
        lan_resolvers: &[],
    })
    .out_v4
    .into_iter()
    .map(|mut rule| {
        if let Some(target) = rule.last_mut().filter(|t| t.as_str() == "ACCEPT") {
            *target = "RETURN".to_string();
        }
        rule
    })
    .collect()
}

/// What a server switch's hold lets this machine forward (`tunnel_linux`'s
/// chain in mangle FORWARD), for one family: the block-all's FORWARD chain,
/// rule for rule. Its permits are RETURN already, so the packet goes on to
/// the filter table. Local Network Sharing is IPv4 only, as there.
pub(crate) fn switch_hold_forward(lan_sharing: bool, v6: bool) -> Vec<Rule> {
    forward(if lan_sharing && !v6 { &LAN_RANGES } else { &[] })
}

/// Whether `rule` is a control-plane self-permit. Its failure to load is
/// tolerated (the block still goes up, only narrower: no control plane), where
/// any other rule's failure abandons the generation.
pub(crate) fn is_self_permit(rule: &[String]) -> bool {
    rule.iter().any(|a| a == "--uid-owner")
}

/// The control-plane generation a generation's self-permits cover (N5 on
/// macOS): what it was built from if every self-permit loaded, else none —
/// so the next DoH answer for our hosts retries the re-arm instead of being
/// cached behind a permit that is not there.
pub(crate) fn covered_generation(control_plane_gen: u64, self_permits_loaded: bool) -> u64 {
    if self_permits_loaded {
        control_plane_gen
    } else {
        0
    }
}

/// Reads a chain the way the kernel would for one OUTBOUND or FORWARDED
/// packet: the target of the first matching rule. Interprets exactly the
/// options [`block_all`] writes — and the `-m tcp` / `-m udp` the kernel's
/// `iptables -S` listing adds — and panics on any other, so a new kind of
/// permit must be taught here before a test can pass with it.
#[cfg(test)]
pub(crate) mod check {
    use std::net::IpAddr;

    /// One outbound packet, or with a `from` one that is being forwarded.
    #[derive(Debug, Clone, Copy)]
    pub(crate) struct Packet<'a> {
        /// Where a forwarded packet came in, and its source address.
        pub from: Option<(&'a str, IpAddr)>,
        pub proto: &'a str,
        pub dst: IpAddr,
        pub sport: u16,
        pub dport: u16,
        pub oif: &'a str,
        pub uid: u32,
    }

    /// The target of the first rule in `chain` that matches `p`, or `None`
    /// if it falls through (which in a hooked chain means ACCEPT by policy).
    pub(crate) fn verdict<'r>(chain: &'r [Vec<String>], p: &Packet<'_>) -> Option<&'r str> {
        chain.iter().find_map(|r| matches(r, p))
    }

    fn matches<'r>(rule: &'r [String], p: &Packet<'_>) -> Option<&'r str> {
        let mut target = None;
        let mut it = rule.iter().map(String::as_str);
        while let Some(opt) = it.next() {
            let mut value = || {
                it.next()
                    .unwrap_or_else(|| panic!("{opt} without a value in {rule:?}"))
            };
            let hit = match opt {
                "-o" => value() == p.oif,
                "-d" => cidr_contains(value(), p.dst),
                "-i" => Some(value()) == p.from.map(|(iif, _)| iif),
                "-s" => {
                    let cidr = value();
                    p.from.is_some_and(|(_, src)| cidr_contains(cidr, src))
                }
                "-p" => value() == p.proto,
                "--sport" => value().parse::<u16>().ok() == Some(p.sport),
                "--dport" => value().parse::<u16>().ok() == Some(p.dport),
                "--uid-owner" => value().parse::<u32>().ok() == Some(p.uid),
                // A module load; its options are matched above.
                "-m" => {
                    let module = value();
                    assert!(
                        ["tcp", "udp", "owner", "icmp6"].contains(&module),
                        "unexpected match module {module} in an OUT chain: {rule:?}"
                    );
                    true
                }
                "-j" => {
                    target = Some(value());
                    true
                }
                other => panic!("the checker does not know {other} (in {rule:?})"),
            };
            if !hit {
                return None;
            }
        }
        Some(target.unwrap_or_else(|| panic!("a rule with no target: {rule:?}")))
    }

    /// `cidr` as iptables reads it: `addr/len`, or a bare host address.
    fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
        let (addr, len) = match cidr.split_once('/') {
            Some((a, l)) => (a, Some(l.parse::<u32>().expect("prefix length"))),
            None => (cidr, None),
        };
        match (addr.parse::<IpAddr>().expect("address"), ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                let len = len.unwrap_or(32);
                let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
                u32::from(net) & mask == u32::from(ip) & mask
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                let len = len.unwrap_or(128);
                let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
                u128::from(net) & mask == u128::from(ip) & mask
            }
            _ => false,
        }
    }

    /// The rules of `chain` in an `iptables -S <chain>` listing.
    pub(crate) fn parse_listing(listing: &str, chain: &str) -> Vec<Vec<String>> {
        let prefix = format!("-A {chain} ");
        listing
            .lines()
            .filter_map(|l| l.trim().strip_prefix(&prefix))
            .map(|rest| rest.split_whitespace().map(str::to_string).collect())
            .collect()
    }

    /// Every rule that mentions port 443 or a uid is a control-plane
    /// self-permit: an ACCEPT for tcp to port 443, for `euid`, to exactly one
    /// host address (`/32`) of `control_plane`. Holds for our rule text and for
    /// the kernel's listing of it.
    pub(crate) fn port_443_is_scoped(
        chain: &[Vec<String>],
        control_plane: &[std::net::Ipv4Addr],
        euid: u32,
    ) -> bool {
        let allowed: Vec<String> = control_plane.iter().map(|ip| format!("{ip}/32")).collect();
        let euid = euid.to_string();
        chain
            .iter()
            .filter(|r| r.iter().any(|a| a == "443" || a == "--uid-owner"))
            .all(|r| {
                let after = |opt: &str| {
                    r.iter()
                        .position(|a| a == opt)
                        .and_then(|i| r.get(i + 1))
                        .map(String::as_str)
                };
                after("-d").is_some_and(|d| allowed.iter().any(|a| a == d))
                    && after("-p") == Some("tcp")
                    && after("--dport") == Some("443")
                    && after("--uid-owner") == Some(euid.as_str())
                    && after("-j") == Some("ACCEPT")
                    && !r.iter().any(|a| a == "!")
            })
    }

    /// The destinations of the self-permits in `chain`, in order.
    pub(crate) fn self_permit_destinations(chain: &[Vec<String>]) -> Vec<String> {
        chain
            .iter()
            .filter(|r| super::is_self_permit(r))
            .filter_map(|r| {
                r.iter()
                    .position(|a| a == "-d")
                    .and_then(|i| r.get(i + 1))
                    .cloned()
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::check::{port_443_is_scoped, self_permit_destinations, verdict, Packet};
    use super::*;
    use std::net::{IpAddr, Ipv6Addr};

    const DOH: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const DOH2: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 1);
    const API: Ipv4Addr = Ipv4Addr::new(104, 16, 0, 1);
    const RELAY: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    /// A name server on the local network that the user typed in.
    const PIHOLE: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);
    const RESOLVER_SETS: [&[Ipv4Addr]; 2] = [&[], &[PIHOLE]];
    const ROOT: u32 = 0;

    /// Every shape a session can arm: each input on and off, with and
    /// without control-plane addresses, as root and (defensively) not.
    fn every_shape(control_plane: &[Ipv4Addr]) -> Vec<BlockAll<'_>> {
        let mut shapes = Vec::new();
        for relay in [None, Some(RELAY)] {
            for lan_sharing in [false, true] {
                for euid in [ROOT, 1000] {
                    for lan_resolvers in RESOLVER_SETS {
                        shapes.push(BlockAll {
                            relay,
                            control_plane,
                            euid,
                            lan_sharing,
                            lan_resolvers,
                        });
                    }
                }
            }
        }
        shapes
    }

    const CONTROL_SETS: [&[Ipv4Addr]; 3] = [&[DOH, DOH2, API], &[DOH], &[]];

    fn tcp443(dst: IpAddr, uid: u32) -> Packet<'static> {
        Packet {
            from: None,
            proto: "tcp",
            dst,
            sport: 40000,
            dport: 443,
            oif: "eth0",
            uid,
        }
    }

    /// udp from `sport` to `dst`:`dport`, out a real interface, as any uid.
    fn udp(sport: u16, dst: IpAddr, dport: u16) -> Packet<'static> {
        Packet {
            from: None,
            proto: "udp",
            dst,
            sport,
            dport,
            oif: "eth0",
            uid: 1000,
        }
    }

    fn v6(addr: &str) -> IpAddr {
        IpAddr::V6(addr.parse::<Ipv6Addr>().expect("an IPv6 address"))
    }

    // ── the root tcp/443 permit (P3-MAC review of #221) ────────────────

    /// No rule anywhere permits tcp/443 — or anything for a uid — without a
    /// destination, and that destination is a control-plane host address.
    #[test]
    fn no_rule_permits_tcp_443_without_a_control_plane_destination() {
        for control in CONTROL_SETS {
            for shape in every_shape(control) {
                let c = block_all(&shape);
                for chain in [
                    &c.out_v4, &c.in_v4, &c.fwd_v4, &c.out_v6, &c.in_v6, &c.fwd_v6,
                ] {
                    assert!(
                        port_443_is_scoped(chain, control, shape.euid),
                        "an unscoped tcp/443 or uid permit in {chain:?}"
                    );
                }
            }
        }
    }

    /// The self-permits' destinations ARE the control set: one `/32` per
    /// address, in order, none missing and none extra.
    #[test]
    fn the_self_permit_destinations_equal_the_control_set() {
        for control in CONTROL_SETS {
            for shape in every_shape(control) {
                let c = block_all(&shape);
                let want: Vec<String> = control.iter().map(|ip| format!("{ip}/32")).collect();
                assert_eq!(self_permit_destinations(&c.out_v4), want);
                assert_eq!(
                    c.out_v4.iter().filter(|r| is_self_permit(r)).count(),
                    control.len()
                );
            }
        }
    }

    /// No address, no permit: the re-dial fails closed rather than falling
    /// back to "any".
    #[test]
    fn no_control_plane_address_means_no_self_permit_at_all() {
        for shape in every_shape(&[]) {
            let c = block_all(&shape);
            for chain in [&c.out_v4, &c.in_v4, &c.out_v6, &c.in_v6] {
                assert!(!chain.iter().any(|r| is_self_permit(r)), "{chain:?}");
                assert!(!chain.iter().flatten().any(|a| a == "443"), "{chain:?}");
            }
        }
    }

    /// The control plane is IPv4: nothing on IPv6 names a port 443 or a uid.
    #[test]
    fn ipv6_permits_no_control_plane_at_all() {
        for shape in every_shape(&[DOH, API]) {
            let c = block_all(&shape);
            for chain in [&c.out_v6, &c.in_v6] {
                assert!(
                    !chain
                        .iter()
                        .flatten()
                        .any(|a| a == "443" || a == "--uid-owner"),
                    "{chain:?}"
                );
            }
        }
    }

    /// What the OUT chain does with real packets, read like the kernel does.
    #[test]
    fn the_out_chain_lets_our_uid_reach_only_the_control_plane() {
        let github = IpAddr::V4(Ipv4Addr::new(140, 82, 112, 3));
        let github_cdn = IpAddr::V4(Ipv4Addr::new(185, 199, 108, 133));
        let public = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        for control in CONTROL_SETS {
            for shape in every_shape(control) {
                let out = block_all(&shape).out_v4;
                let uid = shape.euid;
                for ip in control {
                    let to = IpAddr::V4(*ip);
                    assert_eq!(verdict(&out, &tcp443(to, uid)), Some("ACCEPT"));
                    // Another uid, another transport, another port: no.
                    assert_eq!(verdict(&out, &tcp443(to, uid + 1)), Some("DROP"));
                    let udp = Packet {
                        proto: "udp",
                        ..tcp443(to, uid)
                    };
                    assert_eq!(verdict(&out, &udp), Some("DROP"));
                    let http = Packet {
                        dport: 80,
                        ..tcp443(to, uid)
                    };
                    assert_eq!(verdict(&out, &http), Some("DROP"));
                }
                // Anywhere else on 443 — GitHub's release hosts included
                // (MR-1824) — meets the DROP.
                for to in [github, github_cdn, public] {
                    assert_eq!(verdict(&out, &tcp443(to, uid)), Some("DROP"), "{to}");
                }
                // Plaintext DNS off the tunnel is blocked too.
                let dns = Packet {
                    proto: "udp",
                    dport: 53,
                    ..tcp443(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), uid)
                };
                assert_eq!(verdict(&out, &dns), Some("DROP"));
            }
        }
    }

    /// The other permits are unchanged by the narrowing: the tunnel, the
    /// relay, loopback, DHCP and (only with sharing on) the LAN.
    #[test]
    fn the_tunnel_relay_dhcp_and_lan_permits_are_kept() {
        let printer = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        let anywhere = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
        for shape in every_shape(&[DOH]) {
            let out = block_all(&shape).out_v4;
            let any_uid = 1234;
            let tunnel = Packet {
                oif: "birdo0",
                ..tcp443(anywhere, any_uid)
            };
            assert_eq!(verdict(&out, &tunnel), Some("ACCEPT"));
            let lo = Packet {
                oif: "lo",
                ..tcp443(anywhere, any_uid)
            };
            assert_eq!(verdict(&out, &lo), Some("ACCEPT"));
            let dhcp = Packet {
                proto: "udp",
                sport: 68,
                dport: 67,
                ..tcp443(IpAddr::V4(Ipv4Addr::BROADCAST), any_uid)
            };
            assert_eq!(verdict(&out, &dhcp), Some("ACCEPT"));
            let relay = Packet {
                proto: "udp",
                dport: 51820,
                ..tcp443(IpAddr::V4(RELAY), any_uid)
            };
            let want = if shape.relay.is_some() {
                "ACCEPT"
            } else {
                "DROP"
            };
            assert_eq!(verdict(&out, &relay), Some(want));
            let lan = if shape.lan_sharing { "ACCEPT" } else { "DROP" };
            assert_eq!(verdict(&out, &tcp443(printer, any_uid)), Some(lan));
            // Each range to its last host, and not one address beyond.
            for edge in [
                "10.255.255.254",
                "172.31.255.254",
                "192.168.255.254",
                "169.254.255.254",
            ] {
                let to = tcp443(edge.parse().unwrap(), any_uid);
                assert_eq!(verdict(&out, &to), Some(lan), "{edge}");
            }
            for beside in ["11.0.0.1", "172.32.0.1", "192.169.0.1", "169.255.0.1"] {
                let to = tcp443(beside.parse().unwrap(), any_uid);
                assert_eq!(verdict(&out, &to), Some("DROP"), "{beside}");
            }
        }
        // in_v4 and the switch hold take the ranges from the same constant.
        assert_eq!(
            LAN_RANGES,
            [
                "10.0.0.0/8",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "169.254.0.0/16"
            ]
        );
    }

    /// With the block up, Local Network Sharing lets the local
    /// network out but no lookup, the home router's included: only a name
    /// server there that the user typed in is asked. Inside the tunnel, to a
    /// local stub and to the relay nothing changes.
    #[test]
    fn sharing_lets_no_lookup_out_but_to_a_name_server_the_user_typed_in() {
        let router = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        for shape in every_shape(&[DOH]) {
            let out = block_all(&shape).out_v4;
            let typed_in = shape.lan_sharing && !shape.lan_resolvers.is_empty();
            let on = |yes: bool| Some(if yes { "ACCEPT" } else { "DROP" });
            for port in [53, 853] {
                for proto in ["udp", "tcp"] {
                    let to = |dst| Packet {
                        proto,
                        ..udp(40000, dst, port)
                    };
                    let what = format!("{proto}/{port}, {:?}", shape.lan_resolvers);
                    assert_eq!(verdict(&out, &to(router)), Some("DROP"), "{what}");
                    let own = to(IpAddr::V4(PIHOLE));
                    assert_eq!(verdict(&out, &own), on(typed_in), "{what}");
                    let relay = to(IpAddr::V4(RELAY));
                    assert_eq!(verdict(&out, &relay), on(shape.relay.is_some()), "{what}");
                    for oif in ["birdo0", "lo"] {
                        let inside = Packet { oif, ..to(router) };
                        assert_eq!(verdict(&out, &inside), Some("ACCEPT"), "{what} {oif}");
                    }
                }
            }
            // The router's own page, and the server's: not DNS.
            for lan in [router, IpAddr::V4(PIHOLE)] {
                let page = tcp443(lan, 1000);
                assert_eq!(verdict(&out, &page), on(shape.lan_sharing), "{lan}");
            }
        }
    }

    /// Only an address on the local network is let out for DNS: a public name
    /// server the user typed in is asked through the tunnel.
    #[test]
    fn a_typed_in_name_server_is_let_out_only_on_the_local_network() {
        let typed_in = [
            "192.168.1.2",
            "9.9.9.9",
            "169.254.1.1",
            "100.100.100.100",
            "127.0.0.1",
            "fd00::53",
            "pihole.lan",
            "",
        ]
        .map(String::from);
        let link_local = Ipv4Addr::new(169, 254, 1, 1);
        assert_eq!(lan_resolvers(&typed_in), [PIHOLE, link_local]);
        assert!(lan_resolvers(&[]).is_empty());
        // The block is built from them, in the step that builds its chains.
        let code = include_str!("firewall_linux.rs");
        let arm = &code[code.find("fn activate_locked()").expect("the activation")..];
        let arm = &arm[..arm.find("\n}").expect("its end")];
        for needle in [
            "killswitch::lan_resolvers()",
            "lan_resolvers: &lan_resolvers",
        ] {
            assert!(arm.contains(needle), "{needle}");
        }
    }

    /// An exhaustive whitelist of the OUT chain, as pf_policy keeps for the
    /// macOS block-all (P3-8): a new permit, or a changed one (a lost `-d`, a
    /// lost uid), fails here rather than slipping through a search for one
    /// bad rule. Every chain ends in its single, unconditional DROP.
    #[test]
    fn every_out_rule_is_whitelisted_and_every_chain_ends_in_drop() {
        for control in CONTROL_SETS {
            for shape in every_shape(control) {
                let c = block_all(&shape);
                let mut want = vec![
                    rule(&["-o", "lo", "-j", "ACCEPT"]),
                    rule(&[
                        "-p", "udp", "--sport", "68", "--dport", "67", "-j", "ACCEPT",
                    ]),
                ];
                if let Some(ip) = shape.relay {
                    want.push(rule(&["-d", &ip.to_string(), "-j", "ACCEPT"]));
                }
                want.push(rule(&["-o", "birdo0", "-j", "ACCEPT"]));
                let mut dns_drops = 0;
                if shape.lan_sharing {
                    for ip in shape.lan_resolvers {
                        want.push(rule(&["-d", &ip.to_string(), "-j", "ACCEPT"]));
                    }
                    for port in ["53", "853"] {
                        for proto in ["udp", "tcp"] {
                            want.push(rule(&["-p", proto, "--dport", port, "-j", "DROP"]));
                            dns_drops += 1;
                        }
                    }
                    for cidr in LAN_RANGES {
                        want.push(rule(&["-d", cidr, "-j", "ACCEPT"]));
                    }
                }
                for ip in control {
                    want.push(rule(&[
                        "-d",
                        &format!("{ip}/32"),
                        "-p",
                        "tcp",
                        "--dport",
                        "443",
                        "-m",
                        "owner",
                        "--uid-owner",
                        &shape.euid.to_string(),
                        "-j",
                        "ACCEPT",
                    ]));
                }
                want.push(rule(&["-j", "DROP"]));
                assert_eq!(c.out_v4, want);

                for (chain, dns_drops) in [
                    (&c.out_v4, dns_drops),
                    (&c.in_v4, 0),
                    (&c.out_v6, 0),
                    (&c.in_v6, 0),
                ] {
                    assert_eq!(chain.last(), Some(&rule(&["-j", "DROP"])), "{chain:?}");
                    assert_eq!(
                        chain
                            .iter()
                            .filter(|r| r.contains(&"DROP".to_string()))
                            .count(),
                        1 + dns_drops,
                        "{chain:?}"
                    );
                }
            }
        }
    }

    /// IPv6 out: only link-local housekeeping; a global destination on 443
    /// (Cloudflare's own v6 DoH address) meets the DROP.
    #[test]
    fn the_ipv6_out_chain_drops_global_https() {
        let cloudflare_v6 = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
        for shape in every_shape(&[DOH]) {
            let out = block_all(&shape).out_v6;
            assert_eq!(
                verdict(&out, &tcp443(cloudflare_v6, shape.euid)),
                Some("DROP")
            );
        }
    }

    // ── MR-2087: the DHCP permits carry DHCP and nothing else ──────────

    /// DHCP gets through the block — a discovery broadcast, a renewal to the
    /// LAN's server and one to a server off the LAN (an ISP's, behind a
    /// bridged modem) — and only from the client's port: `--dport 67` alone
    /// let any process send udp/67 to any host from the real address.
    #[test]
    fn the_dhcp_permit_needs_the_client_port() {
        let lan_server = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let isp_server = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let google = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));
        for control in CONTROL_SETS {
            for shape in every_shape(control) {
                let out = block_all(&shape).out_v4;
                for to in [IpAddr::V4(Ipv4Addr::BROADCAST), lan_server, isp_server] {
                    assert_eq!(verdict(&out, &udp(68, to, 67)), Some("ACCEPT"), "{to}");
                }
                for sport in [40000, 53, 67, 0] {
                    assert_eq!(
                        verdict(&out, &udp(sport, google, 67)),
                        Some("DROP"),
                        "udp from {sport} to 8.8.8.8:67"
                    );
                }
                // The client's port to anything but the server's: no.
                assert_eq!(verdict(&out, &udp(68, google, 53)), Some("DROP"));
            }
        }
    }

    /// DHCPv6 reaches its servers' link-scoped group (Solicit, Request,
    /// Renew and Rebind all go there) and nothing else: `--dport 547` alone
    /// let any process send udp/547 to any IPv6 host.
    #[test]
    fn the_dhcpv6_permit_reaches_only_the_servers_group() {
        let servers = v6("ff02::1:2");
        let global = v6("2001:db8::1");
        for shape in every_shape(&[DOH]) {
            let out = block_all(&shape).out_v6;
            assert_eq!(verdict(&out, &udp(546, servers, 547)), Some("ACCEPT"));
            assert_eq!(verdict(&out, &udp(546, global, 547)), Some("DROP"));
            assert_eq!(verdict(&out, &udp(40000, global, 547)), Some("DROP"));
            assert_eq!(verdict(&out, &udp(40000, servers, 547)), Some("DROP"));
        }
    }

    /// What tunnel_linux's BIRDO_IPV6_LEAK_BLOCK holds
    /// (`install_ipv6_leak_block`; tests.yml's root step reads the real one
    /// back in `ipv6_leak_block_tests`), its REJECT read as a verdict.
    fn ipv6_leak_block() -> Vec<Rule> {
        vec![
            rule(&["-o", "lo", "-j", "ACCEPT"]),
            rule(&["-d", "fe80::/10", "-j", "ACCEPT"]),
            rule(&["-d", "ff02::/16", "-j", "ACCEPT"]),
            rule(&["-j", "REJECT"]),
        ]
    }

    /// MR-2087: the kill switch's IPv6 chain and the leak block are each
    /// hooked in at the top of OUTPUT, so either can sit first, and an
    /// ACCEPT in the first is final. Nothing the kill switch accepts on a
    /// real interface may be something the leak block refuses, or a packet
    /// gets past the leak block whenever the kill switch's jump is on top.
    #[test]
    fn no_ipv6_permit_lets_a_packet_past_the_leak_block() {
        let leak_block = ipv6_leak_block();
        let destinations = [
            "2001:db8::1",
            "2606:4700:4700::1111",
            "fe80::1",
            "ff02::1",
            "ff02::1:2",
            "ff05::1:3",
        ];
        let flows: [(&str, u16, u16); 6] = [
            ("udp", 546, 547),
            ("udp", 40000, 547),
            ("udp", 68, 67),
            ("udp", 40000, 53),
            ("tcp", 40000, 443),
            ("ipv6-icmp", 0, 0),
        ];
        for shape in every_shape(&[DOH]) {
            let out = block_all(&shape).out_v6;
            for oif in ["eth0", "wlan0"] {
                for dst in destinations {
                    for (proto, sport, dport) in flows {
                        let p = Packet {
                            from: None,
                            proto,
                            dst: v6(dst),
                            sport,
                            dport,
                            oif,
                            uid: 0,
                        };
                        if verdict(&out, &p) == Some("ACCEPT") {
                            assert_eq!(
                                verdict(&leak_block, &p),
                                Some("ACCEPT"),
                                "the kill switch accepts {p:?}, which the leak block refuses"
                            );
                        }
                    }
                }
            }
        }
    }

    // ── MR-2086: IPv6 inside the tunnel ────────────────────────────────

    /// On a dual-stack node tunnel_linux routes IPv6 through birdo0; the
    /// kill switch dropped it for the whole session. It gets out through the
    /// tunnel now, both ways, and the same packet on a real interface still
    /// meets the DROP.
    #[test]
    fn tunnelled_ipv6_gets_through_and_only_through_the_tunnel() {
        let anywhere = v6("2606:4700:4700::1111");
        for shape in every_shape(&[DOH]) {
            let c = block_all(&shape);
            for p in [tcp443(anywhere, 1234), udp(40000, anywhere, 53)] {
                let tunnelled = Packet { oif: "birdo0", ..p };
                assert_eq!(verdict(&c.out_v6, &tunnelled), Some("ACCEPT"), "{p:?}");
                assert_eq!(verdict(&c.out_v6, &p), Some("DROP"), "{p:?}");
            }
            assert!(
                c.in_v6.contains(&rule(&["-i", "birdo0", "-j", "ACCEPT"])),
                "{:?}",
                c.in_v6
            );
        }
    }

    /// The other three chains, as exhaustively as the IPv4 OUT chain above:
    /// each DHCP permit names both ports and the IPv6 ones their link-scoped
    /// addresses (MR-2087), and IPv6 permits the tunnel both ways (MR-2086).
    #[test]
    fn every_in_and_ipv6_rule_is_whitelisted() {
        for control in CONTROL_SETS {
            for shape in every_shape(control) {
                let c = block_all(&shape);
                let mut in_v4 = vec![
                    rule(&["-i", "lo", "-j", "ACCEPT"]),
                    rule(&[
                        "-p", "udp", "--sport", "67", "--dport", "68", "-j", "ACCEPT",
                    ]),
                ];
                if let Some(ip) = shape.relay {
                    in_v4.push(rule(&["-s", &ip.to_string(), "-j", "ACCEPT"]));
                }
                in_v4.push(rule(&["-i", "birdo0", "-j", "ACCEPT"]));
                if shape.lan_sharing {
                    for cidr in LAN_RANGES {
                        in_v4.push(rule(&["-s", cidr, "-j", "ACCEPT"]));
                    }
                }
                in_v4.push(rule(&[
                    "-m",
                    "conntrack",
                    "--ctstate",
                    "ESTABLISHED",
                    "-j",
                    "ACCEPT",
                ]));
                in_v4.push(rule(&["-j", "DROP"]));
                assert_eq!(c.in_v4, in_v4);

                let out_v6 = vec![
                    rule(&["-o", "lo", "-j", "ACCEPT"]),
                    rule(&[
                        "-d",
                        "ff02::1:2",
                        "-p",
                        "udp",
                        "--sport",
                        "546",
                        "--dport",
                        "547",
                        "-j",
                        "ACCEPT",
                    ]),
                    rule(&["-o", "birdo0", "-j", "ACCEPT"]),
                    rule(&["-p", "ipv6-icmp", "-d", "fe80::/10", "-j", "ACCEPT"]),
                    rule(&["-p", "ipv6-icmp", "-d", "ff02::/16", "-j", "ACCEPT"]),
                    rule(&["-j", "DROP"]),
                ];
                assert_eq!(c.out_v6, out_v6);

                let in_v6 = vec![
                    rule(&["-i", "lo", "-j", "ACCEPT"]),
                    rule(&[
                        "-d",
                        "fe80::/10",
                        "-p",
                        "udp",
                        "--sport",
                        "547",
                        "--dport",
                        "546",
                        "-j",
                        "ACCEPT",
                    ]),
                    rule(&["-i", "birdo0", "-j", "ACCEPT"]),
                    rule(&["-p", "ipv6-icmp", "-s", "fe80::/10", "-j", "ACCEPT"]),
                    rule(&["-p", "ipv6-icmp", "-s", "ff02::/16", "-j", "ACCEPT"]),
                    rule(&["-j", "DROP"]),
                ];
                assert_eq!(c.in_v6, in_v6);
            }
        }
    }

    // ── what the machine forwards: containers, VMs, a hotspot's guests ─

    /// A packet from `src` behind `iif`, forwarded out of `oif`.
    fn forwarded<'a>(iif: &'a str, src: &str, oif: &'a str, p: Packet<'a>) -> Packet<'a> {
        let src = src.parse::<IpAddr>().expect("an address");
        Packet {
            from: Some((iif, src)),
            oif,
            ..p
        }
    }

    /// Nothing forwarded reaches a public address from the real one, with
    /// Local Network Sharing on or off, IPv4 or IPv6: no rule looks at the
    /// connection's state, so one from before the block meets the DROP too.
    /// Through the tunnel it goes both ways.
    #[test]
    fn nothing_is_forwarded_to_a_public_address_around_the_tunnel() {
        let v4 = |a: &str| IpAddr::V4(a.parse().expect("an IPv4 address"));
        for shape in every_shape(&[DOH]) {
            let c = block_all(&shape);
            for (chain, src, to) in [
                (&c.fwd_v4, "172.17.0.2", v4("198.51.100.1")),
                (&c.fwd_v4, "192.168.1.5", v4("198.51.100.1")),
                // Not even the relay: what talks to it is this machine.
                (&c.fwd_v4, "172.17.0.2", IpAddr::V4(RELAY)),
                (&c.fwd_v6, "fd00:17::2", v6("2001:db8::1")),
                (&c.fwd_v6, "2001:db8:17::2", v6("2001:db8::1")),
            ] {
                for p in [tcp443(to, 0), udp(40000, to, 443), udp(67, to, 68)] {
                    let around = forwarded("docker0", src, "eth0", p);
                    assert_eq!(verdict(chain, &around), Some("DROP"), "{around:?}");
                    let through = forwarded("docker0", src, "birdo0", p);
                    assert_eq!(verdict(chain, &through), Some("RETURN"), "{through:?}");
                }
                // The way back: in from the tunnel, and not from outside.
                let src = to.to_string();
                let back = forwarded("birdo0", &src, "docker0", tcp443(to, 0));
                assert_eq!(verdict(chain, &back), Some("RETURN"), "{back:?}");
                let outside = forwarded("eth0", &src, "docker0", tcp443(to, 0));
                assert_eq!(verdict(chain, &outside), Some("DROP"), "{outside:?}");
            }
            assert!(!format!("{:?}{:?}", c.fwd_v4, c.fwd_v6).contains("ctstate"));
        }
    }

    /// Local Network Sharing forwards between private addresses, both ends
    /// looked at, and never DNS: the resolver there is as a rule the router,
    /// which asks the provider. Into the tunnel DNS goes like anything else.
    /// IPv6 has no such permit, as in the OUT chain.
    #[test]
    fn sharing_forwards_between_private_addresses_but_never_dns() {
        let printer = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 20));
        for shape in every_shape(&[DOH]) {
            let c = block_all(&shape);
            let want = if shape.lan_sharing { "RETURN" } else { "DROP" };
            for src in ["172.17.0.2", "10.0.3.4", "192.168.122.9"] {
                let hop = |p| forwarded("docker0", src, "eth0", p);
                assert_eq!(verdict(&c.fwd_v4, &hop(tcp443(printer, 0))), Some(want));
                let dot = Packet {
                    dport: 853,
                    ..tcp443(printer, 0)
                };
                let tcp_dns = Packet { dport: 53, ..dot };
                let doq = udp(40000, printer, 853);
                for dns in [udp(40000, printer, 53), tcp_dns, dot, doq] {
                    assert_eq!(verdict(&c.fwd_v4, &hop(dns)), Some("DROP"), "{dns:?}");
                    let tunnelled = forwarded("docker0", src, "birdo0", dns);
                    assert_eq!(verdict(&c.fwd_v4, &tunnelled), Some("RETURN"), "{dns:?}");
                }
            }
            let ula = forwarded("docker0", "fd00:17::2", "eth0", tcp443(v6("fd00:1::9"), 0));
            assert_eq!(verdict(&c.fwd_v6, &ula), Some("DROP"));
        }
    }

    /// The FORWARD chains, rule for rule. No ACCEPT in them: it would skip
    /// the host's own FORWARD rules, which a RETURN leaves in charge.
    #[test]
    fn every_forward_rule_is_whitelisted_and_none_accepts() {
        let tunnel = [
            rule(&["-o", "birdo0", "-j", "RETURN"]),
            rule(&["-i", "birdo0", "-j", "RETURN"]),
        ];
        for shape in every_shape(&[DOH]) {
            let c = block_all(&shape);
            let mut want = tunnel.to_vec();
            if shape.lan_sharing {
                want.push(rule(&["-p", "udp", "--dport", "53", "-j", "DROP"]));
                want.push(rule(&["-p", "tcp", "--dport", "53", "-j", "DROP"]));
                want.push(rule(&["-p", "udp", "--dport", "853", "-j", "DROP"]));
                want.push(rule(&["-p", "tcp", "--dport", "853", "-j", "DROP"]));
                for src in LAN_RANGES {
                    for dst in LAN_RANGES {
                        want.push(rule(&["-s", src, "-d", dst, "-j", "RETURN"]));
                    }
                }
            }
            want.push(rule(&["-j", "DROP"]));
            assert_eq!(c.fwd_v4, want);

            let mut want = tunnel.to_vec();
            want.push(rule(&["-j", "DROP"]));
            assert_eq!(c.fwd_v6, want);

            let targets = c.fwd_v4.iter().chain(&c.fwd_v6).flatten();
            assert!(!targets.into_iter().any(|a| a == "ACCEPT"));
        }
    }

    /// A generation records the control-plane generation it permits only if
    /// every self-permit loaded.
    #[test]
    fn a_generation_covers_its_addresses_only_if_every_self_permit_loaded() {
        assert_eq!(covered_generation(7, true), 7);
        assert_eq!(covered_generation(7, false), 0);
    }

    /// The executor writes no permit of its own: every rule it loads comes
    /// from `block_all`, which the tests above hold to the closure.
    #[test]
    fn firewall_linux_writes_no_permit_of_its_own() {
        let src = include_str!("firewall_linux.rs");
        let code = &src[..src.find("#[cfg(test)]").unwrap_or(src.len())];
        for literal in [
            "\"--uid-owner\"",
            "\"443\"",
            "\"ACCEPT\"",
            "\"owner\"",
            "\"RETURN\"",
        ] {
            assert!(
                !code.contains(literal),
                "firewall_linux.rs builds a rule itself ({literal}); build it in iptables_policy"
            );
        }
        assert!(code.contains("iptables_policy::block_all("));
    }

    /// The checker reads the kernel's listing the same way as our text.
    #[test]
    fn the_checker_reads_an_iptables_listing() {
        let listing = "-N BIRDO_KS_OUT1\n\
                       -A BIRDO_KS_OUT1 -o lo -j ACCEPT\n\
                       -A BIRDO_KS_OUT1 -d 1.1.1.1/32 -p tcp -m tcp --dport 443 -m owner --uid-owner 0 -j ACCEPT\n\
                       -A BIRDO_KS_OUT1 -j DROP\n";
        let chain = super::check::parse_listing(listing, "BIRDO_KS_OUT1");
        assert_eq!(chain.len(), 3);
        assert!(port_443_is_scoped(&chain, &[DOH], ROOT));
        assert!(!port_443_is_scoped(&chain, &[API], ROOT));
        assert_eq!(
            verdict(&chain, &tcp443(IpAddr::V4(DOH), ROOT)),
            Some("ACCEPT")
        );
        assert_eq!(
            verdict(&chain, &tcp443(IpAddr::V4(API), ROOT)),
            Some("DROP")
        );

        // The pre-fix rule — tcp/443 for root to anywhere — is caught.
        let unscoped = super::check::parse_listing(
            "-A X -p tcp -m tcp --dport 443 -m owner --uid-owner 0 -j ACCEPT\n-A X -j DROP",
            "X",
        );
        assert!(!port_443_is_scoped(&unscoped, &[DOH], ROOT));
        assert_eq!(
            verdict(&unscoped, &tcp443(IpAddr::V4(API), ROOT)),
            Some("ACCEPT")
        );
    }

    // ── MR-2255: the IPv4 half of a server switch's hold ───────────────

    fn hold(relay: Option<Ipv4Addr>, control_plane: &[Ipv4Addr]) -> crate::vpn::dns_hold::Ipv4Hold {
        crate::vpn::dns_hold::Ipv4Hold {
            relay,
            control_plane: control_plane.to_vec(),
            euid: ROOT,
        }
    }

    /// The hold is the block-all's IPv4 OUT and nothing else: the same rules
    /// in the same order, RETURN where the block-all says ACCEPT, so it can
    /// never let out what the kill switch would not.
    #[test]
    fn the_switch_hold_is_the_block_alls_ipv4_out_rule_for_rule() {
        for control in CONTROL_SETS {
            for relay in [None, Some(RELAY)] {
                for lan_sharing in [false, true] {
                    let held = switch_hold_v4(&hold(relay, control), lan_sharing);
                    let block = block_all(&BlockAll {
                        relay,
                        control_plane: control,
                        euid: ROOT,
                        lan_sharing,
                        lan_resolvers: &[],
                    })
                    .out_v4;
                    // RETURN read back as ACCEPT gives the block-all exactly,
                    // so its scoping (tested above) is the hold's too.
                    let as_block: Vec<Rule> = held
                        .iter()
                        .map(|r| {
                            r.iter()
                                .map(|a| match a.as_str() {
                                    "RETURN" => "ACCEPT".to_string(),
                                    _ => a.clone(),
                                })
                                .collect()
                        })
                        .collect();
                    assert_eq!(as_block, block, "RETURN for ACCEPT and nothing else");
                    assert!(
                        !held.iter().flatten().any(|a| a == "ACCEPT"),
                        "an ACCEPT in mangle would end the packet's mangle pass: {held:?}"
                    );
                    assert!(port_443_is_scoped(&as_block, control, ROOT), "{held:?}");
                    assert_eq!(held.last().unwrap(), &rule(&["-j", "DROP"]));
                }
            }
        }
    }

    /// What the hold forwards is what the block-all forwards, rule for rule,
    /// in both families and with Local Network Sharing on or off.
    #[test]
    fn the_switch_hold_forwards_what_the_block_all_forwards() {
        for shape in every_shape(&[DOH]) {
            let block = block_all(&shape);
            let lan = shape.lan_sharing;
            assert_eq!(switch_hold_forward(lan, false), block.fwd_v4, "{lan}");
            assert_eq!(switch_hold_forward(lan, true), block.fwd_v6, "{lan}");
        }
    }

    /// What the gap does with each kind of IPv4 packet, kill switch off.
    #[test]
    fn the_switch_hold_drops_everything_the_kill_switch_drops() {
        let held = switch_hold_v4(&hold(Some(RELAY), &[DOH]), false);
        let v4 = |a: [u8; 4]| IpAddr::V4(Ipv4Addr::from(a));
        let anywhere = v4([198, 51, 100, 1]);
        // The leak MR-2255 closes: any new flow, out of the physical link.
        assert_eq!(verdict(&held, &udp(40000, anywhere, 9)), Some("DROP"));
        assert_eq!(
            verdict(&held, &tcp443(anywhere, 1000)),
            Some("DROP"),
            "a browser's HTTPS"
        );
        assert_eq!(
            verdict(&held, &tcp443(anywhere, ROOT)),
            Some("DROP"),
            "root, but not to the control plane"
        );
        // What the incoming tunnel and the host need through the gap.
        assert_eq!(
            verdict(&held, &udp(40000, IpAddr::V4(RELAY), 51820)),
            Some("RETURN"),
            "the handshake"
        );
        assert_eq!(
            verdict(&held, &tcp443(IpAddr::V4(RELAY), 1000)),
            Some("RETURN"),
            "the stealth transport"
        );
        assert_eq!(
            verdict(&held, &tcp443(IpAddr::V4(DOH), ROOT)),
            Some("RETURN"),
            "the app's own DoH and API"
        );
        assert_eq!(
            verdict(&held, &udp(68, v4([255, 255, 255, 255]), 67)),
            Some("RETURN"),
            "a DHCP lease"
        );
        for oif in ["lo", TUNNEL_INTERFACE] {
            let p = Packet {
                oif,
                ..udp(40000, anywhere, 9)
            };
            assert_eq!(verdict(&held, &p), Some("RETURN"), "{oif}");
        }
        // The LAN only with Local Network Sharing on, as the block-all.
        let printer = udp(40000, v4([192, 168, 1, 20]), 631);
        assert_eq!(verdict(&held, &printer), Some("DROP"));
        let sharing = switch_hold_v4(&hold(Some(RELAY), &[DOH]), true);
        assert_eq!(verdict(&sharing, &printer), Some("RETURN"));
        assert_eq!(verdict(&sharing, &udp(40000, anywhere, 9)), Some("DROP"));
    }

    /// An IPv6 relay: IPv4 is held all the same, with no relay rule in it.
    #[test]
    fn with_an_ipv6_relay_the_switch_hold_names_no_relay() {
        let held = switch_hold_v4(&hold(None, &[DOH]), false);
        let relay = RELAY.to_string();
        assert!(!held.iter().flatten().any(|a| *a == relay));
        assert_eq!(
            verdict(&held, &udp(40000, IpAddr::V4(RELAY), 51820)),
            Some("DROP")
        );
    }
}
