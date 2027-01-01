//! What the macOS kill switch's pf ruleset contains, and how pf's answer is
//! read back, as plain functions.
//!
//! `commands/killswitch.rs` owns pf's MAIN ruleset on macOS and runs `pfctl`.
//! Everything that decides WHAT that ruleset permits, WHEN the kill switch may
//! say it is blocking, and how a lift is verified (`PfState`) lives here
//! instead, free of `pfctl`, so it is
//! unit-tested on every OS (the Windows job runs these tests) rather than only
//! on a Mac nobody on the team has. The macOS CI runner then feeds every
//! ruleset shape to `pfctl -nv` and runs pf's own printout through the same
//! read-back detector (`pfctl_parse_tests`, run by tests.yml's pf parse-check
//! step), which is the part of the kill switch a Windows box cannot check.
//!
//! # What the block-all permits
//!
//! | rule                                     | why                               |
//! |------------------------------------------|-----------------------------------|
//! | `lo0`                                    | local IPC, the stealth helper     |
//! | the tunnel's own utun, BY NAME           | traffic already inside the VPN    |
//! | DHCP, both directions                    | the LAN lease outlives the block  |
//! | the LAN ranges, with Local Network Sharing | printers, NAS, AirPlay; no name server but the user's own |
//! | root's tcp/443 to `<birdo_control>`      | the control plane: API and DoH    |
//! | the relay, both directions               | the re-dial                       |
//!
//! Everything else, IPv6 included, meets `block drop all`.

use crate::api::types::VpnConfig;
use crate::vpn::dns_hold::{
    dns_hold_exempt, is_lan_address, DnsHoldExempt, Ipv4Hold, DNS_HOLD_PORTS,
};
use std::net::{IpAddr, Ipv4Addr};

/// Marker anchor in EVERY ruleset we load (this block-all and the IPv6 leak
/// block in `resources/pf/`). Declaring an empty anchor is a no-op for packet
/// processing but shows up in `pfctl -s rules`, which is how
/// `settle_last_run` (and the panic hook in main.rs) tell OUR ruleset
/// apart from a third party's before reverting anything. Rulesets older builds
/// left behind carry only this one, so the block-all keeps it too.
pub(crate) const MARKER_ANCHOR: &str = "com.birdo.vpn";

/// Marker anchor carried by the block-all ruleset ONLY.
///
/// The IPv6 leak block carries [`MARKER_ANCHOR`] as well, so that marker alone
/// cannot tell "the kill switch is blocking" apart from "the IPv6 baseline is
/// loaded" — and the read-back that decides `PF_BLOCKING` must
/// (P1-ks-macos-pf-enable-unverified). Not `com.birdo.vpn.killswitch`: that is
/// the pre-#59 anchor the panic hook still flushes on mixed-upgrade hosts.
pub(crate) const BLOCK_ANCHOR: &str = "com.birdo.vpn.blockall";

/// MR-2135: marker anchor carried by the IPv6 leak block only while a server
/// switch holds DNS ([`dns_hold_rules`]), so the read-back can tell a hold in
/// force from one lifted. Empty, like the other two.
pub(crate) const DNS_HOLD_ANCHOR: &str = "com.birdo.vpn.dnshold";

/// The pf table of what the DNS hold lets through.
pub(crate) const DNS_HOLD_TABLE: &str = "birdo_dns_hold_exempt";

/// MR-2255: marker anchor of the switch hold's IPv4 half ([`ipv4_hold_rules`]),
/// in the leak block right after the DNS hold's rules, so the read-back can
/// tell the full hold from the DNS-only one it falls back to.
pub(crate) const IPV4_HOLD_ANCHOR: &str = "com.birdo.vpn.ipv4hold";

/// The pf table of the name servers a session may ask beside its tunnel
/// ([`names_rules`]).
pub(crate) const NAMES_TABLE: &str = "birdo_names";

/// The IPv4 ranges of a home or office network, as Local Network Sharing means
/// them.
const LAN_RANGES: &str = "{ 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 }";

/// The pf table the control-plane permit is scoped to.
pub(crate) const CONTROL_PLANE_TABLE: &str = "birdo_control";

/// HTTPS: the API, the web origin's client config and DoH. Nothing else of the
/// app's own needs a way out while the block is up — the relay has its own
/// permit (the Windows and Linux twins scope it the same way).
const CONTROL_PLANE_PORT: u16 = 443;

/// The inputs the block-all ruleset is built from — all of them read at load
/// time, so every (re-)load carries the current relay, interface and addresses.
pub(crate) struct BlockAll<'a> {
    /// The relay the tunnel dials (VPN_SERVER_IP). `None` permits no relay.
    pub relay: Option<Ipv4Addr>,
    /// The utun the live tunnel runs on. `None` while no tunnel exists — a
    /// reconnect gap, or a reapply that arms the block before the new tunnel
    /// is built — and then no utun is permitted at all.
    pub tunnel_interface: Option<&'a str>,
    /// Where the control-plane permit may go: [`control_plane_addresses`].
    pub control_plane: &'a [Ipv4Addr],
    /// The effective uid the app runs as (always 0 on macOS: see below).
    pub euid: u32,
    /// Local Network Sharing.
    pub lan_sharing: bool,
    /// The user's own name servers in the home network. Read only with
    /// `lan_sharing`.
    pub lan_name_servers: &'a [Ipv4Addr],
}

/// `utun` followed by a unit number, as `create_utun_device` names it
/// (`utun{unit}` for unit 0..256). Anything else is refused before it can be
/// written into a ruleset that pf parses.
pub(crate) fn is_utun_name(name: &str) -> bool {
    name.strip_prefix("utun").is_some_and(|unit| {
        (1..=3).contains(&unit.len()) && unit.bytes().all(|b| b.is_ascii_digit())
    })
}

/// The kill switch's block-all, as the text `pfctl -f -` loads as pf's MAIN
/// ruleset (a named anchor is inert on stock macOS: see `pf_activate_blocking`).
pub(crate) fn block_all_ruleset(b: &BlockAll<'_>) -> String {
    let mut r = String::from(
        "# Birdo VPN Kill Switch (main ruleset - pf evaluates this directly)\n\
         set block-policy drop\n",
    );

    // CONTROL PLANE (P1-ks-macos-root-443-permit): the addresses the app's own
    // HTTPS may reach while the block is up.
    if !b.control_plane.is_empty() {
        let addrs: Vec<String> = b.control_plane.iter().map(Ipv4Addr::to_string).collect();
        r.push_str(&format!(
            "table <{CONTROL_PLANE_TABLE}> const {{ {} }}\n",
            addrs.join(", ")
        ));
    }

    // `no state`, here and for the tunnel and the relay's TCP below, because
    // connections are open already when the block goes up. To a `pass` that
    // keeps state pf adds `flags S/SA`: of TCP it then matches only the packet
    // that opens a connection, and the rest of an open one fell to `block drop
    // all`. That was every connection between two programs on this Mac, at each
    // connect, and Stealth's own to the relay: the app said Connected and
    // nothing loaded until it had dialled again. Not `flags any` instead: a
    // state made in the middle of a connection does not know its window scaling.
    r.push_str(&format!(
        "anchor \"{MARKER_ANCHOR}\"\n\
         anchor \"{BLOCK_ANCHOR}\"\n\
         block drop all\n\
         pass quick on lo0 all no state\n"
    ));

    // TUNNEL PERMIT (MR-1125): exactly the interface the tunnel is using.
    //
    // This was a fixed `utun0`..`utun15` list, because the live name was not
    // known when reapply_vpn_settings armed the block. Both directions of that
    // were wrong: create_utun_device() takes the FIRST FREE unit of 0..256, so
    // on a Mac where other software already holds 16 utuns our tunnel landed on
    // utun16+ and `block drop all` ate all of its traffic; and every other
    // utun0-15 — another VPN's, iCloud Private Relay's — passed straight
    // through the block. The tunnel now records its interface when it creates
    // it (`killswitch::tunnel_interface_up`), which re-loads an engaged block,
    // so the not-yet-built case is simply "no tunnel permit yet".
    match b.tunnel_interface {
        Some(name) if is_utun_name(name) => {
            r.push_str(&format!("pass quick on {name} all no state\n"));
        }
        Some(_) => {
            // The kernel named it; this cannot happen. Refuse rather than write
            // an arbitrary string into a ruleset — the tunnel stays blocked.
            tracing::error!(
                "Kill switch: refusing a malformed tunnel interface name; no tunnel permit"
            );
        }
        None => {}
    }

    // DHCP: both directions are stated explicitly because these rules are
    // `no state` — pf will not infer the reply from the request, so each
    // direction has to match on its own.
    //     request: client :68 -> server :67
    //     reply:   server :67 -> client :68
    // The inbound rule used to read `from any port 68`, which is the CLIENT's
    // port. A DHCP reply arrives FROM :67, so that rule matched nothing and
    // every reply fell through to `block drop all` while the kill switch was
    // armed. The lease could then never be renewed, so a long VPN session ended
    // with the LAN connection dying underneath it — and, because the tunnel
    // itself kept working until the lease actually lapsed, the cause looked
    // nothing like the kill switch.
    //
    // `inet` (MR-2087): with no address family these matched IPv6 too, so
    // udp from port 68 to port 67 of ANY IPv6 host got through a block-all
    // that drops every other IPv6 packet (DHCPv6 is 546/547; nothing needs
    // these ports over IPv6). The destination stays `any`, the narrowest that
    // still renews: a renewal is unicast to the server that granted the lease
    // (RFC 2131 §4.4.5), which pf cannot name and which need not be on the
    // LAN — an ISP's, behind a bridged modem. The Linux twin scopes it the
    // same way (`iptables_policy`).
    r.push_str(
        "pass out quick inet proto udp from any port 68 to any port 67 no state\n\
         pass in quick inet proto udp from any port 67 to any port 68 no state\n",
    );

    // LAN permit: honour Local Network Sharing while the block is engaged, so a
    // dropped tunnel does not also take out the printer and the NAS. Includes
    // 169.254/16 for mDNS/Bonjour, which is what actually makes AirPlay and
    // printer discovery work.
    //
    // Not for website names: those go through the tunnel, so the router is not
    // asked, only a name server the user has entered. mDNS, LLMNR and
    // NetBIOS have ports of their own and are let through. `return`, so that
    // whoever asks the router knows at once. The addresses are the LAN's only:
    // a relay on port 53 keeps its permit below.
    if b.lan_sharing {
        let ports = DNS_HOLD_PORTS.join(" ");
        if !b.lan_name_servers.is_empty() {
            let own: Vec<String> = b.lan_name_servers.iter().map(Ipv4Addr::to_string).collect();
            r.push_str(&format!(
                "pass out quick inet proto {{ udp tcp }} to {{ {} }} port {{ {ports} }} no state\n",
                own.join(", ")
            ));
        }
        r.push_str(&format!(
            "block return out quick inet proto {{ udp tcp }} to {LAN_RANGES} port {{ {ports} }}\n\
             pass quick to {LAN_RANGES} no state\n"
        ));
    }

    // SELF-PERMIT: let OUR OWN process reach the control plane.
    //
    // Without it the kill switch makes reconnection impossible: auto_reconnect
    // engages the block and then asks https://api.birdo.app for a fresh config —
    // a different host from the permitted relay, over the physical NIC — and
    // port-53 DNS is blocked too. pf has no application condition (Windows
    // scopes this permit to the executable's ALE app id), so the rule matches
    // the euid we run as. But the app runs as ROOT on macOS — arm() refuses
    // otherwise — so this used to read `to any port 443 user 0`: every
    // root-owned process on the machine (system daemons, anything run under
    // sudo, a privileged helper) could open HTTPS to ANY host over the
    // physical NIC, from the real address, during exactly the window the kill
    // switch exists to seal (P1-ks-macos-root-443-permit).
    //
    // The destination is now the table above: the DoH provider the app dials
    // by address, and every address a DoH answer gave our own hosts. That is
    // narrower than `any`, but it is NOT narrow, and must not be described as
    // if it were (P3-2): these are SHARED Cloudflare edge addresses — 1.1.1.1
    // and its siblings, and the anycast front of api.birdo.app — and an edge
    // serves every Cloudflare-hosted site by SNI. So a root process can most
    // likely still reach other Cloudflare-hosted HTTPS sites on tcp/443
    // through the block, from the real address. Only per-process scoping
    // closes that, and pf has none. Without a single address there is no
    // permit at all, and the re-dial fails closed. `keep state` so replies
    // come back.
    if !b.control_plane.is_empty() {
        r.push_str(&format!(
            "pass out quick inet proto tcp to <{CONTROL_PLANE_TABLE}> port {CONTROL_PLANE_PORT} user {} keep state\n",
            b.euid
        ));
    }

    // RELAY PERMIT — must also permit the INBOUND reply, by a rule of its own.
    //
    // This was one `... to <ip> no state` rule, and the ruleset has no other
    // `pass in` rule for the relay, so the relay's reply packets matched only
    // the non-quick `block drop all` (pf is last-match) and were silently
    // dropped. The WireGuard handshake is a REQUEST/RESPONSE exchange, so with
    // the block engaged no tunnel could EVER be established — the kill switch
    // became a permanent "cannot connect" rather than a fail-closed gap. All
    // are scoped to the one relay IP. Both transports, so a stealth/TCP
    // fallback can reconnect too: UDP keeps state, which has no opening packet
    // to wait for; TCP does not (see the loopback permit above).
    if let Some(ip) = b.relay {
        r.push_str(&format!(
            "pass out quick inet proto udp to {ip} keep state\n\
             pass in quick inet proto udp from {ip} keep state\n\
             pass out quick inet proto tcp to {ip} no state\n\
             pass in quick inet proto tcp from {ip} no state\n"
        ));
    }

    r
}

/// The addresses the control-plane permit names, with the generation that
/// covers them (N5): `api::doh_resolver::control_plane`, the set the Linux
/// kill switch's self-permits name too.
///
/// Read whenever the ruleset is (re-)loaded, and a held block is re-loaded
/// the moment a DoH answer brings an address it does not hold yet
/// (`killswitch::control_plane_learned`), before that address is dialled.
pub(crate) fn control_plane() -> (Vec<Ipv4Addr>, u64) {
    crate::api::doh_resolver::control_plane()
}

/// The IPv6 leak block (F-001), as the bytes we ship: `resources/pf/` rather
/// than this file, so CI can parse-check them with `pfctl -n -f` on a real
/// macOS runner. The preferred ruleset re-declares the stock `/etc/pf.conf`
/// anchors so Apple's own pf rules keep working for the session; the minimal
/// one is for hosts where `/etc/pf.anchors/com.apple` is missing or
/// unreadable (its `load anchor` line would fail the whole load).
pub(crate) const IPV6_RULESET_FULL: &str = include_str!("../../resources/pf/ipv6-block.conf");
pub(crate) const IPV6_RULESET_MINIMAL: &str =
    include_str!("../../resources/pf/ipv6-block-minimal.conf");

/// MR-2135: the DNS a server switch holds with the kill switch off, from
/// before the outgoing tunnel's stop() (which puts the original resolvers
/// back) until the incoming tunnel's build is over (its start() has set its
/// own). Plain DNS, DNS-over-TLS and DNS-over-QUIC to anything but
/// `exempt`'s addresses, both families, and the LAN name ports unless Local
/// Network Sharing is on (`vpn::dns_hold`).
///
/// `drop`, not `return`, as Windows' WFP block and the Linux hold: a
/// resolver waits and retries rather than failing at once, and its retry
/// lands after the hold. `out` only: nothing inbound changes. lo0 is `set
/// skip`, so a local stub still answers; its own upstream query is held.
///
/// The incoming tunnel's utun is NOT exempt: its name is not known when the
/// hold goes up, and its start() sends no DNS before it returns (the
/// endpoint resolves over DoH, on 443). So its resolvers are reached once
/// the hold is lifted, right after the build.
///
/// While these rules are in, the leak block is no longer IPv6-only: plain
/// DNS over IPv4 is dropped too. That is the point, and it lasts only for
/// the switch.
///
/// MR-2255: with `exempt.ipv4` set, the rest of IPv4 too
/// ([`ipv4_hold_rules`]), right after the DNS rules.
pub(crate) fn dns_hold_rules(exempt: &DnsHoldExempt) -> String {
    let mut r = format!("anchor \"{DNS_HOLD_ANCHOR}\"\n");
    let addresses: Vec<String> = exempt.addresses().map(IpAddr::to_string).collect();
    let to = if addresses.is_empty() {
        "any".to_string()
    } else {
        r.push_str(&format!(
            "table <{DNS_HOLD_TABLE}> const {{ {} }}\n",
            addresses.join(", ")
        ));
        format!("! <{DNS_HOLD_TABLE}>")
    };
    r.push_str(&format!(
        "block drop out quick proto {{ udp tcp }} to {to} port {{ {} }}\n",
        exempt.held_ports().join(" ")
    ));
    if let Some(hold) = &exempt.ipv4 {
        r.push_str(&ipv4_hold_rules(hold, exempt.local_network_sharing));
    }
    r
}

/// MR-2255: the rest of IPv4, held across a server switch with the kill
/// switch off. The outgoing tunnel's stop() destroys its utun and the /1
/// routes into it go with the device, so until the incoming start() routed
/// its own, every new IPv4 flow went out of the physical interface from the
/// real address. Windows keeps its /1 routes into the adapter through the
/// gap; here the gap is held in pf instead.
///
/// What it lets out is what the kill switch's block-all
/// ([`block_all_ruleset`]) lets out, for the incoming session, `out` only
/// (nothing inbound changes): DHCP, the LAN ranges with Local Network
/// Sharing, root's tcp/443 to the control plane (the same `<birdo_control>`
/// table name, never loaded alongside the block-all, which owns the main
/// ruleset when it is up) and the incoming relay. lo0 is `set skip`.
///
/// No utun is let through, as the DNS hold lets none through: the incoming
/// one's name is not known when the hold goes up, and its start() sends
/// nothing through it before it returns (the WireGuard handshake goes to the
/// relay, over the physical interface). Traffic routed into it before the
/// release waits for the release, right after the build.
///
/// `drop`, as the DNS hold: a sender retries rather than failing at once.
pub(crate) fn ipv4_hold_rules(hold: &Ipv4Hold, lan_sharing: bool) -> String {
    let mut r = format!("anchor \"{IPV4_HOLD_ANCHOR}\"\n");
    if !hold.control_plane.is_empty() {
        let addrs: Vec<String> = hold.control_plane.iter().map(Ipv4Addr::to_string).collect();
        r.push_str(&format!(
            "table <{CONTROL_PLANE_TABLE}> const {{ {} }}\n",
            addrs.join(", ")
        ));
    }
    // Each permit is the block-all's own, out only (see there for why each
    // is shaped as it is).
    r.push_str("pass out quick inet proto udp from any port 68 to any port 67 no state\n");
    if lan_sharing {
        r.push_str(
            "pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } no state\n",
        );
    }
    if !hold.control_plane.is_empty() {
        r.push_str(&format!(
            "pass out quick inet proto tcp to <{CONTROL_PLANE_TABLE}> port {CONTROL_PLANE_PORT} user {} keep state\n",
            hold.euid
        ));
    }
    // TCP to the relay without state matters here too: when the block-all is
    // lifted during a switch, the hold takes its place while the incoming
    // session's Stealth connection is open.
    if let Some(ip) = hold.relay {
        r.push_str(&format!(
            "pass out quick inet proto udp to {ip} keep state\n\
             pass out quick inet proto tcp to {ip} no state\n"
        ));
    }
    r.push_str("block drop out quick inet all\n");
    r
}

/// MR-2255: whether `live_rules` carries the IPv4 hold's marker anchor.
pub(crate) fn ipv4_hold_loaded(live_rules: &str) -> bool {
    let line = format!("anchor \"{IPV4_HOLD_ANCHOR}\"");
    live_rules
        .lines()
        .any(|l| l.trim_start().starts_with(&line))
}

/// Which name servers a session may ask beside its tunnel. Everyone else is
/// asked through the tunnel or not at all, whichever program is asking.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SessionNames {
    /// The relay: it may listen on a name port, and the tunnel's own packets to
    /// it go outside. `None` for a hostname endpoint, as in the DNS hold.
    pub relay: Option<IpAddr>,
    /// The name servers in the home network that the user has entered; the
    /// router's, which nobody has entered, is not among them. Kill switch off,
    /// they answer with or without Local Network Sharing: only the block-all
    /// asks for it, as for the rest of the home network.
    pub lan: Vec<Ipv4Addr>,
    /// The session's name servers on the internet. The routes take them into
    /// the tunnel. They are let through here for the time after a killed run:
    /// the system still asks them then, and pf keeps our rules until the next
    /// start, so with the kill switch off the Mac would find no website.
    /// One limit is left: a network that the Mac joins after the kill over an
    /// adapter the session never set asks its own router. The line stops that
    /// until the next start as root, or until the Mac is restarted.
    pub session: Vec<IpAddr>,
}

impl SessionNames {
    /// For a session of `config`. A name server of the VPN's own on a private
    /// address is in neither list: it is inside the tunnel only.
    pub(crate) fn of(config: &VpnConfig) -> Self {
        let own: &[String] = if config.custom_dns { &config.dns } else { &[] };
        let beside = dns_hold_exempt(&config.endpoint, own, true);
        Self {
            relay: beside.relay,
            lan: beside
                .lan_resolvers
                .iter()
                .filter_map(|ip| match ip {
                    IpAddr::V4(v4) => Some(*v4),
                    IpAddr::V6(_) => None,
                })
                .collect(),
            session: config
                .dns
                .iter()
                .filter_map(|d| d.parse::<IpAddr>().ok())
                .filter(|ip| !is_lan_address(ip))
                .collect(),
        }
    }

    /// Every address above, each once.
    fn addresses(&self) -> Vec<IpAddr> {
        let lan = self.lan.iter().map(|ip| IpAddr::V4(*ip));
        let mut all: Vec<IpAddr> = Vec::new();
        for ip in self
            .relay
            .into_iter()
            .chain(lan)
            .chain(self.session.iter().copied())
        {
            if !all.contains(&ip) {
                all.push(ip);
            }
        }
        all
    }
}

/// Website names only through the tunnel on `tunnel`, with the kill switch off:
/// one line that goes into the leak block ahead of every filter anchor
/// ([`with_dns_hold`]). The routes alone do not do it: the home network is
/// reached beside the tunnel, and with it the router, which answers names too.
///
/// It names our own interface and stops the ports on every other one, so it
/// holds for a second VPN's adapter and for a network that is joined later.
/// `return`, as the leak block itself: whoever asked knows at once and can ask
/// the next name server. The LAN name ports of the DNS hold (137, 5353, 5355)
/// are not in it: they find printers and speakers, not websites.
pub(crate) fn names_rules(tunnel: &str, names: &SessionNames) -> String {
    let addresses: Vec<String> = names.addresses().iter().map(IpAddr::to_string).collect();
    let (table, to) = if addresses.is_empty() {
        (String::new(), "any".to_string())
    } else {
        (
            format!(
                "table <{NAMES_TABLE}> const {{ {} }}\n",
                addresses.join(", ")
            ),
            format!("! <{NAMES_TABLE}>"),
        )
    };
    format!(
        "{table}{NAMES_RULE}{tunnel} proto {{ udp tcp }} to {to} port {{ {} }}\n",
        DNS_HOLD_PORTS.join(" ")
    )
}

/// How the line of [`names_rules`] starts, in our text and in pf's printout.
const NAMES_RULE: &str = "block return out quick on ! ";

/// The interface `text` leaves the names to ([`names_rules`]): our ruleset text
/// and pf's printout of it alike.
pub(crate) fn names_tunnel(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix(NAMES_RULE))
        .filter_map(|rest| rest.split_whitespace().next())
        .find(|name| is_utun_name(name))
        .map(str::to_string)
}

/// `baseline` (one of the IPv6 leak block rulesets) with `hold`
/// ([`dns_hold_rules`], [`names_rules`]) put in ahead of its first filter anchor.
///
/// AHEAD of every anchor, so nothing evaluated in one can pass a held query
/// first: `com.apple/*` in the full ruleset, whose sub-anchors other parts of
/// macOS fill at run time (AirDrop, the application firewall), and our own
/// `com.birdo.vpn`, which is empty in every state (a marker, see
/// [`MARKER_ANCHOR`]). And ahead of the file's `pass quick inet6 from
/// fe80::/10 to fe80::/10`, so a link-local resolver (an IPv6 router's) is
/// held too. AFTER the scrub, nat, rdr and dummynet anchors, which pf
/// requires before any filter rule. Line endings come out as `\n`.
pub(crate) fn with_dns_hold(baseline: &str, hold: &str) -> String {
    let mut out = String::with_capacity(baseline.len() + hold.len());
    let mut inserted = false;
    for line in baseline.lines() {
        if !inserted && line.trim_start().starts_with("anchor \"") {
            out.push_str(hold);
            inserted = true;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !inserted {
        out.push_str(hold);
    }
    out
}

/// Whether `pfctl -s info` reports pf running.
pub(crate) fn parse_enabled(info: &str) -> bool {
    info.contains("Status: Enabled")
}

/// Whether `live_rules` — `pfctl -s rules` — shows the block-all as pf's main
/// ruleset. pf prints an anchor rule as `anchor "<name>" all`.
pub(crate) fn block_all_loaded(live_rules: &str) -> bool {
    let line = format!("anchor \"{BLOCK_ANCHOR}\"");
    live_rules
        .lines()
        .any(|l| l.trim_start().starts_with(&line))
}

/// Whether `live_rules` carries OUR marker anchor (`anchor "com.birdo.vpn"`),
/// as both the block-all and the IPv6 leak block do. Exact: the block-all's
/// own `com.birdo.vpn.blockall` anchor does not count.
pub(crate) fn marker_loaded(live_rules: &str) -> bool {
    let line = format!("anchor \"{MARKER_ANCHOR}\"");
    live_rules
        .lines()
        .any(|l| l.trim_start().starts_with(&line))
}

/// MR-2135: whether `live_rules` carries the DNS hold's marker anchor.
pub(crate) fn dns_hold_loaded(live_rules: &str) -> bool {
    let line = format!("anchor \"{DNS_HOLD_ANCHOR}\"");
    live_rules
        .lines()
        .any(|l| l.trim_start().starts_with(&line))
}

/// The pfctl operations the kill switch sequences: `pfctl` itself on macOS
/// (`killswitch::Pfctl`), a scripted fake in the tests below. A READ that
/// fails is an `Err`, never an empty answer: an unreadable pf is not a pf
/// with nothing loaded (P2-2).
///
/// There is deliberately no `pfctl -e` / `pfctl -d` here (P2-3). macOS pf is
/// reference-counted: `pfctl -E` takes a reference (enabling pf if it was
/// off) and returns a token, and `pfctl -X <token>` drops exactly that
/// reference — pf stops only when none is left. `-d` stops pf for EVERYONE
/// and invalidates every token, so ours used to kill another tool's
/// firewall; and a third party's `-X` could stop the pf our block relied on
/// whenever ours was the anonymous `-e`.
pub(crate) trait Pf {
    /// Whether this process runs as root. macOS refuses everyone else every
    /// use of pf, reading it included (`pfctl: /dev/pf: Permission denied`,
    /// measured).
    fn is_root(&self) -> bool;
    /// `pfctl -s info`.
    fn info(&self) -> Result<String, String>;
    /// `pfctl -s rules`: pf's live main ruleset, as pf prints it.
    fn rules(&self) -> Result<String, String>;
    /// `pfctl -s nat`: that ruleset's translation rules, which `rules` leaves
    /// out and a load replaces all the same.
    fn nat(&self) -> Result<String, String>;
    /// `pfctl -f -`: `rules` becomes pf's main ruleset. All or nothing — a
    /// failed load leaves whatever was loaded before in force.
    fn load(&self, rules: &str) -> Result<(), String>;
    /// `pfctl -f /etc/pf.conf`: the system's own ruleset back.
    fn load_default(&self) -> Result<(), String>;
    /// `pfctl -F rules`: flush the main ruleset's filter rules.
    fn flush_rules(&self) -> Result<(), String>;
    /// `pfctl -E`: take a reference on pf, enabling it if it was off. The
    /// pid of that pfctl, and the token if it printed one.
    fn take_ref(&self) -> Result<Taken, String>;
    /// `pfctl -s References`: the live references, as pf lists them.
    fn references(&self) -> Result<String, String>;
    /// `pfctl -X <token>`: drop exactly that reference.
    fn release_ref(&self, token: u64) -> Result<(), String>;
    /// Persist the reference we hold (`None`: none) where a crash cannot lose
    /// it (N3): XNU frees a token only on `-X` or `-d`, never on exit.
    fn record_reference(&self, held: Option<PfRef>);
    /// Persist that a session's block goes up (`true`), or that it is about to
    /// be lifted, for the start after a run that did not end normally
    /// (MR-3329, `block_record`).
    fn record_block(&self, up: bool);
}

/// MR-3329: how the last run ended that had the block up, as its record says
/// (`block_record`). A run that lifted its block has no record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LastEnd {
    /// It never got to say: killed, or a fault. Its block is still loaded.
    Killed,
    /// It panicked, and its panic hook restored `/etc/pf.conf`.
    Crashed,
}

/// MR-3329: whose main ruleset pf has when a start asks, before that start puts
/// a block over it ([`PfState::live`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Live {
    /// Our block-all, and pf is running it.
    OurBlock,
    /// Nothing that anyone would miss: the system's own anchors, no rules at
    /// all, or a remainder of ours.
    NobodysRules,
    /// Rules of the user or of another tool, or pf could not be read.
    SomeonesRules,
}

/// MR-3329: whether this start puts the block of the last run back, or cleans
/// up after it.
///
/// `live`: whose rules pf has right now. Someone else's stay, however the last
/// run ended: a block takes the place of pf's whole main ruleset and lifting it
/// loads `/etc/pf.conf`, so the rules of another VPN or firewall would be gone
/// for good. For a run that was killed, our own block still being there is also
/// what tells it from a user who has freed the machine since, with the
/// `pfctl -f /etc/pf.conf` our own documentation gives: that choice stands.
/// After a crash the panic hook is what lifted the block (or failed to), so its
/// absence says nothing about the user there.
///
/// `switch_on`: the saved kill switch preference. OFF is newer than the
/// record: nobody wants that block any more.
pub(crate) fn holds_over(ended: Option<LastEnd>, live: Live, switch_on: bool) -> bool {
    switch_on
        && match ended {
            Some(LastEnd::Crashed) => live != Live::SomeonesRules,
            Some(LastEnd::Killed) => live == Live::OurBlock,
            None => false,
        }
}

/// Whether `listing` (`pfctl -s rules` or `-s nat`) has nothing but the anchors
/// macOS declares for itself: `com.apple/*` in its `/etc/pf.conf`, and those of
/// its own services. An empty one has nothing to lose either.
///
/// Rules a user has written into `/etc/pf.conf` count as someone's: from the
/// listing they cannot be told from another tool's.
fn only_the_systems(listing: &str) -> bool {
    listing.lines().all(|line| {
        line.trim().is_empty()
            || line
                .split_once("anchor \"com.apple")
                .is_some_and(|(_, rest)| rest.starts_with(['/', '.', '"']))
    })
}

/// One reference on pf: its token and the pid of the `pfctl -E` that took it
/// — the two columns `pfctl -s References` lists it by (measured on the macOS
/// runner: `PID  Process Name  TOKEN  TIMESTAMP`, where TIMESTAMP is an age
/// and so not an identity). The pid is what makes it OURS: XNU token values
/// can recur after a `pfctl -d`, and `-X` of a value someone else now holds
/// would drop THEIR reference (N4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PfRef {
    pub token: u64,
    pub pid: u32,
}

/// What one `pfctl -E` returned: its pid, and its token if it printed one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Taken {
    pub token: Option<u64>,
    pub pid: u32,
}

/// The references `pfctl -s References` lists. A row is
/// `<pid>  <process name…>  <token>  <d> days <hh:mm:ss>`; the header, the
/// `TOKENS:` line and "No pf starter references held" are not rows.
pub(crate) fn parse_references(listing: &str) -> Vec<PfRef> {
    listing
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let n = f.len();
            if n < 6 || f[n - 2] != "days" {
                return None;
            }
            Some(PfRef {
                pid: f[0].parse().ok()?,
                token: f[n - 4].parse().ok()?,
            })
        })
        .collect()
}

/// Whether a failed `pfctl -X` means the token is DEAD — `pf: token invalid`,
/// or `pf not enabled` after a `pfctl -d` killed every token (both measured)
/// — rather than that the release must be retried.
pub(crate) fn is_dead_token_error(error: &str) -> bool {
    error.contains("token invalid") || error.contains("pf not enabled")
}

/// How [`PfState::disengage`]'s error starts in a run without root that holds
/// nothing of ours: "unknown", not "still blocking" (MR-3239).
pub(crate) const PF_UNCHECKED: &str = "pf could not be checked";

/// The reference journal's one line (N3).
pub(crate) fn encode_reference(held: PfRef) -> String {
    format!("token={} pid={}\n", held.token, held.pid)
}

/// [`encode_reference`]'s inverse; `None` for anything else.
pub(crate) fn decode_reference(text: &str) -> Option<PfRef> {
    let mut token = None;
    let mut pid = None;
    for field in text.split_whitespace() {
        match field.split_once('=')? {
            ("token", v) => token = Some(v.parse().ok()?),
            ("pid", v) => pid = Some(v.parse().ok()?),
            _ => return None,
        }
    }
    Some(PfRef {
        token: token?,
        pid: pid?,
    })
}

/// The token in `pfctl -E`'s output (`Token : 12345`), on whichever stream
/// it was printed.
pub(crate) fn parse_token(output: &str) -> Option<u64> {
    output.lines().find_map(|l| {
        let (key, value) = l.split_once(':')?;
        (key.trim() == "Token")
            .then(|| value.trim().parse().ok())
            .flatten()
    })
}

/// What pf reports — read back, never inferred from having asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Observed {
    pub enabled: bool,
    pub block_all_loaded: bool,
    /// The live ruleset has IPv6 rules (the leak block always does).
    pub has_inet6: bool,
    /// Our marker anchor is loaded (the block-all or the IPv6 leak block).
    pub marker_loaded: bool,
    /// The utun interfaces the live ruleset permits (MR-1125, P2-1).
    pub tunnel_permits: Vec<String>,
    /// MR-2135: the DNS hold is in the live ruleset.
    pub dns_hold_loaded: bool,
    /// MR-2255: and its IPv4 half.
    pub ipv4_hold_loaded: bool,
    /// The interface the live leak block leaves the names to.
    pub names_tunnel: Option<String>,
}

impl Observed {
    /// Both reads, or why pf could not be read.
    pub(crate) fn read(pf: &impl Pf) -> Result<Self, String> {
        let info = pf.info()?;
        let rules = pf.rules()?;
        Ok(Self {
            enabled: parse_enabled(&info),
            block_all_loaded: block_all_loaded(&rules),
            has_inet6: rules.contains("inet6"),
            marker_loaded: marker_loaded(&rules),
            tunnel_permits: tunnel_permits(&rules),
            dns_hold_loaded: dns_hold_loaded(&rules),
            ipv4_hold_loaded: ipv4_hold_loaded(&rules),
            names_tunnel: names_tunnel(&rules),
        })
    }

    /// Traffic is blocked only while pf is running AND the block-all is its
    /// main ruleset. A loaded ruleset in a disabled pf is inert.
    pub(crate) fn enforcing(&self) -> bool {
        self.enabled && self.block_all_loaded
    }

    /// The main ruleset is one of ours, enforced or not.
    pub(crate) fn ours(&self) -> bool {
        self.marker_loaded || self.block_all_loaded
    }
}

/// ` (<why>)` for an error worth carrying into another message.
fn because(r: &Result<(), String>) -> String {
    match r {
        Ok(()) => String::new(),
        Err(e) => format!(" ({e})"),
    }
}

/// The block-all's inputs that live outside `PfState`, read under the same
/// lock as the state (P3-3): the relay, the control-plane addresses, our
/// euid, Local Network Sharing.
#[derive(Debug, Clone)]
pub(crate) struct Inputs {
    pub relay: Option<Ipv4Addr>,
    pub control_plane: Vec<Ipv4Addr>,
    /// The control-plane generation `control_plane` covers (N5).
    pub control_plane_gen: u64,
    pub euid: u32,
    pub lan_sharing: bool,
}

/// The pace at which the watchdog asks pf again for a block-all that is wanted
/// and did not load.
///
/// On the next pass, then 1, 2 and at most [`MAX_APART`](Self::MAX_APART)
/// passes apart, as `iptables_watchdog::FirstArm` does it on Linux: a pf that
/// takes no ruleset at all is not asked every 30 s for the whole session, and
/// one that recovers has the block within two minutes. The loads of one streak
/// are counted, so only the one that opens it is reported as an error. The line
/// of [`names_rules`], if pf refuses it, is asked for again at the same pace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Again {
    /// Loads of the watchdog's that failed in a row.
    pub failed: u32,
    /// Passes still to sit out before the next one.
    wait: u32,
}

impl Again {
    /// The most passes between two loads.
    pub(crate) const MAX_APART: u32 = 4;

    const fn new() -> Self {
        Self { failed: 0, wait: 0 }
    }

    /// One pass: whether the block is asked for on it.
    fn due(&mut self) -> bool {
        let due = self.wait == 0;
        self.wait = self.wait.saturating_sub(1);
        due
    }

    /// The load failed: 1, 2, 4, 4, ... passes on to the next one.
    fn one_more_failed(&mut self) {
        let apart = (1u32 << self.failed.min(31)).min(Self::MAX_APART);
        self.failed = self.failed.saturating_add(1);
        self.wait = apart - 1;
    }
}

/// What the macOS kill switch knows about pf, and the only code that changes
/// it. `killswitch.rs` keeps one of these behind a single async lock and
/// mirrors `enforcing` / `loaded` into atomics for the lock-free status probe.
#[derive(Debug)]
pub(crate) struct PfState {
    /// Our block-all is, or may be, pf's main ruleset — so a lift is owed.
    /// Follows pf's read-back, and stays set whenever pf cannot be read.
    pub loaded: bool,
    /// ...and pf is enforcing it. What the status reports as "blocking".
    pub enforcing: bool,
    /// F-001: a tunnel session wants the IPv6 leak block as the baseline a
    /// lift falls back to, instead of bare `/etc/pf.conf`.
    pub ipv6_baseline: bool,
    /// Our reference on pf (`pfctl -E`), held while any ruleset of ours is
    /// loaded and released with `pfctl -X` of exactly this token (P2-3) —
    /// only after `pfctl -s References` confirms it is still ours (N4).
    pub token: Option<PfRef>,
    /// MR-1125: the utun the live tunnel runs on — the ONLY interface the
    /// block-all permits. Recorded the moment the device is created.
    pub tunnel: Option<String>,
    /// Which name servers the session on that tunnel may ask beside it. Set
    /// together with `tunnel`; the leak block says so while a tunnel is up.
    pub names: Option<SessionNames>,
    /// The loads of the leak block that left this tunnel's names out, and when
    /// the watchdog asks for them again.
    names_again: Again,
    /// N1: the block is WANTED — set by an activation, cleared by every lift
    /// request. `KILLSWITCH_ENABLED` cannot stand in for it: the give-up
    /// lifts the block but leaves the intent set (F3), so a give-up lift that
    /// failed looked wanted, was never retried, and a user's own `pfctl -f`
    /// to get the network back was undone by the watchdog.
    pub wanted: bool,
    /// When a block that is wanted and not loaded is asked for again
    /// ([`watchdog`](Self::watchdog)).
    pub again: Again,
    /// N8: a ruleset of ours left by a previous run that the startup
    /// cleanup could not remove — retried by the watchdog until it goes.
    pub stale: bool,
    /// N5: the control-plane generation the LOADED block-all's table covers.
    pub table_gen: u64,
    /// MR-2135: the DNS a server switch holds ([`dns_hold_rules`]): carried
    /// by the IPv6 leak block, so every load of it renders the hold while
    /// this is set (a kill-switch lift, the watchdog's re-assert, the
    /// incoming start()'s), and none does once it is cleared. The block-all,
    /// while it owns the ruleset, drops DNS anyway.
    pub dns_hold: Option<DnsHoldExempt>,
    /// The generation of the hold `dns_hold` belongs to, so a late release
    /// of an older hold cannot lift a newer one.
    pub dns_hold_gen: u64,
    /// MR-3329: the block in force is the one this start put back after a run
    /// that did not end normally ([`hold_over`](Self::hold_over)), and no
    /// connection has taken it over yet. The user is asked while this is set.
    pub held_over: bool,
}

impl PfState {
    pub(crate) const fn new() -> Self {
        Self {
            loaded: false,
            enforcing: false,
            ipv6_baseline: false,
            token: None,
            tunnel: None,
            names: None,
            names_again: Again::new(),
            wanted: false,
            again: Again::new(),
            stale: false,
            table_gen: 0,
            dns_hold: None,
            dns_hold_gen: 0,
            held_over: false,
        }
    }

    /// Whether a connection to control-plane addresses of `generation` gets
    /// through: no block-all loaded, or one whose table covers it (N5).
    pub(crate) fn permits(&self, generation: u64) -> bool {
        !self.loaded || self.table_gen >= generation
    }

    /// The block-all for `inputs` and the recorded tunnel.
    pub(crate) fn block_all(&self, inputs: &Inputs) -> String {
        block_all_ruleset(&BlockAll {
            relay: inputs.relay,
            tunnel_interface: self.tunnel.as_deref(),
            control_plane: &inputs.control_plane,
            euid: inputs.euid,
            lan_sharing: inputs.lan_sharing,
            lan_name_servers: self.names.as_ref().map_or(&[][..], |n| n.lan.as_slice()),
        })
    }

    /// The interface the names belong to: the live tunnel's, once its session's
    /// name servers are known.
    fn names_owner(&self) -> Option<(&str, &SessionNames)> {
        let tunnel = self.tunnel.as_deref().filter(|t| is_utun_name(t))?;
        Some((tunnel, self.names.as_ref()?))
    }

    /// Whether `seen` leaves the names to the live tunnel's interface, and to
    /// no other.
    fn names_in(&self, seen: &Observed) -> bool {
        seen.names_tunnel.as_deref() == self.names_owner().map(|(tunnel, _)| tunnel)
    }

    /// Whether pf's answer is the block we want: running, the block-all
    /// loaded, and — P2-1 — permitting the tunnel's own utun. The anchor
    /// alone cannot prove that: a re-load that never took leaves an older
    /// block-all, anchor and all, that drops every packet of the new tunnel.
    /// With no tunnel recorded it permits none, for the same reason: the older
    /// one still names the interface of the tunnel that went away.
    fn check(&self, seen: &Observed) -> Result<(), String> {
        if !seen.enabled {
            return Err(
                "pf is not enabled, so the loaded block-all ruleset is not enforced".to_string(),
            );
        }
        if !seen.block_all_loaded {
            return Err(
                "the block-all ruleset is not pf's live ruleset after loading it".to_string(),
            );
        }
        match self.tunnel.as_deref().filter(|t| is_utun_name(t)) {
            Some(tunnel) if !seen.tunnel_permits.iter().any(|p| p == tunnel) => Err(format!(
                "the live block-all does not permit the tunnel's interface {tunnel}"
            )),
            None if !seen.tunnel_permits.is_empty() => Err(format!(
                "the live block-all permits {}, and no tunnel is up",
                seen.tunnel_permits.join(", ")
            )),
            _ => Ok(()),
        }
    }

    /// Record pf's answer. An answer pf could not give counts as STILL
    /// BLOCKING (P2-2): the flag gates every later lift, so "unknown" must
    /// keep the lift owed rather than declare it done.
    fn record(&mut self, seen: &Result<Observed, String>) {
        match seen {
            Ok(s) => {
                self.loaded = s.block_all_loaded;
                self.enforcing = s.enforcing();
            }
            Err(_) => {
                self.loaded = true;
                self.enforcing = true;
            }
        }
        if self.loaded {
            self.again = Again::new();
        }
    }

    /// Record (and journal) the reference we hold.
    fn set_token(&mut self, pf: &impl Pf, held: Option<PfRef>) {
        self.token = held;
        pf.record_reference(held);
    }

    /// Whether `held` is still a live reference of OURS — token AND pid in
    /// `pfctl -s References` — or `None` when pf could not say.
    fn alive(pf: &impl Pf, held: PfRef) -> Option<bool> {
        pf.references()
            .ok()
            .map(|listing| parse_references(&listing).contains(&held))
    }

    /// Hold a reference on pf (P2-3): ALWAYS our own `pfctl -E`, even when pf
    /// is already running, so another tool's `-X` can never stop the pf our
    /// block depends on. One is enough, so one we hold is kept — once pf
    /// confirms it is alive and ours (N4). It used to be trusted whenever pf
    /// was running: a `pfctl -d` kills every token and someone's `-E` can
    /// start pf again, and an unreadable `pfctl -s info` counted as "pf off"
    /// and took a SECOND reference.
    fn hold_reference(&mut self, pf: &impl Pf) {
        if let Some(held) = self.token {
            match Self::alive(pf, held) {
                Some(true) => return,
                // Killed by a `pfctl -d`, or its value since issued to someone
                // else: replaced, never released.
                Some(false) => self.set_token(pf, None),
                // pf cannot say: keep ours rather than take a second.
                None => {
                    tracing::warn!(
                        "Kill switch: pf references unreadable; keeping the one we hold"
                    );
                    return;
                }
            }
        }
        match pf.take_ref() {
            Ok(Taken {
                token: Some(token),
                pid,
            }) => self.set_token(pf, Some(PfRef { token, pid })),
            Ok(Taken { token: None, pid }) => {
                // N4: the reference exists but its token was not printed.
                // Find it by its pfctl's pid, or it could never be released.
                let found = pf.references().ok().and_then(|listing| {
                    parse_references(&listing)
                        .into_iter()
                        .find(|r| r.pid == pid)
                });
                match found {
                    Some(held) => self.set_token(pf, Some(held)),
                    None => tracing::error!(
                        "Kill switch: pfctl -E took a pf reference but neither printed nor listed \
                         its token; it cannot be released"
                    ),
                }
            }
            // The read-back that follows decides; this only explains it.
            Err(e) => tracing::warn!("Kill switch: {e}; reading back whether pf is running"),
        }
    }

    /// Drop our reference, if we hold one. pf stops only if nobody else
    /// holds one — never `pfctl -d` (P2-3). Only a reference pf confirms is
    /// still OURS is released (N4); a dead one is just forgotten. A release
    /// that fails for any reason but a dead token keeps it, journalled, for
    /// the next release to retry — it used to be discarded on any error.
    fn release(&mut self, pf: &impl Pf) {
        let Some(held) = self.token else {
            return;
        };
        if Self::alive(pf, held) == Some(false) {
            self.set_token(pf, None);
            return;
        }
        match pf.release_ref(held.token) {
            Ok(()) => self.set_token(pf, None),
            Err(e) if is_dead_token_error(&e) => self.set_token(pf, None),
            Err(e) => tracing::warn!(
                "Kill switch: releasing our pf reference failed ({e}); kept for the next release"
            ),
        }
    }

    /// N3: drop our reference now — the panic hook, which cannot wait for a
    /// teardown.
    pub(crate) fn release_reference(&mut self, pf: &impl Pf) {
        self.release(pf);
    }

    /// N3: the reference a crashed earlier run left in the journal. XNU frees
    /// a token only on `-X` or `-d`, so without this every crash kept pf
    /// enabled for good. Released only if pf lists it — token AND pid — as
    /// still alive; the journal is cleared unless the release must be retried
    /// at the next start.
    pub(crate) fn release_leftover(&mut self, pf: &impl Pf, leftover: PfRef) -> Result<(), String> {
        let released = match Self::alive(pf, leftover) {
            Some(false) => Ok(()),
            None => Err("pf references could not be read".to_string()),
            Some(true) => match pf.release_ref(leftover.token) {
                Err(e) if is_dead_token_error(&e) => Ok(()),
                other => other,
            },
        };
        if released.is_ok() {
            pf.record_reference(self.token);
        }
        released
    }

    /// Load `rules` as the block-all, hold a reference on pf, and record what
    /// pf then says is in force (P1-ks-macos-pf-enable-unverified). `Ok`
    /// means pf is running with the block-all as its main ruleset.
    pub(crate) fn engage(&mut self, pf: &impl Pf, inputs: &Inputs) -> Result<(), String> {
        if let Err(e) = pf.load(&self.block_all(inputs)) {
            // All or nothing: whatever was in force before still is. Say which.
            let seen = Observed::read(pf);
            self.record(&seen);
            return Err(e);
        }
        self.stale = false;
        self.hold_reference(pf);

        let seen = Observed::read(pf);
        self.record(&seen);
        let seen = seen.map_err(|e| {
            format!("pf could not be read back after loading the block-all ({e}); it is treated as in force")
        })?;
        self.check(&seen)?;
        self.table_gen = inputs.control_plane_gen;
        Ok(())
    }

    /// Lift the block-all onto the right baseline — the IPv6 leak block while
    /// a tunnel session wants it, else `/etc/pf.conf` — and record what pf
    /// then says (P1-ks-macos-linux-deactivate-swallows-errors, P2-2).
    ///
    /// The flag used to be cleared FIRST, then whatever the teardown did was
    /// ignored, so a failed lift left the Mac blocked while every later lift
    /// (all gated on the flag) believed there was nothing to lift. Now:
    ///   * pf unreadable afterwards → still blocking, `Err`;
    ///   * the block-all still loaded — enabled OR NOT: a disabled pf holding
    ///     it is one `pfctl -e` from blocking everything — is not a finished
    ///     teardown. Onto the IPv6 baseline it is left in place (fail-safe and
    ///     usable: it still permits the tunnel; flushing would reopen the IPv6
    ///     leak). Onto `/etc/pf.conf` the session is over, so pf's filter
    ///     rules are flushed to get the network back, and that is verified too.
    ///
    /// Our pf reference is dropped only once nothing of ours is loaded.
    ///
    /// MR-3239: every disarm comes here, so also one in a start without root,
    /// for example at sign-out. That run can load no block (a connect and an
    /// arm are refused without root) and cannot read pf. pf's refusal used to
    /// be recorded as "still blocking", which showed a block that nobody had
    /// seen and held back updates. pf is not asked then, and the answer is
    /// [`PF_UNCHECKED`]. As root P2-2 stands, whatever the reason.
    ///
    /// MR-3329: whatever took the place of a block that a start put back is the
    /// user's, or another tool's, and stays. Nobody was connected behind that
    /// block, so there is nothing to go back to.
    pub(crate) fn disengage(&mut self, pf: &impl Pf) -> Result<(), String> {
        let put_back = self.held_over;
        self.no_longer_wanted(pf);
        let held = self.loaded || self.stale || self.ipv6_baseline;
        if !held && !pf.is_root() {
            return Err(format!(
                "{PF_UNCHECKED}: BirdoVPN is not running as an administrator. This run holds no \
                 block. Whether an earlier run left one is unknown"
            ));
        }
        if put_back && !self.ipv6_baseline && Self::ours_loaded(pf) == Ok(false) {
            self.loaded = false;
            self.enforcing = false;
            self.release(pf);
            return Ok(());
        }
        let to_baseline = self.ipv6_baseline;
        let teardown = if to_baseline {
            self.load_ipv6_baseline(pf)
        } else {
            pf.load_default()
        };

        let seen = Observed::read(pf);
        self.record(&seen);
        let seen = seen.map_err(|e| {
            format!(
                "pf could not be read back after lifting the block ({e}); it is treated as still in force{}",
                because(&teardown)
            )
        })?;
        if !seen.block_all_loaded {
            if !to_baseline {
                self.release(pf);
            }
            return teardown;
        }

        if to_baseline {
            return Err(format!(
                "the block-all is still loaded{}",
                because(&teardown)
            ));
        }

        tracing::warn!(
            "Kill switch: the block-all survived restoring /etc/pf.conf{}; flushing pf's rules",
            because(&teardown)
        );
        let flushed = pf.flush_rules();
        let seen = Observed::read(pf);
        self.record(&seen);
        match seen {
            Ok(s) if !s.block_all_loaded => {
                tracing::warn!(
                    "Kill switch lifted by flushing pf's rules; /etc/pf.conf is not loaded until pf is next reloaded"
                );
                self.release(pf);
                Ok(())
            }
            Ok(_) => Err(format!(
                "the block-all is still loaded after flushing pf's rules{}{}",
                because(&teardown),
                because(&flushed)
            )),
            Err(e) => Err(format!(
                "pf could not be read back after flushing its rules ({e}); it is treated as still in force"
            )),
        }
    }

    /// The block is not wanted any more, whether or not lifting it works. Its
    /// record goes first (MR-3329): a run that dies during the lift is cleaned
    /// up after, never held. Without root there is none, nor access to it.
    fn no_longer_wanted(&mut self, pf: &impl Pf) {
        self.wanted = false;
        self.held_over = false;
        self.again = Again::new();
        if pf.is_root() {
            pf.record_block(false);
        }
    }

    /// MR-3329: the block this start put back is not in force any more, so the
    /// user, or a tool the user runs, took it away. Nobody is connected behind
    /// it, and `pfctl -f /etc/pf.conf` is the way out our documentation gives
    /// for a Mac without internet: it stays away. An unreadable pf says
    /// nothing.
    fn taken_away(&self, pf: &impl Pf) -> bool {
        self.held_over && Observed::read(pf).is_ok_and(|seen| !seen.enforcing())
    }

    /// A held block, re-verified on a timer (P2-3). pf is shared: another
    /// tool's `pfctl -d` or `pfctl -f` takes our block away without telling
    /// us, and before this nothing noticed until the next reconnect.
    ///
    /// MR-3329: not so the block a start put back: see
    /// [`taken_away`](Self::taken_away).
    ///
    /// A block held but no longer WANTED (N1) is a lift that failed — the
    /// give-up's included — so that lift is retried instead, and a block
    /// someone else removed is never re-imposed. `inputs` are gathered only if
    /// the block must be re-loaded. `None`: nothing held, or nothing wrong.
    ///
    /// A block WANTED but not loaded is one whose load failed: the first of a
    /// connection, or the one here that was to put a replaced block back. It is
    /// asked for again at the pace [`Again`] keeps, and until it is up the
    /// session's IPv6 leak block is watched on every pass.
    pub(crate) fn watchdog(
        &mut self,
        pf: &impl Pf,
        inputs: impl FnOnce() -> Inputs,
        control_plane_gen: u64,
    ) -> Option<Result<(), String>> {
        if self.stale && !self.wanted && !self.ipv6_baseline {
            return match self.reconcile(pf) {
                Some(result) => Some(result),
                // Gone by other hands: done. Unreadable: try again next time.
                None => (!self.stale).then_some(Ok(())),
            };
        }
        if !self.loaded && !self.wanted {
            return self.watch_ipv6_baseline(pf);
        }
        if !self.wanted {
            return Some(self.disengage(pf));
        }
        if self.taken_away(pf) {
            return Some(self.disengage(pf));
        }
        if self.loaded {
            let seen = Observed::read(pf);
            // N5: a table older than what DoH has since learned is a re-load
            // that failed — retried here.
            if seen.as_ref().is_ok_and(|s| self.check(s).is_ok())
                && self.table_gen >= control_plane_gen
            {
                self.record(&seen);
                return None;
            }
        } else if !self.again.due() {
            return self.watch_ipv6_baseline(pf);
        }
        let engaged = self.engage(pf, &inputs());
        if engaged.is_err() && !self.loaded {
            self.again.one_more_failed();
            if let Some(Err(e)) = self.watch_ipv6_baseline(pf) {
                tracing::warn!("Kill switch watchdog: nor is the IPv6 leak block in force: {e}");
            }
        }
        Some(engaged)
    }

    /// N5: a DoH answer brought control-plane addresses of `generation`. A
    /// loaded block-all whose table does not cover them is re-loaded NOW,
    /// before they are cached or dialled. `Err`: they would meet
    /// `block drop all` — the resolver then caches nothing.
    pub(crate) fn control_plane_learned(
        &mut self,
        pf: &impl Pf,
        inputs: impl FnOnce() -> Inputs,
        generation: u64,
    ) -> Result<(), String> {
        if self.permits(generation) {
            return Ok(());
        }
        self.reload_if_loaded(pf, &inputs())
    }

    /// The startup cleanup (N8): pf rulesets survive the process, so a crash
    /// mid-session leaves ours behind — the block-all (no network at all) or
    /// the IPv6 leak block (no IPv6). No session exists yet, so EVERYTHING of
    /// ours goes: `/etc/pf.conf` back, and if ours survives that, pf's filter
    /// rules are flushed; both are read back. Only rulesets carrying our
    /// marker are touched, so a third party's pf configuration is not.
    ///
    /// What is recorded comes from that read-back. It used to be "the restore
    /// failed, so enforcing" even on a disabled pf, which reported a block that
    /// was enforcing nothing — and a stale IPv6-only ruleset recorded that way
    /// got one lift attempt, which "succeeded" because no block-all was
    /// loaded, and the IPv6 block stayed. Now a remainder of ours is `stale`,
    /// and the watchdog keeps at it. `None`: nothing of ours, or unreadable.
    pub(crate) fn reconcile(&mut self, pf: &impl Pf) -> Option<Result<(), String>> {
        let ours = Observed::ours;
        match Observed::read(pf) {
            Ok(s) if ours(&s) => {}
            Ok(_) => {
                self.stale = false;
                return None;
            }
            // Unreadable: nothing to act on, and nothing learnt either.
            Err(_) => return None,
        }
        let restored = pf.load_default();
        let mut seen = Observed::read(pf);
        let mut flushed = Ok(());
        if seen.as_ref().is_ok_and(ours) {
            flushed = pf.flush_rules();
            seen = Observed::read(pf);
        }
        self.wanted = false;
        self.held_over = false;
        self.ipv6_baseline = false;
        self.record(&seen);
        match seen {
            Ok(s) if !ours(&s) => {
                self.stale = false;
                Some(Ok(()))
            }
            Ok(_) => {
                self.stale = true;
                Some(Err(format!(
                    "a ruleset of ours from a previous run is still loaded{}{}",
                    because(&restored),
                    because(&flushed)
                )))
            }
            Err(e) => {
                self.stale = true;
                Some(Err(format!(
                    "pf could not be read back after removing our stale ruleset ({e}); it is treated as still loaded"
                )))
            }
        }
    }

    /// N6: the F-001 IPv6 leak block, watched like the kill switch's block.
    /// It is pf's whole ruleset for the session whenever no block-all is
    /// loaded, and another tool's `pfctl -f` or `pfctl -d` used to remove it
    /// for good — IPv6 back on the physical NIC, silently, for the rest of
    /// the session. Re-loaded when pf is off or our ruleset is not there.
    fn watch_ipv6_baseline(&mut self, pf: &impl Pf) -> Option<Result<(), String>> {
        if !self.ipv6_baseline {
            return None;
        }
        let seen = Observed::read(pf);
        // MR-2135: and with the DNS hold in it exactly while one is wanted —
        // a lift that did not take is retried here, as is a hold another
        // tool's ruleset replaced.
        let in_force = seen.as_ref().is_ok_and(|s| {
            s.enabled
                && s.marker_loaded
                && s.has_inet6
                && s.dns_hold_loaded == self.dns_hold.is_some()
        });
        // The names likewise. A pf that refuses their line is asked for it at
        // the pace of [`Again`], and has put nothing back while it still does.
        if in_force && (seen.as_ref().is_ok_and(|s| self.names_in(s)) || !self.names_again.due()) {
            return None;
        }
        let loaded = self.load_ipv6_baseline(pf);
        if in_force && loaded.is_ok() && self.names_again.failed > 0 {
            return None;
        }
        Some(loaded)
    }

    /// Engage the block-all if the kill switch is armed — `intent` read under
    /// the same lock as this state (P3-3), so a `set_killswitch_live(false)`
    /// that cleared it while this call waited for the lock is not undone.
    /// `Ok(false)`: not armed, pf untouched (or the block a start put back is
    /// gone by the user's own hand, [`taken_away`](Self::taken_away)).
    ///
    /// MR-3329: recorded before it goes up, for the start after a run that
    /// does not end normally. Not while the block is the one this start put
    /// back and the connection behind it has no tunnel yet: a dial re-loads
    /// that block for its relay, and a record written then would hold the
    /// machine a second time for one end that went wrong. The tunnel is what
    /// takes the block over.
    pub(crate) fn activate(
        &mut self,
        pf: &impl Pf,
        inputs: &Inputs,
        intent: bool,
    ) -> Result<bool, String> {
        if !intent {
            return Ok(false);
        }
        if self.held_over && self.tunnel.is_none() {
            if self.taken_away(pf) {
                return self.disengage(pf).map(|()| false);
            }
        } else {
            self.held_over = false;
            pf.record_block(true);
        }
        self.wanted = true;
        self.engage(pf, inputs).map(|()| true)
    }

    /// Whether pf is running a block-all of ours right now. `false` when it
    /// cannot be read: only a block that was seen is one to put back.
    pub(crate) fn block_in_force(pf: &impl Pf) -> bool {
        Observed::read(pf).is_ok_and(|seen| seen.enforcing())
    }

    /// Whether pf's main ruleset is one of ours, enforced or not. `Err`: pf
    /// could not be read, which is not an answer.
    pub(crate) fn ours_loaded(pf: &impl Pf) -> Result<bool, String> {
        Observed::read(pf).map(|seen| seen.ours())
    }

    /// MR-3329: whose rules a block that this start puts up would replace.
    pub(crate) fn live(pf: &impl Pf) -> Live {
        if Self::block_in_force(pf) {
            return Live::OurBlock;
        }
        let systems = |read: Result<String, String>| read.is_ok_and(|l| only_the_systems(&l));
        match Self::ours_loaded(pf) {
            Ok(true) => Live::NobodysRules,
            Ok(false) if systems(pf.rules()) && systems(pf.nat()) => Live::NobodysRules,
            _ => Live::SomeonesRules,
        }
    }

    /// MR-3329: put the block of the last run back ([`holds_over`]), until a
    /// connection takes it over ([`activate`](Self::activate)) or the user
    /// lifts it.
    ///
    /// It is a new block-all, loaded in one step over whatever is there, so
    /// there is no moment without one: `inputs` name no relay and no tunnel is
    /// recorded, so nothing of the dead session is let through. Our own
    /// reference on pf is taken with it; the caller releases the dead run's
    /// afterwards, so pf never stops in between.
    ///
    /// `Err`: it could not be verified. Then it is taken down again and the
    /// caller cleans up as after any other end. A Mac that is offline behind a
    /// block the app cannot vouch for is worse than the gap.
    pub(crate) fn hold_over(&mut self, pf: &impl Pf, inputs: &Inputs) -> Result<(), String> {
        self.wanted = true;
        self.held_over = true;
        let engaged = self.engage(pf, inputs);
        if engaged.is_err() {
            if let Err(e) = self.disengage(pf) {
                tracing::warn!("Kill switch: taking down the block that was put back: {e}");
            }
        }
        engaged
    }

    /// The kill switch turned off (N2): no longer wanted, and lifted if a
    /// block-all of ours is LOADED — enforcing or not. `Ok(true)` if a lift
    /// was needed and landed. Decided here, under the caller's lock, rather
    /// than from a lock-free read of the status: that missed a block-all held
    /// by a disabled pf, and an activation still in flight.
    pub(crate) fn lift_if_loaded(&mut self, pf: &impl Pf) -> Result<bool, String> {
        if !self.loaded {
            self.no_longer_wanted(pf);
            return Ok(false);
        }
        self.disengage(pf).map(|()| true)
    }

    /// Re-load a block-all of ours around the current inputs (a new
    /// control-plane address). Nothing loaded, nothing to do: the next
    /// activation reads them.
    pub(crate) fn reload_if_loaded(&mut self, pf: &impl Pf, inputs: &Inputs) -> Result<(), String> {
        if !self.loaded {
            return Ok(());
        }
        if !self.wanted || self.taken_away(pf) {
            // A failed lift, or the user's own: re-loading would re-impose
            // what nobody wants.
            return self.disengage(pf);
        }
        self.engage(pf, inputs)
    }

    /// MR-1125 / P2-1: the tunnel now runs on `name`. Recorded, and a block
    /// of ours is re-loaded at once and READ BACK permitting exactly that
    /// utun. `Err` means the tunnel's traffic would meet `block drop all`,
    /// so the start must fail rather than report Connected.
    pub(crate) fn tunnel_up(
        &mut self,
        pf: &impl Pf,
        inputs: &Inputs,
        name: &str,
    ) -> Result<(), String> {
        self.tunnel = Some(name.to_string());
        self.names_again = Again::new();
        self.reload_if_loaded(pf, inputs)
    }

    /// The tunnel on `name` is going away: forget it — unless a newer tunnel
    /// has been recorded since — and re-load a block of ours without its
    /// permit, so the next owner of the unit (another VPN) is not let through.
    pub(crate) fn tunnel_down(
        &mut self,
        pf: &impl Pf,
        inputs: &Inputs,
        name: &str,
    ) -> Result<(), String> {
        if self.tunnel.as_deref() != Some(name) {
            return Ok(());
        }
        self.tunnel = None;
        self.reload_if_loaded(pf, inputs)
    }

    /// F-001: the tunnel session wants the IPv6 leak block as pf's baseline.
    pub(crate) fn ipv6_on(&mut self, pf: &impl Pf) -> Result<(), String> {
        // Record the intent FIRST so that, if the kill switch is mid-block,
        // its lift lands on this baseline instead of bare /etc/pf.conf.
        self.ipv6_baseline = true;
        if self.loaded {
            // The block-all owns the ruleset and already denies IPv6.
            return Ok(());
        }
        let loaded = self.load_ipv6_baseline(pf);
        if loaded.is_err() {
            // Do not leave a claim we could not honour — nor a half-loaded
            // baseline and a reference nothing will ever release.
            self.ipv6_baseline = false;
            if let Err(e) = pf.load_default() {
                tracing::warn!("F-001: restoring /etc/pf.conf after a failed IPv6 block: {e}");
            }
            self.release(pf);
        }
        loaded
    }

    /// MR-782: the leak block a server switch holds through the outgoing
    /// tunnel's teardown (`killswitch::hold_ipv6_block`). A recorded baseline
    /// is left as it is: macOS never lifts the block during a session, so it
    /// is pf's ruleset (watched, N6), or the loaded block-all, which denies
    /// IPv6, falls back to it. Re-loading it was not free (review N1): a
    /// failed [`ipv6_on`](Self::ipv6_on) puts /etc/pf.conf back and drops our
    /// reference, which LIFTED the block in force while the old session was
    /// still up. With no baseline recorded the block goes up as a start puts
    /// it up.
    pub(crate) fn ipv6_hold(&mut self, pf: &impl Pf) -> Result<(), String> {
        if self.ipv6_baseline {
            return Ok(());
        }
        self.ipv6_on(pf)
    }

    /// F-001: the tunnel session is over. Best-effort, never fails a
    /// disconnect — a stuck leak block would leave the host without IPv6.
    ///
    /// MR-782: `held` — a server switch is tearing this tunnel down for the
    /// next one and holds the block (`killswitch::hold_ipv6_block`). Nothing
    /// changes then, the baseline included, so a kill-switch lift before the
    /// next tunnel is up still lands on the leak block. The teardown used to
    /// load /etc/pf.conf, and IPv6 left the physical NIC until the next
    /// tunnel's start put the block back.
    pub(crate) fn ipv6_off(&mut self, pf: &impl Pf, held: bool) {
        if held {
            return;
        }
        if !std::mem::take(&mut self.ipv6_baseline) {
            return;
        }
        if self.loaded {
            // The kill switch owns the ruleset; with the baseline cleared its
            // own lift restores /etc/pf.conf.
            return;
        }
        if let Err(e) = pf.load_default() {
            tracing::warn!("F-001: restoring /etc/pf.conf after the IPv6 block failed: {e}");
        }
        // Even if the restore failed: with our reference gone pf stops
        // unless someone else needs it, and a stopped pf blocks nothing.
        self.release(pf);
    }

    /// MR-2135: hold DNS for a server switch onto the session `exempt`
    /// describes, as hold `generation`, until [`dns_hold_off`] of the same
    /// generation.
    ///
    /// Taken after the IPv6 hold, so with the kill switch off the leak block
    /// is pf's ruleset and is re-loaded with the hold in it, then read back.
    /// A failed load changes nothing in force (pf loads are all or nothing):
    /// never `ipv6_on`'s failure path, which would put /etc/pf.conf back.
    /// While the block-all owns the ruleset the hold is only recorded: the
    /// block-all drops DNS already, and a lift during the switch lands on the
    /// leak block with the hold in it. With neither up (the IPv6 hold failed
    /// to install it), the hold goes in with the leak block when that is
    /// installed again, and `Err` says it is not in force yet.
    ///
    /// [`dns_hold_off`]: Self::dns_hold_off
    pub(crate) fn dns_hold_on(
        &mut self,
        pf: &impl Pf,
        exempt: DnsHoldExempt,
        generation: u64,
    ) -> Result<(), String> {
        self.dns_hold = Some(exempt);
        self.dns_hold_gen = generation;
        if self.loaded {
            return Ok(());
        }
        if !self.ipv6_baseline {
            return Err(
                "the IPv6 leak block that carries it is not up; it goes in with that block"
                    .to_string(),
            );
        }
        self.load_ipv6_baseline(pf)?;
        match Observed::read(pf) {
            Ok(s) if s.dns_hold_loaded => {
                // MR-2255: the DNS-only fallback is still a hold in force;
                // the switch goes on, as it did before the IPv4 half.
                let wanted_ipv4 = self.dns_hold.as_ref().is_some_and(|h| h.ipv4.is_some());
                if wanted_ipv4 && !s.ipv4_hold_loaded {
                    tracing::warn!("MR-2255: only DNS is held for this switch; IPv4 is not");
                }
                Ok(())
            }
            Ok(_) => Err("the DNS hold did not take effect (pf does not list it)".to_string()),
            Err(e) => Err(format!("the DNS hold could not be read back: {e}")),
        }
    }

    /// MR-2135: the switch's build is over; lift hold `generation`. An older
    /// hold's late release (a cancelled switch's guard) changes nothing.
    ///
    /// The leak block is re-loaded without the hold and read back. While the
    /// block-all owns the ruleset there is nothing to take out: every load
    /// from here on renders without the hold. A lift that did not take is
    /// `Err`, and the watchdog retries it (`watch_ipv6_baseline`).
    pub(crate) fn dns_hold_off(&mut self, pf: &impl Pf, generation: u64) -> Result<(), String> {
        if self.dns_hold.is_none() || self.dns_hold_gen != generation {
            return Ok(());
        }
        self.dns_hold = None;
        if self.loaded {
            return Ok(());
        }
        match Observed::read(pf) {
            Ok(s) if !s.dns_hold_loaded => return Ok(()),
            Ok(_) => {}
            // Unreadable: re-load the leak block if a session wants it, as
            // that is safe either way; nothing else is ours to touch.
            Err(e) if !self.ipv6_baseline => {
                return Err(format!("pf could not be read to lift the DNS hold ({e})"))
            }
            Err(_) => {}
        }
        // The hold is in pf's ruleset: the leak block a session still wants,
        // or (its own lift having failed) one no session wants any more.
        let lifted = if self.ipv6_baseline {
            self.load_ipv6_baseline(pf)
        } else {
            pf.load_default()
        };
        match Observed::read(pf) {
            // Lifted. A leak block that then failed its own read-back is the
            // IPv6 block's business, and its watchdog's.
            Ok(s) if !s.dns_hold_loaded => Ok(()),
            Ok(_) => Err(format!(
                "the DNS hold is still in pf's ruleset{}",
                because(&lifted)
            )),
            Err(e) => Err(format!(
                "pf could not be read back after lifting the DNS hold ({e})"
            )),
        }
    }

    /// Install the IPv6 leak block as pf's main ruleset, hold a reference on
    /// pf, and read back that it is enforced — a leak fix that silently
    /// failed to load is worse than none, because the UI would claim
    /// protection that is not there.
    ///
    /// MR-2135: with the DNS hold in it while one is set. If no ruleset with
    /// the hold loads, the block goes in without it: the hold is only for a
    /// switch, and must never cost the session its IPv6 block.
    ///
    /// MR-2255: a hold with its IPv4 half that pf refuses falls back to the
    /// DNS-only hold first, so the IPv4 half can never cost the switch the
    /// DNS hold it had before.
    ///
    /// While a tunnel is up it also leaves the names to that tunnel
    /// ([`names_rules`]). If pf refuses that line, everything else goes in
    /// without it, and the watchdog asks for it again.
    fn load_ipv6_baseline(&mut self, pf: &impl Pf) -> Result<(), String> {
        let names = self
            .names_owner()
            .map(|(tunnel, names)| names_rules(tunnel, names));
        let loaded = match &names {
            Some(names) => self.load_leak_block(pf, names).or_else(|e| {
                // Once for a tunnel, however often it is asked for.
                if self.names_again.failed == 0 {
                    tracing::warn!(
                        "The leak block with the names left to the tunnel failed to load ({e}); \
                         loading it without that line"
                    );
                }
                self.load_leak_block(pf, "")
            }),
            None => self.load_leak_block(pf, ""),
        };
        loaded?;
        self.stale = false;
        self.hold_reference(pf);
        let seen = Observed::read(pf)
            .map_err(|e| format!("IPv6 leak block could not be read back: {e}"))?;
        if self.names_in(&seen) {
            self.names_again = Again::new();
        } else {
            self.names_again.one_more_failed();
        }
        if !seen.enabled {
            return Err("IPv6 leak block is not enforced: pf is not enabled".to_string());
        }
        if !seen.has_inet6 {
            return Err(
                "IPv6 leak block did not take effect (pf reports no inet6 rules)".to_string(),
            );
        }
        Ok(())
    }

    /// The leak block with `names` ([`names_rules`], or nothing) and the hold a
    /// server switch has set, as far as pf takes the hold.
    fn load_leak_block(&self, pf: &impl Pf, names: &str) -> Result<(), String> {
        let load_with = |rules: &str| {
            load_full_or_minimal(
                pf,
                &with_dns_hold(IPV6_RULESET_FULL, rules),
                &with_dns_hold(IPV6_RULESET_MINIMAL, rules),
            )
        };
        let load_held =
            |exempt: &DnsHoldExempt| load_with(&format!("{}{names}", dns_hold_rules(exempt)));
        match self.dns_hold.as_ref() {
            Some(exempt) => {
                let held = match load_held(exempt) {
                    Err(e) if exempt.ipv4.is_some() => {
                        tracing::warn!(
                            "MR-2255: the leak block with the switch's IPv4 hold failed to load \
                             ({e}); holding DNS only"
                        );
                        load_held(&exempt.dns_only())
                    }
                    other => other,
                };
                if let Err(e) = held {
                    tracing::warn!(
                        "MR-2135: the IPv6 leak block with the DNS hold failed to load ({e}); \
                         loading it without the hold"
                    );
                    load_with(names)?;
                }
                Ok(())
            }
            None => load_with(names),
        }
    }
}

/// Load `full` (the leak block that keeps Apple's anchors), or `minimal` if
/// that fails (a host whose /etc/pf.anchors/com.apple is missing or
/// unreadable fails the whole `load anchor` line).
fn load_full_or_minimal(pf: &impl Pf, full: &str, minimal: &str) -> Result<(), String> {
    if let Err(primary) = pf.load(full) {
        tracing::warn!(
            "F-001: anchor-preserving IPv6 ruleset failed to load ({primary}); trying the minimal ruleset"
        );
        pf.load(minimal).map_err(|e| {
            format!("IPv6 leak block failed to load ({primary}); fallback also failed: {e}")
        })?;
    }
    Ok(())
}

/// Every pass rule that names a `user` also names the control-plane table —
/// so no rule lets a uid out to any destination. Holds for our ruleset text
/// AND for pf's printout of it (`user = 0`).
#[cfg(test)]
fn root_permits_are_scoped(text: &str) -> bool {
    let table = format!("<{CONTROL_PLANE_TABLE}>");
    text.lines()
        .map(str::trim)
        .filter(|l| l.starts_with("pass") && l.contains(" user "))
        .all(|l| l.contains(&table))
}

/// Every rule that mentions tcp/443 is the control-plane permit: scoped to
/// the table AND to a user. Holds for our text (`port 443 user 0`) and pf's
/// printout of it (`port = 443 user = 0`).
#[cfg(test)]
fn port_443_is_scoped(text: &str) -> bool {
    let table = format!("<{CONTROL_PLANE_TABLE}>");
    text.lines()
        .map(str::trim)
        .filter(|l| l.contains("port 443") || l.contains("port = 443"))
        .all(|l| {
            l.starts_with("pass out quick inet proto tcp")
                && l.contains(&table)
                && (l.contains(" user 0 ") || l.contains(" user = 0 "))
        })
}

/// The utun interfaces `text` permits (`pass quick on utunN ...`), in order —
/// our ruleset text and pf's printout of it alike.
pub(crate) fn tunnel_permits(text: &str) -> Vec<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("pass quick on utun"))
        .map(|rest| {
            let unit: String = rest.chars().take_while(char::is_ascii_digit).collect();
            format!("utun{unit}")
        })
        .collect()
}

/// A name server of the user's own in the home network.
#[cfg(test)]
const HOME_SERVER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 2);

/// The ruleset shapes a session can load: every input on and off.
#[cfg(test)]
fn every_shape<'a>(control_plane: &'a [Ipv4Addr]) -> Vec<BlockAll<'a>> {
    let mut shapes = Vec::new();
    for relay in [None, Some(Ipv4Addr::new(203, 0, 113, 7))] {
        for tunnel_interface in [None, Some("utun3"), Some("utun17"), Some("utun255")] {
            for lan_sharing in [false, true] {
                for lan_name_servers in [&[][..], &[HOME_SERVER][..]] {
                    shapes.push(BlockAll {
                        relay,
                        tunnel_interface,
                        control_plane,
                        euid: 0,
                        lan_sharing,
                        lan_name_servers,
                    });
                }
            }
        }
    }
    shapes
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    const DOH: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const API: Ipv4Addr = Ipv4Addr::new(104, 16, 0, 1);

    fn ruleset(tunnel_interface: Option<&str>, control_plane: &[Ipv4Addr]) -> String {
        block_all_ruleset(&BlockAll {
            relay: Some(Ipv4Addr::new(203, 0, 113, 7)),
            tunnel_interface,
            control_plane,
            euid: 0,
            lan_sharing: false,
            lan_name_servers: &[],
        })
    }

    // ── P1-ks-macos-root-443-permit ────────────────────────────────────

    #[test]
    fn the_control_plane_permit_goes_to_the_table_and_nowhere_else() {
        let r = ruleset(Some("utun4"), &[DOH, API]);
        assert!(
            r.contains("table <birdo_control> const { 1.1.1.1, 104.16.0.1 }\n"),
            "the table must list exactly the control-plane addresses:\n{r}"
        );
        assert!(
            r.contains(
                "pass out quick inet proto tcp to <birdo_control> port 443 user 0 keep state\n"
            ),
            "{r}"
        );
        assert!(
            !r.contains("to any port 443"),
            "root must not reach ANY host on 443 through the block:\n{r}"
        );
        for shape in every_shape(&[DOH, API]) {
            let r = block_all_ruleset(&shape);
            assert!(root_permits_are_scoped(&r), "{r}");
        }
    }

    /// A connection that is open when the block goes up goes on under it: on
    /// this Mac itself, in the tunnel, and between Stealth and the relay. A TCP
    /// permit that keeps state matches the opening packet only, so the one that
    /// may is the app's own HTTPS, which begins anew after a connect.
    #[test]
    fn open_connections_go_on_under_the_block() {
        for shape in every_shape(&[DOH, API]) {
            let r = block_all_ruleset(&shape);
            let mut stateful = vec![
                "pass out quick inet proto tcp to <birdo_control> port 443 user 0 keep state"
                    .to_string(),
            ];
            if let Some(ip) = shape.relay {
                stateful.push(format!("pass out quick inet proto udp to {ip} keep state"));
                stateful.push(format!("pass in quick inet proto udp from {ip} keep state"));
            }
            let found: Vec<&str> = r
                .lines()
                .filter(|l| l.starts_with("pass ") && !l.ends_with(" no state"))
                .collect();
            assert_eq!(found, stateful, "{r}");
        }
    }

    /// P3-8: after `block drop all` there is NOTHING but the rules each input
    /// asks for — an exhaustive whitelist, not a search for one bad rule. A
    /// new permit (or a changed one: `to any`, a lost `user 0`) fails here.
    #[test]
    fn every_rule_after_the_block_is_whitelisted() {
        for control_plane in [&[DOH, API][..], &[][..]] {
            for shape in every_shape(control_plane) {
                let r = block_all_ruleset(&shape);
                let mut allowed = vec![
                    "pass quick on lo0 all no state".to_string(),
                    "pass out quick inet proto udp from any port 68 to any port 67 no state"
                        .to_string(),
                    "pass in quick inet proto udp from any port 67 to any port 68 no state"
                        .to_string(),
                ];
                if let Some(t) = shape.tunnel_interface {
                    allowed.push(format!("pass quick on {t} all no state"));
                }
                if shape.lan_sharing {
                    if !shape.lan_name_servers.is_empty() {
                        allowed.push(
                            "pass out quick inet proto { udp tcp } to { 192.168.1.2 } port { 53 853 } no state"
                                .to_string(),
                        );
                    }
                    allowed.push(
                        "block return out quick inet proto { udp tcp } to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } port { 53 853 }"
                            .to_string(),
                    );
                    allowed.push(
                        "pass quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } no state"
                            .to_string(),
                    );
                }
                if !control_plane.is_empty() {
                    allowed.push(
                        "pass out quick inet proto tcp to <birdo_control> port 443 user 0 keep state"
                            .to_string(),
                    );
                }
                if let Some(ip) = shape.relay {
                    allowed.extend([
                        format!("pass out quick inet proto udp to {ip} keep state"),
                        format!("pass in quick inet proto udp from {ip} keep state"),
                        format!("pass out quick inet proto tcp to {ip} no state"),
                        format!("pass in quick inet proto tcp from {ip} no state"),
                    ]);
                }
                let after: Vec<&str> = r
                    .lines()
                    .skip_while(|l| *l != "block drop all")
                    .skip(1)
                    .collect();
                let mut want: Vec<&str> = allowed.iter().map(String::as_str).collect();
                let mut got = after.clone();
                want.sort_unstable();
                got.sort_unstable();
                assert_eq!(got, want, "unexpected permits in:\n{r}");
                assert!(port_443_is_scoped(&r), "{r}");

                // N10: and BEFORE it, nothing but the header — a `pass quick`
                // slipped in above `block drop all` would win over it.
                let mut header = vec![
                    "# Birdo VPN Kill Switch (main ruleset - pf evaluates this directly)"
                        .to_string(),
                    "set block-policy drop".to_string(),
                ];
                if !control_plane.is_empty() {
                    let addrs: Vec<String> =
                        control_plane.iter().map(ToString::to_string).collect();
                    header.push(format!(
                        "table <birdo_control> const {{ {} }}",
                        addrs.join(", ")
                    ));
                }
                header.push("anchor \"com.birdo.vpn\"".to_string());
                header.push("anchor \"com.birdo.vpn.blockall\"".to_string());
                header.push("block drop all".to_string());
                let before: Vec<&str> = r.lines().take(header.len()).collect();
                assert_eq!(before, header, "unexpected header in:\n{r}");
                assert_eq!(
                    r.lines().filter(|l| *l == "block drop all").count(),
                    1,
                    "{r}"
                );
            }
        }
    }

    /// No address, no permit: the re-dial fails closed rather than falling
    /// back to "any".
    #[test]
    fn no_control_plane_address_means_no_root_permit_at_all() {
        let r = ruleset(Some("utun4"), &[]);
        assert!(!r.contains(" user "), "{r}");
        assert!(!r.contains("table <"), "{r}");
        assert!(!r.contains("port 443"), "{r}");
    }

    #[test]
    fn the_control_plane_set_holds_every_doh_bootstrap_address() {
        let (set, _) = control_plane();
        for ip in crate::vpn::doh::bootstrap_addrs() {
            assert!(set.contains(&ip), "{ip} missing from {set:?}");
        }
        let mut sorted = set.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(set, sorted, "sorted and de-duplicated");
    }

    // ── MR-1125 ────────────────────────────────────────────────────────

    #[test]
    fn the_tunnel_permit_names_exactly_the_live_utun() {
        // utun16+ was blocked by the old fixed utun0-15 list.
        let r = ruleset(Some("utun17"), &[DOH]);
        assert_eq!(tunnel_permits(&r), vec!["utun17".to_string()], "{r}");
        // …and another VPN's utun0-15 is no longer let through.
        let r = ruleset(Some("utun2"), &[DOH]);
        assert_eq!(tunnel_permits(&r), vec!["utun2".to_string()], "{r}");
        assert!(!r.contains("utun0"), "{r}");
        assert!(!r.contains("utun15"), "{r}");
    }

    /// A reapply arms the block before the new tunnel exists, and a
    /// reconnect gap has none: no utun is permitted until one is recorded.
    #[test]
    fn no_tunnel_means_no_utun_is_permitted() {
        let r = ruleset(None, &[DOH]);
        assert!(tunnel_permits(&r).is_empty(), "{r}");
        assert!(!r.contains("utun"), "{r}");
    }

    #[test]
    fn a_malformed_interface_name_never_reaches_the_ruleset() {
        for bad in [
            "utun1 all\npass all",
            "utun",
            "utun1234",
            "utunx",
            "utun-1",
            "en0",
            "UTUN3",
            "",
        ] {
            let r = ruleset(Some(bad), &[DOH]);
            assert!(tunnel_permits(&r).is_empty(), "{bad:?} permitted:\n{r}");
            assert!(!r.contains("pass all"), "{bad:?} injected a rule:\n{r}");
        }
    }

    #[test]
    fn utun_names_are_recognised_exactly() {
        for good in ["utun0", "utun9", "utun15", "utun16", "utun255"] {
            assert!(is_utun_name(good), "{good}");
        }
        for bad in [
            "utun", "utun1234", "utun1a", "tun0", "utun 1", " utun1", "ipsec0",
        ] {
            assert!(!is_utun_name(bad), "{bad:?}");
        }
    }

    // ── The rest of the ruleset, unchanged in substance ────────────────

    #[test]
    fn the_block_all_carries_both_markers_and_denies_by_default() {
        let r = ruleset(Some("utun4"), &[DOH]);
        let lines: Vec<&str> = r.lines().collect();
        assert_eq!(lines[1], "set block-policy drop");
        let block = lines.iter().position(|l| *l == "block drop all").unwrap();
        let marker = lines
            .iter()
            .position(|l| *l == "anchor \"com.birdo.vpn\"")
            .expect("marker anchor: settle_last_run greps for it");
        let own = lines
            .iter()
            .position(|l| *l == "anchor \"com.birdo.vpn.blockall\"")
            .expect("block-all anchor: the read-back looks for it");
        assert!(marker < block && own < block, "{r}");
        // Every permit is `quick`, so `block drop all` (pf is last-match)
        // is the answer for everything they do not name.
        for l in &lines[block + 1..] {
            assert!(l.starts_with("pass ") && l.contains(" quick "), "{l}");
        }
    }

    #[test]
    fn relay_dhcp_and_lan_permits_are_kept() {
        let with = block_all_ruleset(&BlockAll {
            relay: Some(Ipv4Addr::new(203, 0, 113, 7)),
            tunnel_interface: Some("utun4"),
            control_plane: &[DOH],
            euid: 0,
            lan_sharing: true,
            lan_name_servers: &[],
        });
        for rule in [
            "pass out quick inet proto udp to 203.0.113.7 keep state\n",
            "pass in quick inet proto udp from 203.0.113.7 keep state\n",
            "pass out quick inet proto tcp to 203.0.113.7 no state\n",
            "pass in quick inet proto tcp from 203.0.113.7 no state\n",
            "pass out quick inet proto udp from any port 68 to any port 67 no state\n",
            "pass in quick inet proto udp from any port 67 to any port 68 no state\n",
            "pass quick to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } no state\n",
        ] {
            assert!(with.contains(rule), "missing {rule:?} in:\n{with}");
        }
        let without = block_all_ruleset(&BlockAll {
            relay: None,
            tunnel_interface: Some("utun4"),
            control_plane: &[DOH],
            euid: 0,
            lan_sharing: false,
            lan_name_servers: &[],
        });
        assert!(!without.contains("203.0.113.7"), "{without}");
        assert!(!without.contains("10.0.0.0/8"), "{without}");
    }

    /// MR-2087: the DHCP permits are IPv4 only. With no address family they
    /// matched IPv6 too, so udp from port 68 to port 67 of ANY IPv6 host got
    /// through a block-all that drops every other IPv6 packet (DHCPv6 is
    /// 546/547; nothing needs these ports over IPv6).
    #[test]
    fn the_dhcp_permits_are_ipv4_only() {
        for control_plane in [&[DOH, API][..], &[][..]] {
            for shape in every_shape(control_plane) {
                let r = block_all_ruleset(&shape);
                let dhcp: Vec<&str> = r
                    .lines()
                    .filter(|l| l.contains("port 67") || l.contains("port 68"))
                    .collect();
                assert_eq!(dhcp.len(), 2, "{r}");
                for l in dhcp {
                    assert!(
                        l.starts_with("pass out quick inet proto udp from any port 68 ")
                            || l.starts_with("pass in quick inet proto udp from any port 67 "),
                        "{l}"
                    );
                }
            }
        }
    }

    /// Whoever writes to this Mac's own IPv6 address during a session gets no
    /// answer: it would leave beside the tunnel, from that very address. What
    /// this Mac sends is refused at once, so that it goes on over IPv4.
    #[test]
    fn the_leak_block_answers_nobody_outside() {
        for file in [IPV6_RULESET_FULL, IPV6_RULESET_MINIMAL] {
            let blocks: Vec<&str> = file.lines().filter(|l| l.starts_with("block ")).collect();
            assert_eq!(
                blocks,
                [
                    "block drop in quick inet6 all",
                    "block return out quick inet6 all"
                ]
            );
        }
    }

    // ── The read-back detector ─────────────────────────────────────────

    /// What `pfctl -s rules` prints for a loaded ruleset, near enough for the
    /// detector: filter rules only (no comments, options or tables), anchors
    /// suffixed ` all`. The real printout is checked on the macOS runner.
    fn pf_prints(rules: &str) -> String {
        rules
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .filter(|l| {
                !l.starts_with("set ") && !l.starts_with("table ") && !l.starts_with("load ")
            })
            .map(|l| {
                if l.starts_with("anchor ") {
                    format!("{l} all")
                } else {
                    l.to_string()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn only_the_block_all_reads_back_as_the_block() {
        assert!(block_all_loaded(&pf_prints(&ruleset(
            Some("utun4"),
            &[DOH]
        ))));
        // The IPv6 leak block carries the shared marker, not ours.
        for baseline in [
            include_str!("../../resources/pf/ipv6-block.conf"),
            include_str!("../../resources/pf/ipv6-block-minimal.conf"),
        ] {
            let printed = pf_prints(baseline);
            assert!(
                printed.contains("anchor \"com.birdo.vpn\" all"),
                "{printed}"
            );
            assert!(!block_all_loaded(&printed), "{printed}");
        }
        // Stock /etc/pf.conf, and a pfctl that printed nothing (it failed).
        assert!(!block_all_loaded(
            "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all"
        ));
        assert!(!block_all_loaded(""));
    }

    // ── PfState, against a scripted pf ─────────────────────────────────

    /// The stock macOS /etc/pf.conf, as `pf_prints` sees it once loaded.
    const STOCK_PF_CONF: &str = "scrub-anchor \"com.apple/*\"\n\
                                 nat-anchor \"com.apple/*\"\n\
                                 rdr-anchor \"com.apple/*\"\n\
                                 dummynet-anchor \"com.apple/*\"\n\
                                 anchor \"com.apple/*\"\n\
                                 load anchor \"com.apple\" from \"/etc/pf.anchors/com.apple\"\n";

    /// pf as XNU runs it: reference-counted. `pfctl -E` adds a token, `-X`
    /// drops one, pf runs while any reference (or an anonymous `-e`) is
    /// held, and `-d` stops it for everyone and invalidates every token.
    #[derive(Default)]
    struct FakePf {
        /// The process does not run as root. Set `unreadable` with it.
        not_root: bool,
        /// `pfctl -s info`, `-s rules` and `-f /etc/pf.conf` runs.
        asked: Cell<u32>,
        refs: RefCell<Vec<PfRef>>,
        /// Someone ran a plain `pfctl -e`.
        anonymous: Cell<bool>,
        next_token: Cell<u64>,
        /// `pfctl -s References` fails.
        references_fail: Cell<bool>,
        /// `pfctl -X` fails for a reason other than a dead token.
        release_fails: Cell<bool>,
        /// `pfctl -X` answers "token invalid": the reference died between
        /// `pfctl -s References` listing it and the `-X`.
        release_finds_it_dead: Cell<bool>,
        /// `pfctl -E` takes a reference but prints no token.
        enable_prints_no_token: bool,
        /// What the reference journal holds (N3).
        journal: RefCell<Option<PfRef>>,
        live: RefCell<String>,
        /// The text of the last ruleset it took, tables included.
        given: RefCell<String>,
        /// What `pfctl -s nat` prints, and whether it fails.
        nat: &'static str,
        nat_fails: bool,
        /// `pfctl -s info` / `-s rules` fail (not root, /dev/pf busy).
        unreadable: Cell<bool>,
        /// `pfctl -f -` exits non-zero (and, being atomic, changes nothing).
        load_fails: bool,
        /// `pfctl -f -` exits 0, but the live ruleset is not ours afterwards
        /// (another writer replaced it).
        load_lost: bool,
        /// `pfctl -f /etc/pf.conf` fails (the file is missing or unreadable).
        default_fails: bool,
        /// After `pfctl -f /etc/pf.conf`, every read of pf fails.
        unreadable_after_default: bool,
        /// `pfctl -F rules` fails.
        flush_fails: bool,
        /// `pfctl -E` fails and pf stays off.
        enable_fails: bool,
        /// `pfctl -E` prints a token, and pf is still off.
        enable_lies: bool,
        /// `pfctl -f -` refuses any ruleset containing this text.
        refuses: Option<&'static str>,
        loads: Cell<u32>,
        take_ref_calls: Cell<u32>,
        released: RefCell<Vec<u64>>,
        flush_calls: Cell<u32>,
        /// What the block record says (MR-3329), and whether our block-all was
        /// loaded at each write of it.
        block_record: Cell<bool>,
        record_writes: RefCell<Vec<(bool, bool)>>,
    }

    impl FakePf {
        fn running(&self) -> bool {
            self.anonymous.get() || !self.refs.borrow().is_empty()
        }
        /// A fresh reference: the next token, from a fresh pfctl pid.
        fn mint(&self) -> PfRef {
            self.next_token.set(self.next_token.get() + 1);
            PfRef {
                token: 1000 + self.next_token.get(),
                pid: 50_000 + self.next_token.get() as u32,
            }
        }
        /// Another tool's `pfctl -E`.
        fn third_party_takes_a_ref(&self) -> u64 {
            let held = self.mint();
            self.refs.borrow_mut().push(held);
            held.token
        }
        /// Another tool's `pfctl -E` that happens to get `token` — XNU token
        /// values can recur after a `pfctl -d`.
        fn third_party_takes_token(&self, token: u64) {
            let pid = self.mint().pid;
            self.refs.borrow_mut().push(PfRef { token, pid });
        }
        /// Another tool's `pfctl -X`.
        fn third_party_releases(&self, token: u64) {
            self.refs.borrow_mut().retain(|r| r.token != token);
        }
        fn holds(&self, held: PfRef) -> bool {
            self.refs.borrow().contains(&held)
        }
        /// Another tool's `pfctl -d`: pf stops for everyone, tokens die.
        fn third_party_disables(&self) {
            self.refs.borrow_mut().clear();
            self.anonymous.set(false);
        }
    }

    impl Pf for FakePf {
        fn is_root(&self) -> bool {
            !self.not_root
        }
        fn info(&self) -> Result<String, String> {
            self.asked.set(self.asked.get() + 1);
            if self.unreadable.get() {
                return Err("pfctl: /dev/pf: Permission denied".to_string());
            }
            Ok(if self.running() {
                "Status: Enabled for 0 days 00:01:02".to_string()
            } else {
                "Status: Disabled for 0 days 00:00:00".to_string()
            })
        }
        fn rules(&self) -> Result<String, String> {
            self.asked.set(self.asked.get() + 1);
            if self.unreadable.get() {
                return Err("pfctl: /dev/pf: Permission denied".to_string());
            }
            Ok(self.live.borrow().clone())
        }
        fn nat(&self) -> Result<String, String> {
            if self.nat_fails {
                return Err("pfctl: /dev/pf: Resource busy".to_string());
            }
            Ok(self.nat.to_string())
        }
        fn load(&self, rules: &str) -> Result<(), String> {
            self.loads.set(self.loads.get() + 1);
            if self.load_fails || self.refuses.is_some_and(|text| rules.contains(text)) {
                return Err("pfctl load ruleset failed: syntax error".to_string());
            }
            if !self.load_lost {
                *self.live.borrow_mut() = pf_prints(rules);
                *self.given.borrow_mut() = rules.to_string();
            }
            Ok(())
        }
        fn load_default(&self) -> Result<(), String> {
            self.asked.set(self.asked.get() + 1);
            if self.default_fails {
                return Err("pfctl: /etc/pf.conf: No such file or directory".to_string());
            }
            *self.live.borrow_mut() = pf_prints(STOCK_PF_CONF);
            if self.unreadable_after_default {
                self.unreadable.set(true);
            }
            Ok(())
        }
        fn flush_rules(&self) -> Result<(), String> {
            self.flush_calls.set(self.flush_calls.get() + 1);
            if self.flush_fails {
                return Err("pfctl -F rules failed".to_string());
            }
            self.live.borrow_mut().clear();
            Ok(())
        }
        fn take_ref(&self) -> Result<Taken, String> {
            self.take_ref_calls.set(self.take_ref_calls.get() + 1);
            if self.enable_fails {
                return Err("pfctl -E failed: /dev/pf: Resource busy".to_string());
            }
            let held = self.mint();
            if !self.enable_lies {
                self.refs.borrow_mut().push(held);
            }
            Ok(Taken {
                token: (!self.enable_prints_no_token).then_some(held.token),
                pid: held.pid,
            })
        }
        /// As the macOS runner printed it.
        fn references(&self) -> Result<String, String> {
            if self.references_fail.get() {
                return Err("pfctl -s References failed: /dev/pf: Resource busy".to_string());
            }
            let refs = self.refs.borrow();
            if refs.is_empty() {
                return Ok("No pf starter references held\n".to_string());
            }
            let mut out = String::from(
                "TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n",
            );
            for r in refs.iter() {
                out.push_str(&format!(
                    "{:<8} pfctl                        {:<24} 0 days 00:00:00\n",
                    r.pid, r.token
                ));
            }
            Ok(out)
        }
        /// With the messages the macOS runner printed.
        fn release_ref(&self, token: u64) -> Result<(), String> {
            self.released.borrow_mut().push(token);
            if self.release_fails.get() {
                return Err("pfctl -X could not run: Resource temporarily unavailable".to_string());
            }
            if self.release_finds_it_dead.get() {
                return Err("pfctl -X failed: pfctl: pf: token invalid".to_string());
            }
            if !self.running() {
                return Err("pfctl -X failed: pfctl: pf not enabled".to_string());
            }
            let mut refs = self.refs.borrow_mut();
            let Some(i) = refs.iter().position(|r| r.token == token) else {
                return Err("pfctl -X failed: pfctl: pf: token invalid".to_string());
            };
            refs.remove(i);
            Ok(())
        }
        fn record_reference(&self, held: Option<PfRef>) {
            *self.journal.borrow_mut() = held;
        }
        fn record_block(&self, up: bool) {
            assert!(self.is_root(), "only root can reach the record");
            self.block_record.set(up);
            let loaded = block_all_loaded(&self.live.borrow());
            self.record_writes.borrow_mut().push((up, loaded));
        }
    }

    fn inputs() -> Inputs {
        Inputs {
            relay: Some(Ipv4Addr::new(203, 0, 113, 7)),
            control_plane: vec![DOH],
            control_plane_gen: 1,
            euid: 0,
            lan_sharing: false,
        }
    }

    /// The inputs once DoH has learned API's address (generation 2).
    fn inputs_with_api() -> Inputs {
        Inputs {
            control_plane: vec![DOH, API],
            control_plane_gen: 2,
            ..inputs()
        }
    }

    /// pf running our block-all around a tunnel on utun4, as engage leaves it.
    fn engaged() -> (FakePf, PfState) {
        let pf = FakePf::default();
        let mut state = PfState::new();
        state.tunnel = Some("utun4".to_string());
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        (pf, state)
    }

    #[test]
    fn parse_token_reads_pfctl_e_output() {
        let out = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 13889855467069839711\n";
        assert_eq!(parse_token(out), Some(13889855467069839711));
        assert_eq!(parse_token("Token: 42"), Some(42));
        for nothing in [
            "pf enabled",
            "Token : ",
            "Token : abc",
            "Status: Enabled",
            "",
        ] {
            assert_eq!(parse_token(nothing), None, "{nothing:?}");
        }
    }

    #[test]
    fn engage_reports_blocking_once_pf_says_so() {
        let (pf, state) = engaged();
        assert!(state.loaded && state.enforcing);
        assert_eq!(state.token, pf.refs.borrow().first().copied());
        assert_eq!(pf.take_ref_calls.get(), 1);
    }

    /// P1-ks-macos-pf-enable-unverified: the old code took `Ok(_)` from
    /// `pfctl -e` whatever its exit status and stored PF_BLOCKING = true.
    #[test]
    fn a_pf_that_would_not_start_is_not_reported_as_blocking() {
        let pf = FakePf {
            enable_fails: true,
            ..Default::default()
        };
        let mut state = PfState::new();
        let e = state.engage(&pf, &inputs()).unwrap_err();
        assert!(e.contains("not enabled"), "{e}");
        assert!(!state.enforcing, "an inert ruleset is not a block");
        assert!(state.loaded, "...but it is loaded, so a lift is owed");
        assert_eq!(state.token, None);
    }

    #[test]
    fn an_exit_status_of_zero_is_not_taken_as_proof() {
        let pf = FakePf {
            enable_lies: true,
            ..Default::default()
        };
        let mut state = PfState::new();
        assert!(state.engage(&pf, &inputs()).is_err());
        assert!(!state.enforcing);
    }

    #[test]
    fn a_block_all_missing_from_pfs_live_rules_is_not_reported_as_blocking() {
        let pf = FakePf {
            load_lost: true,
            ..Default::default()
        };
        pf.anonymous.set(true);
        let mut state = PfState::new();
        let e = state.engage(&pf, &inputs()).unwrap_err();
        assert!(e.contains("not pf's live ruleset"), "{e}");
        assert!(!state.loaded && !state.enforcing);
    }

    /// pfctl -f is all or nothing, so a failed re-load (a relay move) leaves
    /// the previous block in force — and says so.
    #[test]
    fn a_failed_load_reports_whatever_is_still_in_force() {
        let (held, mut state) = engaged();
        let held = FakePf {
            load_fails: true,
            ..held
        };
        assert!(state.engage(&held, &inputs()).is_err());
        assert!(state.enforcing, "the previous block-all is still loaded");

        let none = FakePf {
            load_fails: true,
            ..Default::default()
        };
        let mut state = PfState::new();
        assert!(state.engage(&none, &inputs()).is_err());
        assert!(!state.loaded);
        assert_eq!(none.take_ref_calls.get(), 0, "nothing loaded, no reference");
    }

    // ── P2-3: pf is reference-counted ──────────────────────────────────

    /// Even on a pf someone else is running, we take our OWN reference, and
    /// our teardown drops only that one — their pf keeps running.
    #[test]
    fn a_running_pf_gets_our_own_reference_and_keeps_theirs() {
        let pf = FakePf::default();
        pf.anonymous.set(true);
        let mut state = PfState::new();
        assert_eq!(state.engage(&pf, &inputs()), Ok(()));
        assert_eq!(pf.take_ref_calls.get(), 1, "always our own -E");
        let ours = state.token.unwrap();

        assert_eq!(state.disengage(&pf), Ok(()));
        assert_eq!(*pf.released.borrow(), vec![ours.token], "only our token");
        assert!(pf.running(), "their pf is not ours to stop");
    }

    /// The race the anonymous `-e` lost: a third party's `-X` cannot stop
    /// the pf our block depends on, because we hold a reference of our own.
    #[test]
    fn another_tools_release_does_not_stop_our_block() {
        let pf = FakePf::default();
        let theirs = pf.third_party_takes_a_ref();
        let mut state = PfState::new();
        state.engage(&pf, &inputs()).unwrap();
        pf.third_party_releases(theirs);
        assert!(pf.running());
        assert!(Observed::read(&pf).unwrap().enforcing());
    }

    #[test]
    fn a_reference_we_hold_is_not_doubled() {
        let (pf, mut state) = engaged();
        state.engage(&pf, &inputs()).unwrap();
        state.engage(&pf, &inputs()).unwrap();
        assert_eq!(pf.take_ref_calls.get(), 1);
        assert_eq!(pf.refs.borrow().len(), 1);
    }

    #[test]
    fn the_watchdog_leaves_a_healthy_block_alone() {
        let (pf, mut state) = engaged();
        let loads = pf.loads.get();
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert_eq!(pf.loads.get(), loads, "nothing re-loaded");
        assert!(state.enforcing);
    }

    /// Another tool's `pfctl -d` stops pf for everyone and kills our token.
    /// The watchdog notices and re-engages with a NEW reference.
    #[test]
    fn the_watchdog_restores_a_block_another_tool_disabled() {
        let (pf, mut state) = engaged();
        let old = state.token.unwrap();
        pf.third_party_disables();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(state.enforcing && pf.running());
        assert_ne!(state.token, Some(old), "the dead token was replaced");
        assert!(
            pf.released.borrow().is_empty(),
            "a dead token is not released"
        );
    }

    /// ...and a block-all replaced by another tool's `pfctl -f`.
    #[test]
    fn the_watchdog_restores_a_block_another_tool_replaced() {
        let (pf, mut state) = engaged();
        pf.load_default().unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(block_all_loaded(&pf.rules().unwrap()));
    }

    /// Kill switch off with a block still held: that is a lift that failed
    /// earlier, so the watchdog retries the LIFT, never the block.
    #[test]
    fn the_watchdog_retries_an_owed_lift_when_the_kill_switch_is_off() {
        let (pf, mut state) = engaged();
        state.wanted = false;
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(!state.loaded && !pf.running());
    }

    /// N1: the give-up lifts but leaves KILLSWITCH_ENABLED set. A give-up
    /// lift that FAILED must still be retried — it used to look wanted.
    #[test]
    fn a_failed_give_up_lift_is_retried_by_the_watchdog() {
        let (pf, mut state) = engaged();
        let stuck = FakePf {
            default_fails: true,
            flush_fails: true,
            ..pf
        };
        assert!(state.disengage(&stuck).is_err(), "the give-up's lift fails");
        assert!(state.loaded && !state.wanted);
        let pf = FakePf {
            default_fails: false,
            flush_fails: false,
            ..stuck
        };
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(!state.loaded);
        assert!(!block_all_loaded(&pf.rules().unwrap()));
    }

    /// N1: after that failed lift the user clears pf themselves
    /// (`pfctl -f /etc/pf.conf`). The watchdog must not put the block back.
    #[test]
    fn the_watchdog_never_reimposes_a_block_nobody_wants() {
        let (pf, mut state) = engaged();
        let stuck = FakePf {
            default_fails: true,
            flush_fails: true,
            ..pf
        };
        assert!(state.disengage(&stuck).is_err());
        let pf = FakePf {
            default_fails: false,
            flush_fails: false,
            ..stuck
        };
        pf.load_default().unwrap();
        let loads = pf.loads.get();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(!block_all_loaded(&pf.rules().unwrap()), "not re-imposed");
        assert_eq!(pf.loads.get(), loads, "no block-all loaded");
        assert!(!state.loaded);
    }

    /// N2: turning the kill switch off lifts a block that is LOADED, even
    /// when pf is not enforcing it — the lock-free status read missed this.
    #[test]
    fn turning_the_kill_switch_off_lifts_a_loaded_block_even_if_inert() {
        let (pf, mut state) = engaged();
        // pf stopped under us: the block-all is still loaded, nothing is
        // enforced, and the status says so.
        pf.third_party_disables();
        state.enforcing = false;
        assert_eq!(state.lift_if_loaded(&pf), Ok(true));
        assert!(!state.loaded && !state.wanted);
        assert!(!block_all_loaded(&pf.rules().unwrap()));
        // The `pfctl -d` killed our token: forgotten, journal and all.
        assert_eq!(state.token, None);
        assert_eq!(*pf.journal.borrow(), None);
    }

    #[test]
    fn turning_the_kill_switch_off_with_nothing_loaded_touches_nothing() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        state.wanted = true;
        assert_eq!(state.lift_if_loaded(&pf), Ok(false));
        assert!(!state.wanted);
        assert_eq!(pf.loads.get(), 0);
    }

    /// N1: a re-load (a new tunnel, a new control-plane address) of a block
    /// nobody wants retries the lift rather than re-imposing the block.
    #[test]
    fn a_reload_of_an_unwanted_block_retries_the_lift() {
        let (pf, mut state) = engaged();
        state.wanted = false;
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun9"), Ok(()));
        assert!(!state.loaded && !block_all_loaded(&pf.rules().unwrap()));
    }

    #[test]
    fn the_watchdog_ignores_a_block_it_does_not_hold() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert_eq!(pf.loads.get(), 0);
    }

    // ── A wanted block that did not load is asked for again ────────────

    /// pf refuses the block-all, and nothing else, from here on.
    fn refusing(pf: FakePf) -> FakePf {
        FakePf {
            refuses: Some(BLOCK_ANCHOR),
            ..pf
        }
    }

    /// The same pf once it takes the block-all again.
    fn willing(pf: FakePf) -> FakePf {
        FakePf {
            refuses: None,
            ..pf
        }
    }

    /// A kill switch that is armed and whose first load failed: with the IPv6
    /// leak block of a session up, or with nothing up.
    fn never_up(ipv6: bool) -> (FakePf, PfState) {
        let (pf, mut state) = if ipv6 {
            ipv6_only()
        } else {
            (FakePf::default(), PfState::new())
        };
        let pf = refusing(pf);
        assert!(state.activate(&pf, &inputs(), true).is_err());
        assert!(state.wanted && !state.loaded, "wanted, and not there");
        assert!(!block_all_loaded(&pf.rules().unwrap()));
        (pf, state)
    }

    /// The first load of a connection failed: the next pass asks again.
    #[test]
    fn a_block_whose_first_load_failed_goes_up_on_the_next_pass() {
        for ipv6 in [false, true] {
            let (pf, mut state) = never_up(ipv6);
            let pf = willing(pf);
            assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())), "{ipv6}");
            assert!(state.loaded && state.enforcing && pf.running(), "{ipv6}");
            assert!(block_all_loaded(&pf.rules().unwrap()), "{ipv6}");
            // Up and healthy: left alone, with one reference of ours.
            let loads = pf.loads.get();
            assert_eq!(state.watchdog(&pf, inputs, 1), None, "{ipv6}");
            assert_eq!(pf.loads.get(), loads, "{ipv6}");
            assert_eq!(pf.refs.borrow().len(), 1, "{ipv6}");
        }
    }

    /// Another tool replaced the block, and the load that repairs it failed.
    #[test]
    fn a_block_whose_repair_failed_is_asked_for_again() {
        let (pf, mut state) = engaged();
        let pf = refusing(pf);
        pf.load_default().unwrap();
        assert!(matches!(state.watchdog(&pf, inputs, 1), Some(Err(_))));
        assert!(state.wanted && !state.loaded);
        let pf = willing(pf);
        for _ in 0..4 {
            let _ = state.watchdog(&pf, inputs, 1);
        }
        assert!(state.enforcing, "back within four passes");
        assert_eq!(tunnel_permits(&pf.rules().unwrap()), ["utun4"]);
    }

    /// A pf that goes on refusing is asked again and again, at most four
    /// passes apart, and not on every pass.
    #[test]
    fn a_pf_that_goes_on_refusing_is_asked_at_a_steady_pace() {
        let (pf, mut state) = never_up(false);
        let (mut asked, mut quiet) = (0, 0);
        for pass in 1..=40 {
            let loads = pf.loads.get();
            let _ = state.watchdog(&pf, inputs, 1);
            assert!(!state.enforcing, "pass {pass}: nothing is up");
            match pf.loads.get() - loads {
                0 => quiet += 1,
                n => {
                    assert_eq!(n, 1, "pass {pass}: one load is enough");
                    (asked, quiet) = (asked + 1, 0);
                }
            }
            assert!(quiet < 4, "pass {pass}: forgotten");
        }
        assert!(asked <= 14, "asked {asked} times in 40 passes");
        // However long it took, it goes up once pf takes it.
        let pf = willing(pf);
        for _ in 0..4 {
            let _ = state.watchdog(&pf, inputs, 1);
        }
        assert!(state.enforcing && block_all_loaded(&pf.rules().unwrap()));
    }

    /// The pace, exactly: the next pass, then 1, 2 and 4 passes apart. The
    /// loads of a streak are counted, so the log has one error for it.
    #[test]
    fn a_refused_block_is_counted_and_asked_for_further_apart() {
        let (pf, mut state) = never_up(true);
        let mut asked = Vec::new();
        for pass in 1..=16 {
            let before = state.again.failed;
            let result = state.watchdog(&pf, inputs, 1);
            if state.again.failed == before {
                assert_eq!(result, None, "pass {pass}: the IPv6 block is in force");
            } else {
                assert!(matches!(result, Some(Err(_))), "pass {pass}");
                asked.push((pass, state.again.failed));
            }
        }
        assert_eq!(asked, [(1, 1), (2, 2), (4, 3), (8, 4), (12, 5), (16, 6)]);
    }

    /// The load that was to put a replaced block back opens a streak, and a
    /// block that is given up, or up, ends it: the next one starts at once and
    /// is an error again.
    #[test]
    fn a_streak_ends_with_the_block_given_up_or_up() {
        let (pf, mut state) = engaged();
        let pf = refusing(pf);
        pf.load_default().unwrap();
        let _ = state.watchdog(&pf, inputs, 1);
        assert_eq!(state.again.failed, 1, "the repair is the first");
        for _ in 0..3 {
            let _ = state.watchdog(&pf, inputs, 1);
        }
        assert_eq!(state.again.failed, 3);
        assert_eq!(state.lift_if_loaded(&pf), Ok(false));
        assert_eq!(state.again, Again::new(), "given up");

        assert!(state.activate(&pf, &inputs(), true).is_err());
        let _ = state.watchdog(&pf, inputs, 1);
        assert_eq!(state.again.failed, 1, "at once");
        let pf = willing(pf);
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        assert_eq!(state.again, Again::new(), "up");
    }

    /// A ruleset of an earlier run that could not be removed at the start is
    /// cleaned away later, but not while a block is wanted: that block takes
    /// its place.
    #[test]
    fn a_wanted_block_is_not_cleaned_away_with_an_old_one() {
        let stuck = stuck_block_all();
        let mut state = PfState::new();
        assert!(matches!(state.reconcile(&stuck), Some(Err(_))));
        let pf = refusing(unstuck(stuck));
        assert!(state.activate(&pf, &inputs(), true).is_err());
        assert!(state.stale && state.wanted);
        let _ = state.watchdog(&pf, inputs, 1);
        assert!(state.wanted && block_all_loaded(&pf.rules().unwrap()));
        assert_eq!(state.again, Again::new(), "a block of ours is up");
        let pf = willing(pf);
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(state.enforcing && !state.stale);
    }

    /// Nothing comes back once it is not wanted, whichever way it was given up.
    #[test]
    fn a_block_given_up_while_it_waits_stays_away() {
        type GiveUp = fn(&mut PfState, &FakePf);
        let ways: [(&str, GiveUp); 2] = [
            ("the switch", |s, pf| {
                assert_eq!(s.lift_if_loaded(pf), Ok(false));
            }),
            ("the button", |s, pf| {
                assert_eq!(s.disengage(pf), Ok(()));
            }),
        ];
        for (what, give_up) in ways {
            for ipv6 in [false, true] {
                // Given up before the first pass, or after a few of them.
                for passes in [0, 1, 2, 5] {
                    let (pf, mut state) = never_up(ipv6);
                    for _ in 0..passes {
                        let _ = state.watchdog(&pf, inputs, 1);
                    }
                    let pf = willing(pf);
                    give_up(&mut state, &pf);
                    let loads = pf.loads.get();
                    for _ in 0..12 {
                        assert_eq!(state.watchdog(&pf, inputs, 1), None, "{what}");
                    }
                    assert_eq!(pf.loads.get(), loads, "{what}, {ipv6}, {passes}");
                    assert!(!block_all_loaded(&pf.rules().unwrap()), "{what}");
                    assert!(!state.wanted && !state.loaded, "{what}");
                }
            }
        }
    }

    /// The same for the block a start put back (MR-3329). Another VPN loaded
    /// its rules in the moment between our look at pf and our load, so the
    /// block is recorded as wanted and not loaded: theirs stay.
    #[test]
    fn a_held_block_that_someone_replaced_is_not_asked_for_again() {
        let theirs = "block drop all\npass out on utun9 all flags S/SA keep state";
        let (pf, mut state) = held_over();
        *pf.live.borrow_mut() = theirs.to_string();
        (state.loaded, state.enforcing) = (false, false);
        assert!(state.wanted && state.held_over);
        for pass in 1..=12 {
            let _ = state.watchdog(&pf, inputs_at_start, 1);
            assert_eq!(*pf.live.borrow(), theirs, "pass {pass}");
        }
        assert!(!state.enforcing);
    }

    /// While the block waits, the IPv6 leak block is all the session has, so
    /// it is looked after on every pass, those that ask for the block too.
    #[test]
    fn the_ipv6_block_is_still_watched_while_the_block_waits() {
        let (pf, mut state) = never_up(true);
        for pass in 1..=12 {
            // Another tool's `pfctl -f` or `pfctl -d`.
            if pass % 2 == 0 {
                pf.load_default().unwrap();
            } else {
                pf.third_party_disables();
            }
            let _ = state.watchdog(&pf, inputs, 1);
            let rules = pf.rules().unwrap();
            assert!(marker_loaded(&rules), "pass {pass}: {rules}");
            assert!(pf.running(), "pass {pass}");
            assert!(!state.loaded && state.wanted, "pass {pass}");
        }
    }

    // ── P2-2: a read that fails is not an answer ───────────────────────

    #[test]
    fn an_unreadable_pf_after_engaging_counts_as_in_force() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        pf.unreadable.set(true);
        let e = state.engage(&pf, &inputs()).unwrap_err();
        assert!(e.contains("could not be read back"), "{e}");
        assert!(
            state.loaded && state.enforcing,
            "unknown is not 'not blocking'"
        );
    }

    /// pf for a process that is not root: every read is refused.
    fn refused_pf() -> FakePf {
        FakePf {
            not_root: true,
            unreadable: Cell::new(true),
            ..Default::default()
        }
    }

    /// MR-3239: a disarm in a start without root. No block is recorded, so
    /// the status shows none, updates go on and the watchdog has nothing to
    /// lift; and pf is not asked.
    #[test]
    fn a_disarm_without_root_is_unknown_not_blocking() {
        let pf = refused_pf();
        let mut state = PfState::new();
        let e = state.disengage(&pf).unwrap_err();
        assert!(e.starts_with(PF_UNCHECKED), "{e}");
        assert!(e.contains("administrator") && e.contains("unknown"), "{e}");
        // The command that shows it is for the log, once a start.
        assert!(!e.contains("pfctl"), "{e}");
        assert!(!state.loaded && !state.enforcing && !state.stale);
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert_eq!((pf.asked.get(), pf.loads.get()), (0, 0));
        assert_eq!((pf.flush_calls.get(), pf.take_ref_calls.get()), (0, 0));
    }

    /// MR-3239 leaves a run that holds something of ours alone. None does
    /// without root today; if one ever did, unknown is blocking.
    #[test]
    fn without_root_something_of_ours_held_still_counts_as_blocking() {
        for (loaded, stale, ipv6_baseline) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            let pf = refused_pf();
            let mut state = PfState::new();
            state.loaded = loaded;
            state.stale = stale;
            state.ipv6_baseline = ipv6_baseline;
            let e = state.disengage(&pf).unwrap_err();
            assert!(e.contains("still in force"), "{e}");
            assert!(state.loaded && state.enforcing);
        }
    }

    /// As root a refused read is not "unknown" (P2-2), also when nothing is
    /// recorded as held. The path that needs it: the tunnel's stop gives up
    /// the IPv6 leak block ([`PfState::ipv6_off`]) before the disarm, and pf
    /// takes neither the restore nor a read. The lift stays owed, and the
    /// watchdog's next pass lands it.
    #[test]
    fn as_root_a_refused_read_counts_as_blocking_with_nothing_held() {
        let mut pf = FakePf {
            default_fails: true,
            ..Default::default()
        };
        let mut state = PfState::new();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        pf.unreadable.set(true);
        state.ipv6_off(&pf, false);
        assert!(!state.loaded && !state.stale && !state.ipv6_baseline);
        let e = state.disengage(&pf).unwrap_err();
        assert!(e.contains("still in force"), "{e}");
        assert!(state.loaded && state.enforcing);
        pf.default_fails = false;
        pf.unreadable.set(false);
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(!state.loaded && !state.enforcing);
        assert!(!pf.rules().unwrap().contains("inet6"));
    }

    #[test]
    fn an_unreadable_pf_after_a_teardown_counts_as_still_blocking() {
        let (pf, mut state) = engaged();
        pf.unreadable.set(true);
        let e = state.disengage(&pf).unwrap_err();
        assert!(e.contains("still in force"), "{e}");
        assert!(
            state.loaded,
            "the lift must stay owed, so the next one retries"
        );
        assert!(
            state.token.is_some(),
            "our reference is not dropped on a guess"
        );
    }

    // ── P1-ks-macos-linux-deactivate-swallows-errors (macOS half) ──────

    #[test]
    fn a_teardown_that_landed_clears_the_flag_and_drops_our_reference() {
        let (pf, mut state) = engaged();
        assert_eq!(state.disengage(&pf), Ok(()));
        assert!(!state.loaded && !state.enforcing);
        assert_eq!(state.token, None);
        assert!(!pf.running(), "nobody else needed pf");
    }

    /// The IPv6 fallback failing must keep the block-all (fail-safe, and it
    /// still permits the tunnel) — never flush it, which would reopen the
    /// IPv6 leak for the rest of the session.
    #[test]
    fn a_failed_ipv6_fallback_keeps_the_block_and_never_flushes() {
        let (pf, mut state) = engaged();
        state.ipv6_baseline = true;
        let pf = FakePf {
            load_fails: true,
            ..pf
        };
        let e = state.disengage(&pf).unwrap_err();
        assert!(
            e.contains("still loaded") && e.contains("IPv6 leak block failed"),
            "{e}"
        );
        assert!(state.loaded && state.enforcing);
        assert_eq!(pf.flush_calls.get(), 0);
        assert!(
            state.token.is_some() && pf.running(),
            "the block is still wanted"
        );
    }

    /// P2-2: `/etc/pf.conf` failing to load used to be a warning and a
    /// "deactivated". The session is over, so the block-all is flushed — and
    /// the flush is read back like everything else.
    #[test]
    fn a_failed_restore_falls_back_to_flushing_and_is_verified() {
        let (pf, mut state) = engaged();
        let pf = FakePf {
            default_fails: true,
            ..pf
        };
        assert_eq!(state.disengage(&pf), Ok(()));
        assert_eq!(pf.flush_calls.get(), 1);
        assert!(!state.loaded);
        assert_eq!(state.token, None, "a flushed lift drops our reference too");
        assert!(!pf.running());

        let (pf, mut state) = engaged();
        let pf = FakePf {
            default_fails: true,
            flush_fails: true,
            ..pf
        };
        let e = state.disengage(&pf).unwrap_err();
        assert!(
            e.contains("still loaded") && e.contains("/etc/pf.conf"),
            "{e}"
        );
        assert!(
            state.loaded && state.enforcing,
            "the restore error is not swallowed"
        );
        assert!(state.token.is_some());
    }

    /// P2-2: a disabled pf still HOLDING the block-all is not a finished
    /// teardown — the next `pfctl -E`, ours or anyone's, blocks everything.
    #[test]
    fn a_block_all_left_in_a_disabled_pf_is_not_a_finished_teardown() {
        // Not enforcing, so not "blocking" — but still loaded, so the lift
        // goes on: the block-all is flushed and THAT is read back.
        let (pf, mut state) = engaged();
        pf.third_party_disables();
        let pf = FakePf {
            default_fails: true,
            ..pf
        };
        assert_eq!(state.disengage(&pf), Ok(()));
        assert_eq!(
            pf.flush_calls.get(),
            1,
            "a disabled pf is no reason to stop"
        );
        assert!(!block_all_loaded(&pf.rules().unwrap()));
        assert!(!state.loaded);

        // And when even the flush fails, the lift stays owed.
        let (pf, mut state) = engaged();
        pf.third_party_disables();
        let pf = FakePf {
            default_fails: true,
            flush_fails: true,
            ..pf
        };
        assert!(state.disengage(&pf).is_err());
        assert!(state.loaded, "a lift is still owed");
        assert!(!state.enforcing, "but nothing is being enforced right now");
    }

    // ── F-001 baseline ─────────────────────────────────────────────────

    #[test]
    fn the_ipv6_baseline_is_loaded_enforced_and_lifted() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert!(pf.rules().unwrap().contains("inet6") && pf.running());
        // The kill switch engages and lifts back onto the baseline,
        // keeping the one reference.
        state.engage(&pf, &inputs()).unwrap();
        assert_eq!(state.disengage(&pf), Ok(()));
        assert!(pf.rules().unwrap().contains("inet6"), "baseline retained");
        assert!(pf.running());
        assert_eq!(pf.take_ref_calls.get(), 1);
        state.ipv6_off(&pf, false);
        assert!(!pf.rules().unwrap().contains("inet6"));
        assert!(!pf.running(), "our reference was the only one");
    }

    #[test]
    fn an_ipv6_baseline_pf_will_not_enforce_is_refused_not_claimed() {
        let pf = FakePf {
            enable_fails: true,
            ..Default::default()
        };
        let mut state = PfState::new();
        let e = state.ipv6_on(&pf).unwrap_err();
        assert!(e.contains("not enabled"), "{e}");
        assert!(!state.ipv6_baseline, "no claim we could not honour");
        assert!(
            !pf.rules().unwrap().contains("inet6"),
            "nor a half-loaded baseline"
        );
    }

    /// While the block-all owns the ruleset it already denies IPv6: the
    /// baseline is only recorded, and released without touching pf.
    #[test]
    fn the_baseline_defers_to_a_loaded_block_all() {
        let (pf, mut state) = engaged();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert!(block_all_loaded(&pf.rules().unwrap()));
        state.ipv6_off(&pf, false);
        assert!(block_all_loaded(&pf.rules().unwrap()));
        assert!(state.loaded && state.token.is_some());
    }

    // ── MR-782: the leak block held across a server switch ─────────────

    /// pf keeps IPv6 contained: running, with the block-all or our IPv6 leak
    /// block as its ruleset.
    fn ipv6_contained(pf: &FakePf) -> bool {
        let rules = pf.rules().unwrap();
        pf.running()
            && (block_all_loaded(&rules) || (marker_loaded(&rules) && rules.contains("inet6")))
    }

    /// MR-782, kill switch OFF: a server switch as the manager runs it — the
    /// hold (an `ipv6_on`) before the old tunnel's teardown, whose
    /// `ipv6_off` it holds, then the new tunnel's `ipv6_on` — keeps IPv6
    /// contained after every step, on the one pf reference. The old teardown
    /// loaded /etc/pf.conf before the new tunnel put the block back.
    #[test]
    fn a_switch_holds_the_ipv6_block_through_the_old_tunnels_teardown() {
        let (pf, mut state) = ipv6_only();
        assert_eq!(state.ipv6_hold(&pf), Ok(()), "the hold");
        assert!(ipv6_contained(&pf));
        state.ipv6_off(&pf, true);
        assert!(
            ipv6_contained(&pf),
            "the old tunnel's teardown lifted the held block: {}",
            pf.rules().unwrap()
        );
        assert_eq!(state.ipv6_on(&pf), Ok(()), "the new tunnel's start");
        assert!(ipv6_contained(&pf));
        assert_eq!(pf.take_ref_calls.get(), 1, "one reference, kept throughout");

        // The new session ends as any other: unheld, its teardown lifts it.
        state.ipv6_off(&pf, false);
        assert!(!pf.rules().unwrap().contains("inet6"));
        assert!(!pf.running());
    }

    /// MR-782, kill switch ON: the block-all is loaded for the whole session
    /// and stays through the switch (the old utun's permit leaves with the old
    /// tunnel), and the held leak block stays recorded as the baseline, so a
    /// kill-switch lift during the switch lands on it, not on /etc/pf.conf.
    #[test]
    fn with_the_kill_switch_on_a_switch_keeps_the_block_all_and_the_ipv6_baseline() {
        let (pf, mut state) = engaged();
        assert_eq!(state.ipv6_on(&pf), Ok(()), "session A's leak block");
        assert_eq!(state.ipv6_hold(&pf), Ok(()), "the hold");
        assert_eq!(state.tunnel_down(&pf, &inputs(), "utun4"), Ok(()));
        state.ipv6_off(&pf, true);
        assert!(state.enforcing && block_all_loaded(&pf.rules().unwrap()));
        assert!(
            state.ipv6_baseline,
            "the old tunnel's teardown dropped the held baseline"
        );

        // The kill switch turned off before the new tunnel is up: IPv6 stays
        // contained by the leak block it falls back to.
        assert_eq!(state.disengage(&pf), Ok(()));
        let rules = pf.rules().unwrap();
        assert!(marker_loaded(&rules) && rules.contains("inet6"), "{rules}");
        assert!(ipv6_contained(&pf));
    }

    /// A plain Disconnect is what the user asked for: unheld, the tunnel's
    /// teardown lifts the leak block, as it always did.
    #[test]
    fn an_unheld_teardown_still_lifts_the_ipv6_block() {
        let (pf, mut state) = ipv6_only();
        state.ipv6_off(&pf, false);
        assert!(!state.ipv6_baseline);
        assert!(!pf.rules().unwrap().contains("inet6"));
        assert!(!pf.running());
    }

    /// MR-782, a switch that FAILS, kill switch OFF: the hold, the old
    /// tunnel's held teardown, then — the hold released before the new
    /// tunnel's start — that start's unwind, or the manager's failure lift,
    /// as an unheld `ipv6_off`. It lands where a Disconnect lands:
    /// /etc/pf.conf loaded and our pf reference released. A lift the hold
    /// still covered would leave IPv6 blocked with no session to lift it.
    #[test]
    fn a_failed_switch_lifts_the_held_ipv6_block_once_the_hold_is_released() {
        let (pf, mut state) = ipv6_only();
        assert_eq!(state.ipv6_hold(&pf), Ok(()), "the hold");
        state.ipv6_off(&pf, true);
        assert!(ipv6_contained(&pf), "the old tunnel's teardown is held");

        state.ipv6_off(&pf, false);
        assert!(!state.ipv6_baseline);
        assert_eq!(pf.rules().unwrap(), pf_prints(STOCK_PF_CONF));
        assert!(
            state.token.is_none() && !pf.running(),
            "our reference is released"
        );
        assert_eq!(pf.take_ref_calls.get(), 1);
    }

    /// MR-782, review N1: the hold leaves a recorded leak block exactly as it
    /// is — no re-load — so a pfctl that would fail now cannot lift it. The
    /// hold used to re-load it through `ipv6_on`, whose failure puts
    /// /etc/pf.conf back and drops our reference: IPv6 was open while the
    /// old session was still up, and through its teardown.
    #[test]
    fn the_hold_never_reloads_a_recorded_ipv6_block() {
        let (mut pf, mut state) = ipv6_only();
        let (loads, rules) = (pf.loads.get(), pf.rules().unwrap());
        pf.load_fails = true;

        assert_eq!(state.ipv6_hold(&pf), Ok(()), "the hold");
        assert_eq!(pf.loads.get(), loads, "re-loaded");
        assert_eq!(pf.rules().unwrap(), rules);
        assert!(state.ipv6_baseline && state.token.is_some());
        assert!(ipv6_contained(&pf));

        // The old tunnel's held teardown changes nothing either.
        state.ipv6_off(&pf, true);
        assert!(ipv6_contained(&pf));
        assert_eq!(pf.take_ref_calls.get(), 1);
    }

    /// With the block-all loaded and no baseline recorded yet, the hold
    /// records it, as a start does: the block-all already denies IPv6, and a
    /// kill-switch lift during the switch lands on the leak block.
    #[test]
    fn under_the_block_all_the_hold_records_the_ipv6_baseline() {
        let (pf, mut state) = engaged();
        let loads = pf.loads.get();
        assert_eq!(state.ipv6_hold(&pf), Ok(()), "the hold");
        assert!(state.ipv6_baseline);
        assert_eq!(pf.loads.get(), loads);
        assert!(ipv6_contained(&pf));
    }

    /// With nothing recorded (no session had put the block up), the hold
    /// installs it as a start would, on one pf reference.
    #[test]
    fn with_no_ipv6_baseline_the_hold_installs_the_block() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.ipv6_hold(&pf), Ok(()), "the hold");
        assert!(state.ipv6_baseline);
        assert!(ipv6_contained(&pf));
        assert_eq!(pf.take_ref_calls.get(), 1);
    }

    // ── MR-2135: DNS held across a server switch ───────────────────────

    fn exempt(endpoint: &str, sharing: bool) -> DnsHoldExempt {
        let dns = [
            "192.168.1.2".to_string(),
            "fd00::53".to_string(),
            "9.9.9.9".to_string(),
        ];
        crate::vpn::dns_hold::dns_hold_exempt(endpoint, &dns, sharing)
    }

    fn holds_dns(pf: &FakePf) -> bool {
        dns_hold_loaded(&pf.rules().unwrap())
    }

    #[test]
    fn the_hold_drops_dns_to_all_but_the_relay_and_the_lan_resolvers() {
        let r = dns_hold_rules(&exempt("203.0.113.9:51820", true));
        assert_eq!(
            r,
            "anchor \"com.birdo.vpn.dnshold\"\n\
             table <birdo_dns_hold_exempt> const { 203.0.113.9, 192.168.1.2, fd00::53 }\n\
             block drop out quick proto { udp tcp } to ! <birdo_dns_hold_exempt> port { 53 853 }\n"
        );
    }

    /// Sharing off: the LAN name ports are held too, and no LAN resolver is
    /// let through. A hostname relay is resolved later, over DoH, so with
    /// nothing exempt there is no table at all.
    #[test]
    fn with_nothing_exempt_the_hold_has_no_table() {
        let r = dns_hold_rules(&exempt("relay.example.net:51820", false));
        assert_eq!(
            r,
            "anchor \"com.birdo.vpn.dnshold\"\n\
             block drop out quick proto { udp tcp } to any port { 53 853 137 5353 5355 }\n"
        );
    }

    /// The hold only blocks: an exempt query is not passed, it falls through
    /// to the leak block's own rules as before (an exempt IPv6 address that
    /// is not link-local still meets `block return out quick inet6 all`).
    #[test]
    fn the_hold_passes_nothing_and_names_no_family() {
        for (endpoint, sharing) in [
            ("203.0.113.9:53", true),
            ("[2001:db8::7]:51820", false),
            ("relay.example.net:51820", true),
        ] {
            let r = dns_hold_rules(&exempt(endpoint, sharing));
            for line in r.lines() {
                assert!(
                    line.starts_with("anchor ")
                        || line.starts_with("table ")
                        || line.starts_with("block drop out quick proto { udp tcp } to "),
                    "{line}"
                );
                assert!(!line.contains("inet"), "{line}");
            }
        }
    }

    /// Ahead of every filter anchor (Apple's, which macOS fills at run time,
    /// and our empty marker) and of the link-local pass; after the scrub,
    /// nat, rdr and dummynet anchors pf wants first. The rest of the file is
    /// unchanged.
    #[test]
    fn the_hold_goes_ahead_of_every_filter_anchor_and_changes_nothing_else() {
        let hold = dns_hold_rules(&exempt("203.0.113.9:51820", false));
        for baseline in [IPV6_RULESET_FULL, IPV6_RULESET_MINIMAL] {
            let held = with_dns_hold(baseline, &hold);
            let lines: Vec<&str> = held.lines().collect();
            let at = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix));
            let hold_at = at("anchor \"com.birdo.vpn.dnshold\"").expect("the hold");
            let block_at = at("block drop out quick").expect("its rule");
            // Its anchor, the table of what it lets through, its rule.
            assert!(lines[hold_at + 1].starts_with("table <birdo_dns_hold_exempt>"));
            assert_eq!(block_at, hold_at + 2, "{held}");
            for (i, line) in lines.iter().enumerate() {
                let filter_anchor = line.starts_with("anchor \"") && i != hold_at;
                if filter_anchor || line.starts_with("pass ") {
                    assert!(i > block_at, "{line} is ahead of the hold:\n{held}");
                }
                for first in [
                    "scrub-anchor",
                    "nat-anchor",
                    "rdr-anchor",
                    "dummynet-anchor",
                ] {
                    if line.starts_with(first) {
                        assert!(i < hold_at, "{line} must stay first:\n{held}");
                    }
                }
            }
            let rest: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|l| !hold.lines().any(|h| h == *l))
                .collect();
            assert_eq!(rest, baseline.lines().collect::<Vec<_>>());
            assert_eq!(held.matches(hold.as_str()).count(), 1, "{held}");

            let printed = pf_prints(&held);
            assert!(dns_hold_loaded(&printed) && marker_loaded(&printed));
            assert!(!block_all_loaded(&printed));
            assert!(!dns_hold_loaded(&pf_prints(baseline)));
        }
    }

    /// A ruleset without an anchor line gets the hold at its end, never none.
    #[test]
    fn a_ruleset_without_an_anchor_still_gets_the_hold() {
        let hold = dns_hold_rules(&exempt("203.0.113.9:51820", false));
        let plain = "scrub in all\npass quick on lo0 all\n";
        assert_eq!(with_dns_hold(plain, &hold), format!("{plain}{hold}"));
    }

    /// The marker anchors are told apart exactly.
    #[test]
    fn the_hold_marker_is_its_own() {
        assert!(dns_hold_loaded("anchor \"com.birdo.vpn.dnshold\" all"));
        assert!(!dns_hold_loaded("anchor \"com.birdo.vpn\" all"));
        assert!(!marker_loaded("anchor \"com.birdo.vpn.dnshold\" all"));
        assert!(!block_all_loaded("anchor \"com.birdo.vpn.dnshold\" all"));
    }

    /// Kill switch OFF, a switch as the manager runs it: the IPv6 hold, the
    /// DNS hold, the old tunnel's held teardown, the new tunnel's start
    /// (which re-loads the leak block), the release. DNS is held from the
    /// DNS hold to the release, IPv6 contained throughout, one reference.
    #[test]
    fn a_switch_holds_dns_in_the_leak_block_until_the_release() {
        let (pf, mut state) = ipv6_only();
        assert_eq!(state.ipv6_hold(&pf), Ok(()));
        assert!(!holds_dns(&pf));
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        assert!(holds_dns(&pf) && ipv6_contained(&pf));

        state.ipv6_off(&pf, true);
        assert!(holds_dns(&pf), "the old tunnel's teardown lifted the hold");
        assert_eq!(state.ipv6_on(&pf), Ok(()), "the new tunnel's start");
        assert!(holds_dns(&pf), "the new start's re-load dropped the hold");

        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(!holds_dns(&pf) && ipv6_contained(&pf));
        assert_eq!(state.dns_hold, None);
        assert_eq!(pf.take_ref_calls.get(), 1);
    }

    /// Kill switch ON: the block-all drops DNS already, so the hold is only
    /// recorded, and a lift during the switch lands on the leak block WITH
    /// the hold; the release then takes it out.
    #[test]
    fn under_the_block_all_a_lift_lands_on_the_hold() {
        let (pf, mut state) = engaged();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        let loads = pf.loads.get();
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        assert_eq!(pf.loads.get(), loads, "the block-all was re-loaded");
        assert!(block_all_loaded(&pf.rules().unwrap()));

        assert_eq!(state.disengage(&pf), Ok(()));
        assert!(holds_dns(&pf) && ipv6_contained(&pf));
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(!holds_dns(&pf) && ipv6_contained(&pf));
    }

    /// Released while the block-all owns pf: nothing to take out, and a
    /// later lift renders no hold.
    #[test]
    fn a_hold_released_under_the_block_all_is_gone_from_every_later_load() {
        let (pf, mut state) = engaged();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        let loads = pf.loads.get();
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert_eq!(pf.loads.get(), loads);
        assert_eq!(state.disengage(&pf), Ok(()));
        assert!(!holds_dns(&pf) && ipv6_contained(&pf));
    }

    /// The same while pf cannot be read. The leak block is not loaded over the
    /// block-all then: it drops IPv6 and the hold's traffic only, so the rest
    /// would go out beside the tunnel with the kill switch on.
    #[test]
    fn a_hold_released_under_an_unread_block_all_leaves_it_in_force() {
        let (pf, mut state) = engaged();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        pf.unreadable.set(true);
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(block_all_loaded(&pf.live.borrow()), "replaced");
        assert!(state.loaded && state.dns_hold.is_none());
    }

    /// A late release of an older hold (a cancelled switch's guard, run on
    /// the runtime) leaves a newer one alone.
    #[test]
    fn an_older_holds_late_release_leaves_a_newer_hold_alone() {
        let (pf, mut state) = ipv6_only();
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 2),
            Ok(())
        );
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(holds_dns(&pf));
        assert_eq!(state.dns_hold_off(&pf, 2), Ok(()));
        assert!(!holds_dns(&pf));
    }

    /// A hold pf will not load never costs the session its IPv6 block: the
    /// hold's own load changes nothing in force (never `ipv6_on`'s failure
    /// path, which puts /etc/pf.conf back), and a later load of the leak
    /// block falls back to the block without the hold.
    #[test]
    fn a_hold_pf_refuses_never_costs_the_ipv6_block() {
        let (pf, mut state) = ipv6_only();
        let pf = FakePf {
            refuses: Some(DNS_HOLD_ANCHOR),
            ..pf
        };
        let before = pf.rules().unwrap();
        let e = state
            .dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1)
            .unwrap_err();
        assert!(e.contains("did not take effect"), "{e}");
        assert!(ipv6_contained(&pf) && state.ipv6_baseline && state.token.is_some());
        assert_eq!(pf.rules().unwrap(), before);

        assert_eq!(state.ipv6_on(&pf), Ok(()), "the new tunnel's start");
        assert!(ipv6_contained(&pf) && !holds_dns(&pf));
    }

    #[test]
    fn a_failed_hold_load_leaves_the_leak_block_in_force() {
        let (mut pf, mut state) = ipv6_only();
        let before = pf.rules().unwrap();
        pf.load_fails = true;
        assert!(state
            .dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1)
            .is_err());
        assert_eq!(pf.rules().unwrap(), before);
        assert!(state.ipv6_baseline && state.token.is_some() && pf.running());
    }

    /// With no leak block up (the IPv6 hold failed to install it), the hold
    /// is recorded and goes in with the block when that is installed again.
    #[test]
    fn with_no_leak_block_the_hold_goes_in_with_it() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert!(state
            .dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1)
            .is_err());
        assert_eq!(pf.loads.get(), 0);
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert!(holds_dns(&pf) && ipv6_contained(&pf));
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(!holds_dns(&pf));
    }

    /// A lift that did not take is retried by the watchdog; a hold another
    /// tool's ruleset replaced is put back while it is wanted.
    #[test]
    fn the_watchdog_keeps_the_hold_exactly_while_it_is_wanted() {
        let (mut pf, mut state) = ipv6_only();
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        pf.load_default().unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(holds_dns(&pf));

        pf.load_fails = true;
        let e = state.dns_hold_off(&pf, 1).unwrap_err();
        assert!(e.contains("still in pf's ruleset"), "{e}");
        assert!(holds_dns(&pf));
        pf.load_fails = false;
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(!holds_dns(&pf) && ipv6_contained(&pf));
        assert_eq!(
            state.watchdog(&pf, inputs, 1),
            None,
            "and then it is healthy"
        );
    }

    // ── Website names only through the tunnel ──────────────────────────

    const OURS: Ipv4Addr = Ipv4Addr::new(1, 0, 0, 1);

    fn config(endpoint: &str, dns: &[&str], custom_dns: bool) -> VpnConfig {
        VpnConfig {
            server_id: "test".into(),
            key_id: "k".into(),
            public_key: String::new(),
            server_public_key: String::new(),
            preshared_key: None,
            endpoint: endpoint.into(),
            allowed_ips: vec!["0.0.0.0/0".into()],
            dns: dns.iter().map(ToString::to_string).collect(),
            custom_dns,
            client_ip: "10.8.0.2".into(),
            client_ipv6: None,
            allowed_ips_v6: Vec::new(),
            mtu: 1420,
            persistent_keepalive: 25,
        }
    }

    /// What the routes of a session say about names: ours, and nothing in the
    /// home network.
    fn names() -> SessionNames {
        let ours = ["1.1.1.1", "1.0.0.1"];
        SessionNames::of(&config("203.0.113.7:51820", &ours, false))
    }

    /// A session with the kill switch off, its tunnel on utun4.
    fn session() -> (FakePf, PfState) {
        let pf = FakePf::default();
        let mut state = PfState::new();
        state.names = Some(names());
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun4"), Ok(()));
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        (pf, state)
    }

    fn left_to(pf: &FakePf) -> Option<String> {
        names_tunnel(&pf.rules().unwrap())
    }

    #[test]
    fn a_session_asks_beside_the_tunnel_only_whom_it_has_to() {
        // The VPN's own private name server is inside the tunnel only.
        let ours = config("203.0.113.7:53", &["10.13.13.1", "1.1.1.1"], false);
        let of = SessionNames::of(&ours);
        assert_eq!(of.relay, Some("203.0.113.7".parse().unwrap()));
        assert_eq!(of.lan, Vec::<Ipv4Addr>::new());
        assert_eq!(of.session, vec![IpAddr::V4(DOH)]);

        // The user's own, in the home network and on the internet.
        let own = config("203.0.113.7:51820", &["192.168.1.2", "9.9.9.9"], true);
        let of = SessionNames::of(&own);
        assert_eq!(of.lan, vec![HOME_SERVER]);
        assert_eq!(of.session, vec!["9.9.9.9".parse::<IpAddr>().unwrap()]);
        // Not known yet, as for the DNS hold.
        let host = config("relay.example.net:51820", &["1.1.1.1"], false);
        assert_eq!(SessionNames::of(&host).relay, None);
    }

    /// Kill switch off and Local Network Sharing off: a name server in the home
    /// network answers when the user has entered it. The router's, which nobody
    /// has entered, does not.
    #[test]
    fn a_home_name_server_answers_only_when_the_user_has_entered_it() {
        let answers = |entered: bool, server: &str| {
            let (pf, mut state) = (FakePf::default(), PfState::new());
            let session = config("203.0.113.7:51820", &["192.168.1.2"], entered);
            state.names = Some(SessionNames::of(&session));
            assert!(!inputs().lan_sharing);
            assert_eq!(state.tunnel_up(&pf, &inputs(), "utun4"), Ok(()));
            assert_eq!(state.ipv6_on(&pf), Ok(()));
            let given = pf.given.borrow();
            assert!(given.contains(" on ! utun4 proto { udp tcp } to ! <birdo_names> port { 53 "));
            let table = given
                .lines()
                .find_map(|l| {
                    l.strip_prefix("table <birdo_names> const { ")?
                        .strip_suffix(" }")
                })
                .expect("whom the line lets through");
            table.split(", ").any(|ip| ip == server)
        };
        assert!(answers(true, "192.168.1.2"));
        assert!(!answers(true, "192.168.1.1"), "the router's");
        assert!(!answers(false, "192.168.1.2"), "one that nobody entered");
    }

    #[test]
    fn the_line_names_the_tunnel_the_ports_and_the_exceptions() {
        let names = SessionNames {
            relay: Some(IpAddr::V4(DOH)),
            lan: vec![HOME_SERVER],
            session: vec![IpAddr::V4(DOH), IpAddr::V4(OURS)],
        };
        assert_eq!(
            names_rules("utun17", &names),
            "table <birdo_names> const { 1.1.1.1, 192.168.1.2, 1.0.0.1 }\n\
             block return out quick on ! utun17 proto { udp tcp } to ! <birdo_names> port { 53 853 }\n"
        );
        assert_eq!(
            names_rules("utun17", &SessionNames::default()),
            "block return out quick on ! utun17 proto { udp tcp } to any port { 53 853 }\n"
        );
    }

    #[test]
    fn the_line_is_told_from_every_other_rule() {
        let ours = names_rules("utun17", &names());
        assert_eq!(names_tunnel(&ours).as_deref(), Some("utun17"));
        assert_eq!(
            names_tunnel(
                "anchor \"com.birdo.vpn\" all\n\
                 block return out quick on ! utun3 proto udp from any to ! <birdo_names> port = 53"
            )
            .as_deref(),
            Some("utun3")
        );
        for other in [
            "",
            "block return out quick inet6 all",
            "block return out quick on utun3 proto udp from any to any port = 53",
            "block return out quick on ! en0 proto udp from any to any port = 53",
            "pass out quick on ! utun3 proto udp from any to any port = 53",
        ] {
            assert_eq!(names_tunnel(other), None, "{other}");
        }
        for baseline in [IPV6_RULESET_FULL, IPV6_RULESET_MINIMAL] {
            assert_eq!(names_tunnel(&pf_prints(baseline)), None);
        }
        for shape in every_shape(&[DOH]) {
            assert_eq!(names_tunnel(&pf_prints(&block_all_ruleset(&shape))), None);
        }
    }

    /// Kill switch off: the leak block carries the line while the tunnel is up,
    /// ahead of whatever could let a name out first, and goes with the session.
    #[test]
    fn while_a_tunnel_is_up_the_leak_block_leaves_the_names_to_it() {
        let (pf, mut state) = session();
        assert_eq!(left_to(&pf).as_deref(), Some("utun4"));
        assert!(ipv6_contained(&pf) && !holds_dns(&pf));
        let rules = pf.rules().unwrap();
        let at = rules.lines().position(|l| l.starts_with(NAMES_RULE));
        for (i, line) in rules.lines().enumerate() {
            if line.starts_with("anchor \"") || line.starts_with("pass ") {
                assert!(at < Some(i), "{line} is ahead of the names:\n{rules}");
            }
        }
        state.ipv6_off(&pf, false);
        assert_eq!(left_to(&pf), None, "the session is over");
    }

    /// Without a tunnel there is nobody to leave the names to.
    #[test]
    fn without_a_tunnel_the_leak_block_is_as_shipped() {
        let shipped = pf_prints(IPV6_RULESET_FULL);
        for (tunnel, with_names) in [
            (None, true),
            (Some("utun4"), false),
            (Some("en0 all"), true),
            (None, false),
        ] {
            let pf = FakePf::default();
            let mut state = PfState::new();
            state.tunnel = tunnel.map(str::to_string);
            state.names = with_names.then(names);
            assert_eq!(state.ipv6_on(&pf), Ok(()), "{tunnel:?}");
            assert_eq!(pf.rules().unwrap(), shipped, "{tunnel:?}");
            assert_eq!(state.watchdog(&pf, inputs, 1), None, "{tunnel:?}");
        }
    }

    /// A server switch as the manager runs it: the hold goes in with the line,
    /// and the line follows the new tunnel to its interface.
    #[test]
    fn the_names_go_to_the_next_tunnel_of_a_server_switch() {
        let (pf, mut state) = session();
        assert_eq!(state.ipv6_hold(&pf), Ok(()));
        let held = exempt("203.0.113.9:51820", false);
        assert_eq!(state.dns_hold_on(&pf, held, 1), Ok(()));
        assert!(holds_dns(&pf));
        assert_eq!(left_to(&pf).as_deref(), Some("utun4"));

        state.ipv6_off(&pf, true);
        assert_eq!(state.tunnel_down(&pf, &inputs(), "utun4"), Ok(()));
        assert!(holds_dns(&pf) && ipv6_contained(&pf));

        state.names = Some(names());
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun6"), Ok(()));
        assert_eq!(state.ipv6_on(&pf), Ok(()), "the new tunnel's start");
        assert!(holds_dns(&pf));
        assert_eq!(left_to(&pf).as_deref(), Some("utun6"));
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(!holds_dns(&pf) && ipv6_contained(&pf));
        assert_eq!(left_to(&pf).as_deref(), Some("utun6"));
    }

    /// The kill switch turned off in a session: its lift lands on the line too.
    #[test]
    fn a_lift_of_the_block_all_leaves_the_names_to_the_tunnel() {
        let (pf, mut state) = engaged();
        state.names = Some(names());
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert_eq!(left_to(&pf), None, "the block-all says it its own way");
        assert_eq!(state.lift_if_loaded(&pf), Ok(true));
        assert_eq!(left_to(&pf).as_deref(), Some("utun4"));
    }

    /// Another tool's ruleset, or a line that names an interface the tunnel is
    /// no longer on: the next pass puts it right, and then leaves pf alone.
    #[test]
    fn the_watchdog_puts_the_names_right() {
        let (pf, mut state) = session();
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        let without = pf_prints(IPV6_RULESET_FULL);
        let elsewhere = pf.rules().unwrap().replace("utun4", "utun9");
        for wrong in [without, elsewhere] {
            *pf.live.borrow_mut() = wrong;
            assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
            assert_eq!(left_to(&pf).as_deref(), Some("utun4"));
            assert_eq!(state.watchdog(&pf, inputs, 1), None);
        }
    }

    /// A pf that refuses the line costs the session neither its IPv6 block nor
    /// the hold of a server switch, and a refused hold does not cost the line.
    #[test]
    fn a_refused_line_costs_nothing_else() {
        let (pf, mut state) = session();
        let pf = FakePf {
            refuses: Some(NAMES_TABLE),
            ..pf
        };
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert!(ipv6_contained(&pf) && state.ipv6_baseline);
        assert_eq!(left_to(&pf), None);
        let held = exempt("203.0.113.9:51820", false);
        assert_eq!(state.dns_hold_on(&pf, held, 1), Ok(()));
        assert!(holds_dns(&pf));
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));

        // It is asked for again, and is there once pf takes it.
        let pf = willing(pf);
        let back = (0..Again::MAX_APART).find_map(|_| state.watchdog(&pf, inputs, 1));
        assert_eq!(back, Some(Ok(())));
        assert_eq!(left_to(&pf).as_deref(), Some("utun4"));

        let pf = FakePf {
            refuses: Some(DNS_HOLD_ANCHOR),
            ..pf
        };
        let held = exempt("203.0.113.9:51820", false);
        assert!(state.dns_hold_on(&pf, held, 2).is_err());
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert_eq!(left_to(&pf).as_deref(), Some("utun4"));
    }

    /// A pf that goes on refusing the line is asked for it at the pace of the
    /// block-all, and a pass that put nothing back does not say that it did. The
    /// next tunnel starts anew.
    #[test]
    fn a_line_pf_goes_on_refusing_is_asked_for_further_apart() {
        let (pf, mut state) = session();
        let pf = FakePf {
            refuses: Some(NAMES_TABLE),
            ..pf
        };
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        let mut asked = Vec::new();
        for pass in 1..=16 {
            let loads = pf.loads.get();
            assert_eq!(state.watchdog(&pf, inputs, 1), None, "pass {pass}");
            assert!(ipv6_contained(&pf), "pass {pass}");
            if pf.loads.get() != loads {
                asked.push(pass);
            }
        }
        assert_eq!(asked, [1, 3, 7, 11, 15]);

        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun6"), Ok(()));
        assert_eq!(state.names_again, Again::new());
        // Another tool's ruleset is no refusal: it is replaced at once.
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        pf.load_default().unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(ipv6_contained(&pf));
    }

    /// Kill switch on with Local Network Sharing: the printer is let through,
    /// the router's name server is not, and the user's own one is.
    #[test]
    fn the_block_all_lets_no_names_out_to_the_home_network() {
        let sharing = || Inputs {
            lan_sharing: true,
            ..inputs()
        };
        let own = config("203.0.113.7:53", &["192.168.1.2"], true);
        let mut state = PfState::new();
        for (names, home) in [
            (None, false),
            (Some(names()), false),
            (Some(SessionNames::of(&own)), true),
        ] {
            state.names = names;
            let rules = state.block_all(&sharing());
            let lines: Vec<&str> = rules.lines().collect();
            let at = |start: &str| lines.iter().position(|l| l.starts_with(start));
            let block = at("block return out quick inet proto { udp tcp } to { 10.0.0.0/8, ");
            let lan = at("pass quick to { 10.0.0.0/8, ");
            assert!(block.is_some() && block < lan, "{rules}");
            assert!(
                lines[block.unwrap()].ends_with(" port { 53 853 }"),
                "{rules}"
            );
            let server = at("pass out quick inet proto { udp tcp } to { 192.168.1.2 } port ");
            assert_eq!(server.is_some(), home, "{rules}");
            assert!(server < block, "{rules}");
            // A relay on port 53 is not in the home network: let through.
            assert!(at("pass out quick inet proto udp to 203.0.113.7 ").is_some());
        }
        // Without sharing nothing of the home network is let through at all.
        assert!(!state.block_all(&inputs()).contains("192.168."));
    }

    /// Before the Mac's start asks pf for anything it says whom the session may
    /// ask beside the tunnel, and the state has it before the first load.
    #[test]
    fn the_mac_start_says_whom_the_session_may_ask() {
        let mac = include_str!("tunnel_macos.rs").replace('\r', "");
        let start = &mac[mac.find("    pub async fn start(").expect("start")..];
        let at = |text: &str| start.find(text).unwrap_or_else(|| panic!("{text}"));
        let names = at("SessionNames::of(&self.config)");
        let up = at("tunnel_interface_up(&utun_name, names).await");
        let block = at("ipv6_block_activate().await");
        let dns = at("configure_dns(&self.config.dns).await");
        assert!(names < up && up < block && block < dns);

        let switch = include_str!("../commands/killswitch.rs").replace('\r', "");
        let up = &switch[switch.find("async fn tunnel_interface_up(").expect("up")..];
        let set = up.find("pf.names = Some(names);").expect("set");
        assert!(set < up.find("pf.tunnel_up(").expect("tunnel_up"));
    }

    // ── MR-2255: the rest of IPv4 held across the switch ──────────────

    /// A switch onto `endpoint` that holds IPv4 too, as the manager asks.
    fn ipv4_held(endpoint: &str, sharing: bool) -> DnsHoldExempt {
        exempt(endpoint, sharing).with_ipv4_hold(vec![DOH, API], 0)
    }

    fn holds_ipv4(pf: &FakePf) -> bool {
        ipv4_hold_loaded(&pf.rules().unwrap())
    }

    /// The DNS rules as before, then the IPv4 half: the block-all's out
    /// permits for the incoming session, then everything else dropped.
    #[test]
    fn the_ipv4_hold_lets_out_the_block_alls_permits_and_drops_the_rest() {
        assert_eq!(
            dns_hold_rules(&ipv4_held("203.0.113.9:51820", false)),
            "anchor \"com.birdo.vpn.dnshold\"\n\
             table <birdo_dns_hold_exempt> const { 203.0.113.9 }\n\
             block drop out quick proto { udp tcp } to ! <birdo_dns_hold_exempt> port { 53 853 137 5353 5355 }\n\
             anchor \"com.birdo.vpn.ipv4hold\"\n\
             table <birdo_control> const { 1.1.1.1, 104.16.0.1 }\n\
             pass out quick inet proto udp from any port 68 to any port 67 no state\n\
             pass out quick inet proto tcp to <birdo_control> port 443 user 0 keep state\n\
             pass out quick inet proto udp to 203.0.113.9 keep state\n\
             pass out quick inet proto tcp to 203.0.113.9 no state\n\
             block drop out quick inet all\n"
        );
        let sharing = dns_hold_rules(&ipv4_held("203.0.113.9:51820", true));
        assert!(sharing.contains(
            "pass out quick inet proto udp from any port 68 to any port 67 no state\n\
             pass out quick inet to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16 } no state\n"
        ));
        assert!(sharing.ends_with("block drop out quick inet all\n"));
    }

    /// Every permit in the IPv4 half is one the kill switch's block-all
    /// already has for the same inputs (out only, where the block-all's
    /// LAN permit covers both directions), and its root permit is scoped as
    /// the block-all's is. Nothing new to review as a way out.
    #[test]
    fn every_ipv4_hold_permit_is_one_the_block_all_has() {
        for control_plane in [&[DOH, API][..], &[DOH][..], &[][..]] {
            for relay in [Some(Ipv4Addr::new(203, 0, 113, 9)), None] {
                for lan_sharing in [false, true] {
                    let hold = Ipv4Hold {
                        relay,
                        control_plane: control_plane.to_vec(),
                        euid: 0,
                    };
                    let held = ipv4_hold_rules(&hold, lan_sharing);
                    let block = block_all_ruleset(&BlockAll {
                        relay,
                        tunnel_interface: None,
                        control_plane,
                        euid: 0,
                        lan_sharing,
                        lan_name_servers: &[],
                    });
                    let block: Vec<&str> = block.lines().collect();
                    for line in held.lines() {
                        if line.starts_with("pass ") {
                            let both_ways = line.replacen("pass out quick inet ", "pass quick ", 1);
                            assert!(
                                block.contains(&line) || block.contains(&both_ways.as_str()),
                                "the block-all has no {line}"
                            );
                            assert!(line.starts_with("pass out quick inet "), "{line}");
                        } else if line.starts_with("table ") {
                            assert!(block.contains(&line), "{line}");
                        } else {
                            assert!(
                                line.starts_with("anchor ")
                                    || line == "block drop out quick inet all",
                                "{line}"
                            );
                        }
                    }
                    assert!(
                        root_permits_are_scoped(&held) && port_443_is_scoped(&held),
                        "{held}"
                    );
                    assert_eq!(held.contains(" user "), !control_plane.is_empty());
                    assert_eq!(held.contains("203.0.113.9"), relay.is_some());
                    assert!(held.ends_with("block drop out quick inet all\n"));
                }
            }
        }
    }

    /// An IPv6 relay holds IPv4 with no relay permit; a hostname relay
    /// holds DNS only, its address not known when the hold goes up.
    #[test]
    fn only_a_relay_address_holds_ipv4() {
        let v6 = dns_hold_rules(&ipv4_held("[2001:db8::7]:51820", false));
        assert!(v6.contains("anchor \"com.birdo.vpn.ipv4hold\"\n"), "{v6}");
        assert!(
            !v6.contains("pass out quick inet proto { udp tcp } to"),
            "{v6}"
        );
        let hostname = dns_hold_rules(&ipv4_held("relay.example.net:51820", false));
        assert_eq!(
            hostname,
            dns_hold_rules(&exempt("relay.example.net:51820", false))
        );
        assert!(!hostname.contains("ipv4hold"), "{hostname}");
    }

    /// Review of #445 (HIGH): the Stealth shape. The hold built from the
    /// upstream relay Xray dials (8443) lets it out over tcp, ahead of the
    /// closing block; one built from the local Xray proxy (the WireGuard
    /// endpoint) named only 127.0.0.1, which lo0's `set skip` passes anyway,
    /// so Xray's upstream dial met `block drop out quick inet all`.
    #[test]
    fn a_stealth_hold_lets_out_the_upstream_relay_not_only_the_proxy() {
        let upstream = dns_hold_rules(&ipv4_held("203.0.113.9:8443", false));
        let permit = "pass out quick inet proto tcp to 203.0.113.9 no state\n";
        let at = upstream.find(permit).expect("the upstream relay's permit");
        assert!(at < upstream.find("block drop out quick inet all").unwrap());
        let proxy = dns_hold_rules(&ipv4_held("127.0.0.1:10808", false));
        assert!(!proxy.contains("203.0.113.9"), "{proxy}");
    }

    /// In both leak block files: the DNS rules, then the IPv4 half, all of
    /// it ahead of every other filter anchor and pass; the file unchanged.
    #[test]
    fn the_ipv4_hold_follows_the_dns_rules_ahead_of_every_filter_anchor() {
        let hold = dns_hold_rules(&ipv4_held("203.0.113.9:51820", true));
        for baseline in [IPV6_RULESET_FULL, IPV6_RULESET_MINIMAL] {
            let held = with_dns_hold(baseline, &hold);
            let lines: Vec<&str> = held.lines().collect();
            let at = |prefix: &str| lines.iter().position(|l| l.starts_with(prefix));
            let dns_at = at("anchor \"com.birdo.vpn.dnshold\"").expect("the DNS hold");
            let ipv4_at = at("anchor \"com.birdo.vpn.ipv4hold\"").expect("the IPv4 hold");
            let end = at("block drop out quick inet all").expect("its last rule");
            assert!(dns_at < ipv4_at && ipv4_at < end, "{held}");
            for (i, line) in lines.iter().enumerate() {
                let ours = i == dns_at || i == ipv4_at;
                if line.starts_with("anchor \"") && !ours {
                    assert!(i > end, "{line} is ahead of the hold:\n{held}");
                }
                if line.starts_with("pass ") {
                    assert!(i > ipv4_at, "{line} is ahead of the IPv4 hold:\n{held}");
                }
            }
            let rest: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|l| !hold.lines().any(|h| h == *l))
                .collect();
            assert_eq!(rest, baseline.lines().collect::<Vec<_>>());
            let printed = pf_prints(&held);
            assert!(ipv4_hold_loaded(&printed) && dns_hold_loaded(&printed));
            assert!(marker_loaded(&printed) && !block_all_loaded(&printed));
        }
    }

    #[test]
    fn the_ipv4_hold_marker_is_its_own() {
        let ipv4 = "anchor \"com.birdo.vpn.ipv4hold\" all";
        assert!(ipv4_hold_loaded(ipv4));
        assert!(!dns_hold_loaded(ipv4) && !marker_loaded(ipv4) && !block_all_loaded(ipv4));
        assert!(!ipv4_hold_loaded("anchor \"com.birdo.vpn.dnshold\" all"));
        assert!(!ipv4_hold_loaded("anchor \"com.birdo.vpn\" all"));
    }

    /// Kill switch OFF, a switch as the manager runs it, with the IPv4 half:
    /// held from the hold to the release, through the old teardown and the
    /// new start's re-load, then gone with the DNS hold.
    #[test]
    fn a_switch_holds_ipv4_in_the_leak_block_until_the_release() {
        let (pf, mut state) = ipv6_only();
        assert_eq!(state.ipv6_hold(&pf), Ok(()));
        assert_eq!(
            state.dns_hold_on(&pf, ipv4_held("203.0.113.9:51820", false), 1),
            Ok(())
        );
        assert!(holds_ipv4(&pf) && holds_dns(&pf) && ipv6_contained(&pf));
        state.ipv6_off(&pf, true);
        assert!(holds_ipv4(&pf), "the old tunnel's teardown lifted the hold");
        assert_eq!(state.ipv6_on(&pf), Ok(()), "the new tunnel's start");
        assert!(holds_ipv4(&pf), "the new start's re-load dropped the hold");
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(!holds_ipv4(&pf) && !holds_dns(&pf) && ipv6_contained(&pf));
    }

    /// pf refusing the IPv4 half costs the switch only that: the DNS hold
    /// goes in on its own, as before MR-2255, and the IPv6 block stays.
    #[test]
    fn an_ipv4_hold_pf_refuses_falls_back_to_the_dns_only_hold() {
        let (pf, mut state) = ipv6_only();
        let pf = FakePf {
            refuses: Some(IPV4_HOLD_ANCHOR),
            ..pf
        };
        assert_eq!(
            state.dns_hold_on(&pf, ipv4_held("203.0.113.9:51820", false), 1),
            Ok(())
        );
        assert!(holds_dns(&pf) && !holds_ipv4(&pf) && ipv6_contained(&pf));
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert!(!holds_dns(&pf) && ipv6_contained(&pf));
    }

    /// A switch that fails: its start's unwind lifts the leak block (unheld)
    /// and the hold goes with it; the release then has nothing to load.
    #[test]
    fn a_failed_switch_takes_the_hold_out_with_the_leak_block() {
        let (pf, mut state) = ipv6_only();
        assert_eq!(state.ipv6_hold(&pf), Ok(()));
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        state.ipv6_off(&pf, true);
        state.ipv6_off(&pf, false);
        assert_eq!(pf.rules().unwrap(), pf_prints(STOCK_PF_CONF));
        let loads = pf.loads.get();
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert_eq!(pf.loads.get(), loads);
        assert_eq!(pf.rules().unwrap(), pf_prints(STOCK_PF_CONF));
    }

    // ── P2-1 / MR-1125: the tunnel's own utun, confirmed ──────────────

    #[test]
    fn a_new_tunnel_while_blocking_is_reloaded_and_its_permit_read_back() {
        let (pf, mut state) = engaged();
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun17"), Ok(()));
        assert_eq!(
            tunnel_permits(&pf.rules().unwrap()),
            vec!["utun17".to_string()]
        );
        assert!(state.enforcing);
    }

    /// P2-1: a re-load that did not take leaves the OLD block-all — anchor,
    /// pf enabled and all — dropping every packet of the new tunnel. Only
    /// reading back the utun permit tells; the start must then fail.
    #[test]
    fn a_new_tunnel_whose_permit_never_took_fails_the_start() {
        let (pf, mut state) = engaged();
        let pf = FakePf {
            load_lost: true,
            ..pf
        };
        let e = state.tunnel_up(&pf, &inputs(), "utun17").unwrap_err();
        assert!(
            e.contains("does not permit the tunnel's interface utun17"),
            "{e}"
        );

        let (pf, mut state) = engaged();
        let pf = FakePf {
            load_fails: true,
            ..pf
        };
        assert!(state.tunnel_up(&pf, &inputs(), "utun17").is_err());
    }

    /// No block held: the name is recorded for the next activation, and pf
    /// is not touched.
    #[test]
    fn a_new_tunnel_without_a_block_is_only_recorded() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun5"), Ok(()));
        assert_eq!(state.tunnel.as_deref(), Some("utun5"));
        assert_eq!(pf.loads.get(), 0);
        state.engage(&pf, &inputs()).unwrap();
        assert_eq!(
            tunnel_permits(&pf.rules().unwrap()),
            vec!["utun5".to_string()]
        );
    }

    #[test]
    fn a_tunnel_going_away_takes_its_permit_with_it() {
        let (pf, mut state) = engaged();
        assert_eq!(state.tunnel_down(&pf, &inputs(), "utun4"), Ok(()));
        assert_eq!(state.tunnel, None);
        assert!(tunnel_permits(&pf.rules().unwrap()).is_empty());
        assert!(
            state.enforcing,
            "still blocking, just without the dead utun"
        );
    }

    /// A late teardown of an OLD tunnel must not strip a newer one's permit.
    #[test]
    fn a_superseded_tunnel_going_away_changes_nothing() {
        let (pf, mut state) = engaged();
        state.tunnel_up(&pf, &inputs(), "utun5").unwrap();
        let loads = pf.loads.get();
        assert_eq!(state.tunnel_down(&pf, &inputs(), "utun4"), Ok(()));
        assert_eq!(state.tunnel.as_deref(), Some("utun5"));
        assert_eq!(pf.loads.get(), loads);
    }

    #[test]
    fn the_watchdog_restores_a_lost_tunnel_permit() {
        let (pf, mut state) = engaged();
        pf.load(&ruleset(None, &[DOH])).unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert_eq!(
            tunnel_permits(&pf.rules().unwrap()),
            vec!["utun4".to_string()]
        );
    }

    /// The tunnel went away and the re-load without its permit failed. A block
    /// that still names that interface is not the wanted one: the next pass
    /// loads it again.
    #[test]
    fn a_permit_that_outlived_its_tunnel_is_taken_away_by_the_next_pass() {
        let (pf, mut state) = engaged();
        let pf = FakePf {
            load_fails: true,
            ..pf
        };
        assert!(state.tunnel_down(&pf, &inputs(), "utun4").is_err());
        assert_eq!(tunnel_permits(&pf.rules().unwrap()), ["utun4"]);
        let pf = FakePf {
            load_fails: false,
            ..pf
        };
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(tunnel_permits(&pf.rules().unwrap()).is_empty());
        assert!(state.enforcing, "still blocking, without the dead utun");
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
    }

    /// A block that a start puts back (MR-3329) has no tunnel and names no utun.
    /// The dead run's own block, still live after a load that did not take,
    /// names one: it is not vouched for.
    #[test]
    fn a_start_does_not_vouch_for_a_block_that_names_a_dead_tunnel() {
        let (pf, _) = killed();
        let pf = FakePf {
            load_lost: true,
            ..pf
        };
        let mut state = PfState::new();
        assert!(state.hold_over(&pf, &inputs_at_start()).is_err());
        assert!(tunnel_permits(&pf.rules().unwrap()).is_empty());
    }

    /// The held block itself is the wanted one and is left alone. Once
    /// a block with a utun is live in its place, the next pass loads it again.
    #[test]
    fn a_held_block_without_a_permit_is_accepted_and_one_with_a_permit_is_not() {
        let (pf, mut state) = held_over();
        let loads = pf.loads.get();
        assert_eq!(state.watchdog(&pf, inputs_at_start, 1), None);
        assert_eq!(pf.loads.get(), loads, "nothing re-loaded");
        pf.load(&ruleset(Some("utun4"), &[DOH])).unwrap();
        assert_eq!(state.watchdog(&pf, inputs_at_start, 1), Some(Ok(())));
        assert!(tunnel_permits(&pf.rules().unwrap()).is_empty());
        assert!(state.enforcing && state.held_over, "held as before");
        assert_eq!(state.watchdog(&pf, inputs_at_start, 1), None);
    }

    // ── N8: the startup cleanup ────────────────────────────────────────

    /// A pf left by a crashed previous run: `rules` loaded, our process
    /// holding no reference, pf running or not.
    fn left_behind(rules: &str, running: bool) -> FakePf {
        let pf = FakePf::default();
        *pf.live.borrow_mut() = pf_prints(rules);
        pf.anonymous.set(running);
        pf
    }

    // ── MR-3329: the start after a run that did not end normally ───────

    /// The inputs at a start: no session, so no relay.
    fn inputs_at_start() -> Inputs {
        Inputs {
            relay: None,
            ..inputs()
        }
    }

    /// pf as a killed run leaves it: its block-all around its relay and its
    /// tunnel, running on the reference it took, which its journal names.
    fn killed() -> (FakePf, PfRef) {
        let pf = left_behind(&ruleset(Some("utun4"), &[DOH]), false);
        let leftover = pf.mint();
        pf.refs.borrow_mut().push(leftover);
        *pf.journal.borrow_mut() = Some(leftover);
        (pf, leftover)
    }

    /// A start that put the block back.
    fn held_over() -> (FakePf, PfState) {
        let (pf, leftover) = killed();
        let mut state = PfState::new();
        assert_eq!(state.hold_over(&pf, &inputs_at_start()), Ok(()));
        assert_eq!(state.release_leftover(&pf, leftover), Ok(()));
        (pf, state)
    }

    #[test]
    fn a_start_holds_exactly_after_an_end_nobody_wanted() {
        use LastEnd::{Crashed, Killed};
        use Live::{NobodysRules, OurBlock, SomeonesRules};
        let on = |ended, live| holds_over(ended, live, true);
        assert!(on(Some(Killed), OurBlock), "killed, its block is there");
        assert!(!on(Some(Killed), NobodysRules), "killed, freed by hand");
        assert!(on(Some(Crashed), NobodysRules), "the hook lifted it");
        assert!(on(Some(Crashed), OurBlock), "the hook could not lift it");
        // An older build's block, or the second start after one end.
        assert!(!on(None, OurBlock), "no record");
        assert!(!on(None, NobodysRules), "a normal end");
        for ended in [None, Some(Killed), Some(Crashed)] {
            assert!(!on(ended, SomeonesRules), "not ours to replace");
            for live in [NobodysRules, OurBlock, SomeonesRules] {
                assert!(!holds_over(ended, live, false), "switched off");
            }
        }
    }

    /// Another tool's rules, as pf prints them.
    const ANOTHER_VPN: &str = "block drop all\npass out on utun9 all flags S/SA keep state";

    /// The crash hook leaves the system's rules, and between the crash and the
    /// next start another VPN or firewall can load its own. A block put over
    /// those would cost them for good.
    #[test]
    fn a_start_tells_the_systems_rules_from_someone_elses() {
        let stock = "scrub-anchor \"com.apple/*\" all fragment reassemble\n\
                     anchor \"com.apple/*\" all";
        let services = "anchor \"com.apple\" all\nanchor \"com.apple.internet-sharing\" all";
        let block = ruleset(Some("utun4"), &[DOH]);
        assert_eq!(PfState::live(&left_behind(&block, true)), Live::OurBlock);
        for (what, pf) in [
            ("our block, pf off", left_behind(&block, false)),
            ("our IPv6 block", left_behind(IPV6_RULESET_FULL, true)),
            ("/etc/pf.conf", left_behind(STOCK_PF_CONF, true)),
            ("as macOS prints it", left_behind(stock, true)),
            ("services of the system", left_behind(services, true)),
            ("nothing loaded", left_behind("", false)),
            (
                "and the system's translation rules",
                FakePf {
                    nat: "nat-anchor \"com.apple/*\" all\nrdr-anchor \"com.apple/*\" all\n\n",
                    ..left_behind(stock, true)
                },
            ),
        ] {
            assert_eq!(PfState::live(&pf), Live::NobodysRules, "{what}");
        }
        let added = |rule: &str| left_behind(&format!("{stock}\n{rule}"), true);
        for (what, pf) in [
            ("another VPN", left_behind(ANOTHER_VPN, true)),
            ("and not running", left_behind(ANOTHER_VPN, false)),
            ("one rule more", added("pass in proto tcp to any port 22")),
            ("its own anchor", added("anchor \"org.example/*\" all")),
            ("a name like Apple's", added("anchor \"com.applejack\" all")),
            (
                "translation rules only",
                FakePf {
                    nat: "rdr pass on lo0 inet proto tcp to any port 80 -> 127.0.0.1 port 8080",
                    ..left_behind(stock, true)
                },
            ),
            (
                "translation rules unread",
                FakePf {
                    nat_fails: true,
                    ..left_behind(stock, true)
                },
            ),
        ] {
            assert_eq!(PfState::live(&pf), Live::SomeonesRules, "{what}");
        }
        let unread = left_behind(stock, true);
        unread.unreadable.set(true);
        assert_eq!(PfState::live(&unread), Live::SomeonesRules, "unread");
    }

    /// Another tool loads its rules while a block that a start put back is up:
    /// they are left as they are, whoever notices first, and the user's own
    /// "turn it back on" included.
    #[test]
    fn what_took_the_place_of_a_held_block_is_left_alone() {
        type Next = fn(&mut PfState, &FakePf);
        let next: [(&str, Next); 6] = [
            ("the watchdog", |s, pf| {
                assert_eq!(s.watchdog(pf, inputs, 1), Some(Ok(())));
                assert_eq!(s.watchdog(pf, inputs, 1), None);
            }),
            ("the button", |s, pf| {
                assert_eq!(s.disengage(pf), Ok(()));
            }),
            ("the switch", |s, pf| {
                assert_eq!(s.lift_if_loaded(pf), Ok(true));
            }),
            ("a new API address", |s, pf| {
                assert_eq!(s.control_plane_learned(pf, inputs_with_api, 2), Ok(()));
            }),
            ("a dial", |s, pf| {
                assert_eq!(s.activate(pf, &inputs(), true), Ok(false));
            }),
            ("its tunnel", |s, pf| {
                assert_eq!(s.tunnel_up(pf, &inputs(), "utun7"), Ok(()));
            }),
        ];
        for (what, look) in next {
            let (pf, mut state) = held_over();
            let theirs = pf.third_party_takes_a_ref();
            *pf.live.borrow_mut() = ANOTHER_VPN.to_string();
            look(&mut state, &pf);
            assert_eq!(*pf.live.borrow(), ANOTHER_VPN, "{what}");
            assert!(!state.held_over && !state.loaded, "{what}");
            assert!(!state.enforcing && !state.wanted, "{what}");
            assert_eq!(state.token, None, "{what}");
            let left: Vec<u64> = pf.refs.borrow().iter().map(|r| r.token).collect();
            assert_eq!(left, [theirs], "{what}: only our own reference goes");
        }
        // A connection on its way still gets its IPv6 block.
        let (pf, mut state) = held_over();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        *pf.live.borrow_mut() = ANOTHER_VPN.to_string();
        assert_eq!(state.disengage(&pf), Ok(()));
        assert!(marker_loaded(&pf.live.borrow()));
    }

    /// "Nothing of ours is loaded" is said only after pf has said so.
    #[test]
    fn an_unread_pf_is_not_a_clean_one() {
        let block = ruleset(Some("utun4"), &[DOH]);
        for (rules, ours) in [
            (block.as_str(), true),
            (IPV6_RULESET_FULL, true),
            (STOCK_PF_CONF, false),
            (ANOTHER_VPN, false),
        ] {
            for running in [true, false] {
                let pf = left_behind(rules, running);
                assert_eq!(PfState::ours_loaded(&pf), Ok(ours), "{rules}");
                pf.unreadable.set(true);
                assert!(PfState::ours_loaded(&pf).is_err(), "{rules}");
            }
        }
        // Nor is a block that was put back gone because pf cannot be read.
        let (pf, mut state) = held_over();
        pf.unreadable.set(true);
        assert!(state.disengage(&pf).is_err());
        assert!(state.loaded && state.enforcing);
    }

    #[test]
    fn only_a_block_that_was_seen_running_is_in_force() {
        let (pf, leftover) = killed();
        assert!(PfState::block_in_force(&pf));
        pf.unreadable.set(true);
        assert!(!PfState::block_in_force(&pf));
        pf.unreadable.set(false);
        pf.third_party_releases(leftover.token);
        assert!(!PfState::block_in_force(&pf), "pf is off");
        assert!(!PfState::block_in_force(&left_behind(STOCK_PF_CONF, true)));
        let v6_only = left_behind(IPV6_RULESET_FULL, true);
        assert!(!PfState::block_in_force(&v6_only));
    }

    /// The block is replaced in one load, never taken down first; it lets
    /// nothing of the dead session through; and pf runs on our own reference
    /// before the dead run's is released.
    #[test]
    fn the_block_put_back_is_a_fresh_one_without_a_gap() {
        let (pf, leftover) = killed();
        let mut state = PfState::new();
        assert_eq!(state.hold_over(&pf, &inputs_at_start()), Ok(()));
        assert!(state.held_over && state.loaded && state.enforcing && state.wanted);
        assert_eq!(pf.loads.get(), 1);
        assert_eq!(pf.asked.get(), 2, "one read-back, and no /etc/pf.conf");
        let live = pf.live.borrow().clone();
        assert!(block_all_loaded(&live), "{live}");
        assert!(!live.contains("203.0.113.7"), "{live}");
        assert_eq!(tunnel_permits(&live), Vec::<String>::new(), "{live}");

        let ours = state.token.expect("our own reference");
        assert!(ours != leftover && pf.holds(ours) && pf.holds(leftover));
        assert_eq!(state.release_leftover(&pf, leftover), Ok(()));
        assert!(!pf.holds(leftover) && pf.holds(ours) && pf.running());
        assert_eq!(*pf.journal.borrow(), Some(ours));
        assert!(PfState::block_in_force(&pf));
    }

    /// After a crash the hook had restored /etc/pf.conf: the block goes up new.
    #[test]
    fn the_block_goes_back_up_after_a_crash_opened_the_machine() {
        let pf = left_behind(STOCK_PF_CONF, false);
        let mut state = PfState::new();
        assert_eq!(state.hold_over(&pf, &inputs_at_start()), Ok(()));
        assert!(state.held_over && PfState::block_in_force(&pf));
    }

    /// A block that cannot be put back, or not be vouched for, is taken down.
    #[test]
    fn a_block_that_cannot_be_put_back_leaves_the_machine_open() {
        for (what, pf) in [
            (
                "the load is refused",
                FakePf {
                    load_fails: true,
                    ..left_behind(&ruleset(Some("utun4"), &[DOH]), true)
                },
            ),
            (
                "pf does not start",
                FakePf {
                    enable_fails: true,
                    ..left_behind(&ruleset(Some("utun4"), &[DOH]), false)
                },
            ),
        ] {
            let mut state = PfState::new();
            assert!(state.hold_over(&pf, &inputs_at_start()).is_err(), "{what}");
            assert!(!state.held_over && !state.wanted && !state.loaded, "{what}");
            assert!(!marker_loaded(&pf.rules().unwrap()), "{what}");
            assert_eq!(state.token, None, "{what}");
        }
    }

    /// One end that went wrong, one held block: nothing on the way writes a
    /// new record before a connection has taken the block over.
    #[test]
    fn a_held_block_writes_no_record_until_a_tunnel_carries_it() {
        let (pf, mut state) = held_over();
        // The dial re-loads the block for its relay, before it has a tunnel.
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        assert!(pf.live.borrow().contains("203.0.113.7"));
        assert!(state.held_over && !pf.block_record.get());
        // That dial fails: the block stays, and so does the question.
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun7"), Ok(()));
        assert_eq!(state.tunnel_down(&pf, &inputs(), "utun7"), Ok(()));
        assert!(state.held_over && !pf.block_record.get());
        assert!(PfState::block_in_force(&pf));
        assert!(pf.record_writes.borrow().iter().all(|(up, _)| !up));
        // The next one connects, and arms.
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun7"), Ok(()));
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        assert!(!state.held_over && pf.block_record.get());
        assert!(PfState::block_in_force(&pf));
    }

    /// Recorded before it goes up and forgotten before it comes down, so a run
    /// that dies between the two is cleaned up after, not held.
    #[test]
    fn the_record_is_written_first_and_removed_first() {
        let (pf, mut state) = engaged();
        assert_eq!(*pf.record_writes.borrow(), [(true, false)]);
        assert_eq!(state.disengage(&pf), Ok(()));
        assert_eq!(*pf.record_writes.borrow(), [(true, false), (false, true)]);

        let (pf, mut state) = engaged();
        assert_eq!(state.lift_if_loaded(&pf), Ok(true));
        assert_eq!(pf.record_writes.borrow()[1], (false, true));
        assert!(!pf.block_record.get());
    }

    /// Kept through the reconnects of a session, whose block is down for none.
    #[test]
    fn the_record_stays_while_a_session_reconnects() {
        let (pf, mut state) = engaged();
        assert_eq!(state.tunnel_down(&pf, &inputs(), "utun4"), Ok(()));
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        assert!(pf.block_record.get());
        assert!(pf.record_writes.borrow().iter().all(|(up, _)| *up));
    }

    #[test]
    fn a_disarmed_activation_records_nothing() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.activate(&pf, &inputs(), false), Ok(false));
        assert!(pf.record_writes.borrow().is_empty());
    }

    /// Without root there is no record of ours, and no reaching one.
    #[test]
    fn a_run_without_root_leaves_the_record_alone() {
        let pf = FakePf {
            not_root: true,
            ..FakePf::default()
        };
        pf.unreadable.set(true);
        assert!(PfState::new().disengage(&pf).is_err());
        assert_eq!(PfState::new().lift_if_loaded(&pf), Ok(false));
        assert!(pf.record_writes.borrow().is_empty());
    }

    #[test]
    fn every_lift_ends_a_held_block() {
        let (pf, mut state) = held_over();
        assert_eq!(state.disengage(&pf), Ok(()));
        assert!(!state.held_over && !state.loaded && !pf.running());

        let (pf, mut state) = held_over();
        assert_eq!(state.lift_if_loaded(&pf), Ok(true));
        assert!(!state.held_over && !state.loaded && !pf.running());
    }

    /// `sudo pfctl -f /etc/pf.conf`, the way out our documentation gives, and
    /// `pfctl -d`: a held block does not come back, whatever looks at it next.
    #[test]
    fn a_held_block_the_user_removed_stays_away() {
        type Next = fn(&mut PfState, &FakePf);
        let next: [(&str, Next); 4] = [
            ("the watchdog", |s, pf| {
                assert_eq!(s.watchdog(pf, inputs, 1), Some(Ok(())));
                assert_eq!(s.watchdog(pf, inputs, 1), None);
            }),
            ("a new API address", |s, pf| {
                assert_eq!(s.control_plane_learned(pf, inputs_with_api, 2), Ok(()));
            }),
            ("a dial", |s, pf| {
                assert_eq!(s.activate(pf, &inputs(), true), Ok(false));
            }),
            ("its tunnel", |s, pf| {
                assert_eq!(s.tunnel_up(pf, &inputs(), "utun7"), Ok(()));
            }),
        ];
        for (what, look) in next {
            for by_disabling in [false, true] {
                let (pf, mut state) = held_over();
                if by_disabling {
                    pf.third_party_disables();
                } else {
                    pf.load_default().unwrap();
                }
                look(&mut state, &pf);
                assert!(!state.held_over && !state.loaded, "{what}");
                assert!(!block_all_loaded(&pf.live.borrow()), "{what}");
            }
        }
    }

    /// An unreadable pf is no proof that somebody removed the block.
    #[test]
    fn a_held_block_that_cannot_be_read_is_kept() {
        let (pf, mut state) = held_over();
        pf.unreadable.set(true);
        assert!(!state.taken_away(&pf));
        let _ = state.watchdog(&pf, inputs, 1);
        assert!(state.held_over && state.loaded);
        pf.unreadable.set(false);
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert!(state.held_over && PfState::block_in_force(&pf));
    }

    /// A session's block is re-imposed as before, once one has taken over.
    #[test]
    fn a_session_that_took_the_block_over_keeps_its_watchdog() {
        let (pf, mut state) = held_over();
        assert_eq!(state.tunnel_up(&pf, &inputs(), "utun7"), Ok(()));
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        pf.load_default().unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(PfState::block_in_force(&pf));
    }

    #[test]
    fn nothing_of_ours_at_startup_is_left_alone() {
        let pf = left_behind(STOCK_PF_CONF, true);
        let mut state = PfState::new();
        assert_eq!(state.reconcile(&pf), None);
        assert_eq!(pf.loads.get(), 0);
        assert_eq!(pf.flush_calls.get(), 0);
        assert!(!state.enforcing && !state.loaded && !state.stale);
    }

    #[test]
    fn a_stale_block_all_is_removed_at_startup() {
        let pf = left_behind(&ruleset(Some("utun4"), &[DOH]), true);
        let mut state = PfState::new();
        assert_eq!(state.reconcile(&pf), Some(Ok(())));
        assert!(!state.loaded && !state.enforcing && !state.stale);
        assert!(!marker_loaded(&pf.rules().unwrap()));
    }

    /// Nothing of an earlier run is wanted once it was cleaned away: the
    /// watchdog does not ask for it again.
    #[test]
    fn a_block_cleaned_away_at_startup_is_not_asked_for_again() {
        let pf = left_behind(&ruleset(Some("utun4"), &[DOH]), true);
        let mut state = PfState::new();
        state.wanted = true;
        assert_eq!(state.reconcile(&pf), Some(Ok(())));
        assert!(!state.wanted);
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert!(!block_all_loaded(&pf.live.borrow()));
    }

    /// N8: in a DISABLED pf the stale block-all enforces nothing. The old
    /// cleanup recorded "enforcing" whenever its restore failed.
    #[test]
    fn a_stale_block_in_a_disabled_pf_is_owed_but_never_reported_enforcing() {
        let pf = FakePf {
            default_fails: true,
            flush_fails: true,
            ..left_behind(&ruleset(Some("utun4"), &[DOH]), false)
        };
        let mut state = PfState::new();
        assert!(matches!(state.reconcile(&pf), Some(Err(_))));
        assert!(state.loaded, "a lift is owed");
        assert!(!state.enforcing, "pf is disabled: nothing is enforced");
        assert!(!state.wanted);
    }

    /// N8: the IPv6-only remainder and an unloadable /etc/pf.conf: flushed.
    #[test]
    fn a_stale_ipv6_block_survives_no_unloadable_pf_conf() {
        let pf = FakePf {
            default_fails: true,
            ..left_behind(IPV6_RULESET_FULL, true)
        };
        let mut state = PfState::new();
        assert_eq!(state.reconcile(&pf), Some(Ok(())));
        assert_eq!(pf.flush_calls.get(), 1);
        assert!(!marker_loaded(&pf.rules().unwrap()));
    }

    /// N8: and if even the flush fails, it is not given up on after one
    /// lift that "succeeded" because no block-all was loaded: the watchdog
    /// keeps at it until the remainder is gone.
    #[test]
    fn a_stale_ipv6_block_that_will_not_go_is_retried_until_it_does() {
        let stuck = FakePf {
            default_fails: true,
            flush_fails: true,
            ..left_behind(IPV6_RULESET_FULL, true)
        };
        let mut state = PfState::new();
        assert!(matches!(state.reconcile(&stuck), Some(Err(_))));
        assert!(state.stale && !state.loaded && !state.enforcing);
        assert!(matches!(state.watchdog(&stuck, inputs, 1), Some(Err(_))));
        assert!(state.stale, "still there, still owed");

        let pf = FakePf {
            default_fails: false,
            flush_fails: false,
            ..stuck
        };
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(!state.stale);
        assert!(!marker_loaded(&pf.rules().unwrap()));
        assert_eq!(state.watchdog(&pf, inputs, 1), None, "and then left alone");
    }

    /// A new session's own ruleset replaces a stale remainder: no clean-up
    /// fights the session's IPv6 block.
    #[test]
    fn a_new_session_replaces_a_stale_remainder() {
        let stuck = FakePf {
            default_fails: true,
            flush_fails: true,
            ..left_behind(IPV6_RULESET_FULL, true)
        };
        let mut state = PfState::new();
        let _ = state.reconcile(&stuck);
        let pf = FakePf {
            default_fails: false,
            flush_fails: false,
            ..stuck
        };
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert!(!state.stale);
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert!(
            marker_loaded(&pf.rules().unwrap()),
            "the session's block stays"
        );
    }

    // ── N6: the IPv6 leak block is watched too ─────────────────────────

    fn ipv6_only() -> (FakePf, PfState) {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        (pf, state)
    }

    #[test]
    fn the_watchdog_leaves_a_healthy_ipv6_block_alone() {
        let (pf, mut state) = ipv6_only();
        let loads = pf.loads.get();
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert_eq!(pf.loads.get(), loads);
    }

    /// Another tool's `pfctl -f` replaced our ruleset: IPv6 was back on the
    /// physical NIC for the rest of the session.
    #[test]
    fn the_watchdog_restores_an_ipv6_block_another_tool_replaced() {
        let (pf, mut state) = ipv6_only();
        pf.load_default().unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        let rules = pf.rules().unwrap();
        assert!(marker_loaded(&rules) && rules.contains("inet6"), "{rules}");
    }

    #[test]
    fn the_watchdog_restores_an_ipv6_block_another_tool_disabled() {
        let (pf, mut state) = ipv6_only();
        pf.third_party_disables();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(pf.running(), "a new reference of ours");
    }

    /// Someone else's inet6 rules are not our block.
    #[test]
    fn another_tools_inet6_rules_are_not_our_ipv6_block() {
        let (pf, mut state) = ipv6_only();
        pf.load("pass quick inet6 from any to any keep state")
            .unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(marker_loaded(&pf.rules().unwrap()));
    }

    #[test]
    fn the_marker_is_matched_exactly() {
        assert!(marker_loaded("anchor \"com.birdo.vpn\" all"));
        assert!(!marker_loaded("anchor \"com.birdo.vpn.blockall\" all"));
        assert!(!marker_loaded("anchor \"com.apple/*\" all"));
    }

    // ── N5: a new control-plane address is permitted before it is dialled ─

    #[test]
    fn a_new_control_plane_address_is_let_through_before_it_is_used() {
        let (pf, mut state) = engaged();
        assert!(!state.permits(2));
        assert_eq!(state.control_plane_learned(&pf, inputs_with_api, 2), Ok(()));
        assert!(state.permits(2));
        assert_eq!(state.table_gen, 2);
        assert!(pf.rules().is_ok());
        assert_eq!(pf.loads.get(), 2, "one re-load");
    }

    #[test]
    fn an_address_the_table_already_covers_needs_no_reload() {
        let (pf, mut state) = engaged();
        let loads = pf.loads.get();
        assert_eq!(state.control_plane_learned(&pf, inputs, 1), Ok(()));
        assert_eq!(pf.loads.get(), loads);
    }

    #[test]
    fn without_a_block_there_is_nothing_to_reload() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert!(state.permits(99));
        assert_eq!(
            state.control_plane_learned(&pf, inputs_with_api, 99),
            Ok(())
        );
        assert_eq!(pf.loads.get(), 0);
    }

    /// N5: a re-load that failed is not forgotten: the table stays at its
    /// old generation, and the watchdog retries it.
    #[test]
    fn a_failed_control_plane_reload_is_retried_by_the_watchdog() {
        let (pf, mut state) = engaged();
        let failing = FakePf {
            load_fails: true,
            ..pf
        };
        assert!(state
            .control_plane_learned(&failing, inputs_with_api, 2)
            .is_err());
        assert_eq!(state.table_gen, 1);
        assert!(!state.permits(2));

        let pf = FakePf {
            load_fails: false,
            ..failing
        };
        assert_eq!(state.watchdog(&pf, inputs_with_api, 2), Some(Ok(())));
        assert_eq!(state.table_gen, 2);
        assert!(state.permits(2));
    }

    // ── P3-3: the intent, read under the lock ──────────────────────────

    #[test]
    fn activate_leaves_pf_alone_once_the_kill_switch_is_off() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.activate(&pf, &inputs(), false), Ok(false));
        assert_eq!(pf.loads.get(), 0);
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        assert!(state.enforcing);
    }

    #[test]
    fn a_reload_needs_a_block_to_reload() {
        let pf = FakePf::default();
        let mut state = PfState::new();
        assert_eq!(state.reload_if_loaded(&pf, &inputs()), Ok(()));
        assert_eq!(pf.loads.get(), 0);
    }
    // ── N4: a reference is ours only while pf lists it as ours ─────────

    /// Measured on the macOS runner (pfctl -s References / -X).
    const REFERENCES_TWO: &str = "TOKENS:
PID      Process Name                 TOKEN                    TIMESTAMP
28906    pfctl                        5852851722069127749      0 days 00:00:00
28868    pfctl                        13135966724954164036     0 days 00:00:00
";

    #[test]
    fn references_parse_as_pfctl_prints_them() {
        assert_eq!(
            parse_references(REFERENCES_TWO),
            vec![
                PfRef {
                    token: 5852851722069127749,
                    pid: 28906
                },
                PfRef {
                    token: 13135966724954164036,
                    pid: 28868
                },
            ]
        );
        assert!(parse_references("No pf starter references held").is_empty());
        assert!(parse_references("").is_empty());
        // A process name with spaces still parses.
        assert_eq!(
            parse_references("7  Birdo VPN Helper  42  3 days 01:02:03"),
            vec![PfRef { token: 42, pid: 7 }]
        );
    }

    #[test]
    fn only_a_dead_token_is_a_dead_token() {
        assert!(is_dead_token_error(
            "pfctl -X failed: pfctl: pf: token invalid"
        ));
        assert!(is_dead_token_error(
            "pfctl -X failed: pfctl: pf not enabled"
        ));
        assert!(!is_dead_token_error(
            "pfctl -X could not run: Resource temporarily unavailable"
        ));
        assert!(!is_dead_token_error("pfctl -X failed: Permission denied"));
    }

    #[test]
    fn the_journal_line_round_trips() {
        let held = PfRef {
            token: 13135966724954164036,
            pid: 28868,
        };
        assert_eq!(decode_reference(&encode_reference(held)), Some(held));
        for junk in [
            "",
            "token=1",
            "pid=2",
            "token=x pid=2",
            "token=1 pid=2 extra=3",
        ] {
            assert_eq!(decode_reference(junk), None, "{junk:?}");
        }
    }

    /// N4: XNU token values can recur. After a `pfctl -d` killed ours,
    /// another tool's reference can carry the SAME value: it is not ours to
    /// keep, and `-X` of that value would drop THEIRS.
    #[test]
    fn a_recurring_token_value_is_never_taken_for_ours() {
        let (pf, mut state) = engaged();
        let ours = state.token.unwrap();
        pf.third_party_disables();
        pf.third_party_takes_token(ours.token);

        // Re-engaging takes a reference of our own instead of trusting it...
        state.engage(&pf, &inputs()).unwrap();
        assert_ne!(state.token, Some(ours));
        // ...and our teardown never -X'es their value.
        assert_eq!(state.disengage(&pf), Ok(()));
        assert!(!pf.released.borrow().contains(&ours.token));
        assert!(
            pf.refs.borrow().iter().any(|r| r.token == ours.token),
            "theirs survives"
        );
    }

    /// N4: an unreadable pf is not "pf off": no second reference is taken.
    #[test]
    fn an_unreadable_pf_never_takes_a_second_reference() {
        let (pf, mut state) = engaged();
        pf.references_fail.set(true);
        pf.unreadable.set(true);
        let _ = state.engage(&pf, &inputs());
        assert_eq!(pf.take_ref_calls.get(), 1);
        assert_eq!(pf.refs.borrow().len(), 1);
    }

    /// N4: a release that fails for any reason but a dead token keeps the
    /// token — journalled — and the next release retries it.
    #[test]
    fn a_release_that_must_be_retried_keeps_the_token() {
        let (pf, mut state) = engaged();
        let ours = state.token.unwrap();
        pf.release_fails.set(true);
        assert_eq!(state.disengage(&pf), Ok(()), "the block itself is lifted");
        assert_eq!(state.token, Some(ours));
        assert_eq!(*pf.journal.borrow(), Some(ours));
        assert!(pf.holds(ours));

        pf.release_fails.set(false);
        assert_eq!(state.lift_if_loaded(&pf), Ok(false));
        state.disengage(&pf).unwrap();
        assert_eq!(state.token, None);
        assert!(!pf.holds(ours) && !pf.running());
        assert_eq!(*pf.journal.borrow(), None);
    }

    /// N4: `pfctl -E` took a reference but printed no token: it is found by
    /// the pid of that pfctl, so it can still be released.
    #[test]
    fn a_reference_whose_token_was_not_printed_is_found_by_its_pid() {
        let pf = FakePf {
            enable_prints_no_token: true,
            ..Default::default()
        };
        let mut state = PfState::new();
        state.tunnel = Some("utun4".to_string());
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        let held = state.token.expect("recovered from the listing");
        assert!(pf.holds(held));
        state.disengage(&pf).unwrap();
        assert!(!pf.running(), "and released");
    }

    // ── N3: a crash must not leak our reference ────────────────────────

    /// The panic hook drops our reference at once (when the lock is free).
    #[test]
    fn the_panic_hook_releases_our_reference() {
        let (pf, mut state) = engaged();
        let ours = state.token.unwrap();
        state.release_reference(&pf);
        assert!(!pf.holds(ours) && !pf.running());
        assert_eq!(*pf.journal.borrow(), None);
    }

    #[test]
    fn every_change_of_reference_is_journalled() {
        let (pf, mut state) = engaged();
        assert_eq!(*pf.journal.borrow(), state.token);
        assert!(pf.journal.borrow().is_some());
        state.disengage(&pf).unwrap();
        assert_eq!(*pf.journal.borrow(), None);
    }

    /// A crashed run's reference is released at the next start — only if pf
    /// still lists it, token AND pid.
    #[test]
    fn a_crashed_runs_reference_is_released_at_the_next_start() {
        let pf = FakePf::default();
        let leftover = pf.mint();
        pf.refs.borrow_mut().push(leftover);
        *pf.journal.borrow_mut() = Some(leftover);

        let mut state = PfState::new();
        assert_eq!(state.release_leftover(&pf, leftover), Ok(()));
        assert!(!pf.holds(leftover) && !pf.running());
        assert_eq!(*pf.journal.borrow(), None);
    }

    #[test]
    fn a_leftover_value_now_held_by_another_tool_is_left_alone() {
        let pf = FakePf::default();
        let leftover = PfRef {
            token: 77,
            pid: 4242,
        };
        pf.third_party_takes_token(77);
        let mut state = PfState::new();
        assert_eq!(state.release_leftover(&pf, leftover), Ok(()));
        assert!(pf.released.borrow().is_empty(), "never -X'ed");
        assert!(pf.running());
        assert_eq!(*pf.journal.borrow(), None);
    }

    #[test]
    fn an_unreadable_leftover_is_kept_for_the_next_start() {
        let pf = FakePf::default();
        let leftover = pf.mint();
        pf.refs.borrow_mut().push(leftover);
        *pf.journal.borrow_mut() = Some(leftover);
        pf.references_fail.set(true);
        let mut state = PfState::new();
        assert!(state.release_leftover(&pf, leftover).is_err());
        assert_eq!(*pf.journal.borrow(), Some(leftover));
    }

    // ── MR-671: what the planted-fault run found no test holding ───────

    /// A ruleset of another tool's, for the tests that must leave it alone.
    const THEIRS: &str = "pass out quick proto tcp to any port 22 keep state";

    /// A stale block-all whose restore and flush both fail (N8).
    fn stuck_block_all() -> FakePf {
        FakePf {
            default_fails: true,
            flush_fails: true,
            ..left_behind(&ruleset(Some("utun4"), &[DOH]), true)
        }
    }

    /// The same pf once `/etc/pf.conf` and `pfctl -F` work again.
    fn unstuck(stuck: FakePf) -> FakePf {
        FakePf {
            default_fails: false,
            flush_fails: false,
            ..stuck
        }
    }

    /// `has_inet6` tells the IPv6 leak block from a ruleset that speaks only
    /// IPv4: the block-all has `inet` rules and not one `inet6`. A leak block
    /// that pf left that block-all in place of is not in force.
    #[test]
    fn an_ipv4_only_ruleset_has_no_inet6_rules() {
        let pf = FakePf {
            load_lost: true,
            ..Default::default()
        };
        *pf.live.borrow_mut() = pf_prints(&ruleset(None, &[DOH]));
        assert!(pf.rules().unwrap().contains(" inet "));
        assert!(!Observed::read(&pf).unwrap().has_inet6);
        let mut state = PfState::new();
        let e = state.ipv6_on(&pf).unwrap_err();
        assert!(e.contains("did not take effect"), "{e}");
    }

    /// Nothing is reported blocking that pf did not report: neither after a
    /// startup with nothing of ours, nor with only the IPv6 leak block.
    #[test]
    fn new_state_is_not_enforcing() {
        let pf = left_behind(STOCK_PF_CONF, true);
        let mut state = PfState::new();
        assert_eq!(state.reconcile(&pf), None);
        assert!(!state.enforcing);
        let (_pf, state) = ipv6_only();
        assert!(!state.enforcing && !state.loaded);
    }

    /// N5: a stale block-all that would not go covers no control-plane
    /// generation, so a DoH answer is not dialled into its `block drop all`.
    #[test]
    fn stale_block_all_does_not_permit_gen1() {
        let pf = stuck_block_all();
        let mut state = PfState::new();
        assert!(matches!(state.reconcile(&pf), Some(Err(_))));
        assert!(state.loaded);
        assert!(!state.permits(1));
    }

    /// N4: pf cannot list its references, and `-X` answers that pf is not
    /// enabled (a `pfctl -d` killed every token): ours is forgotten.
    #[test]
    fn release_forgets_dead_token() {
        let (pf, mut state) = engaged();
        pf.third_party_disables();
        pf.references_fail.set(true);
        state.release_reference(&pf);
        assert_eq!(state.token, None);
        assert_eq!(*pf.journal.borrow(), None);
    }

    /// N3: a leftover pf still lists, dead by the time of its `-X`, is gone
    /// all the same: `Ok`, and the journal cleared.
    #[test]
    fn release_leftover_dead_token_ok() {
        let pf = FakePf::default();
        let leftover = pf.mint();
        pf.refs.borrow_mut().push(leftover);
        *pf.journal.borrow_mut() = Some(leftover);
        pf.release_finds_it_dead.set(true);
        let mut state = PfState::new();
        assert_eq!(state.release_leftover(&pf, leftover), Ok(()));
        assert_eq!(*pf.released.borrow(), vec![leftover.token]);
        assert_eq!(*pf.journal.borrow(), None);
    }

    /// A failed re-load records what pf says is in force: here a block-all
    /// in a pf another tool stopped — loaded, a lift owed, enforcing nothing.
    #[test]
    fn failed_load_records_state() {
        let (pf, mut state) = engaged();
        pf.third_party_disables();
        let pf = FakePf {
            load_fails: true,
            ..pf
        };
        assert!(state.engage(&pf, &inputs()).is_err());
        assert!(!state.enforcing, "pf is stopped");
        assert!(state.loaded, "a lift is still owed");
    }

    /// N8: a session's own block-all replaces a stale one, and is no longer
    /// stale: the watchdog must not clean it up as a remainder.
    #[test]
    fn engage_clears_stale() {
        let stuck = stuck_block_all();
        let mut state = PfState::new();
        assert!(matches!(state.reconcile(&stuck), Some(Err(_))));
        assert!(state.stale);
        let pf = unstuck(stuck);
        assert_eq!(state.activate(&pf, &inputs(), true), Ok(true));
        assert!(!state.stale);
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert!(block_all_loaded(&pf.rules().unwrap()));
        assert!(state.wanted && state.enforcing);
    }

    #[test]
    fn healthy_watchdog_records_enforcing() {
        let (pf, mut state) = engaged();
        state.enforcing = false;
        assert_eq!(state.watchdog(&pf, inputs, 1), None);
        assert!(state.enforcing, "the status follows pf's answer");
    }

    /// N8: a stale remainder the user cleared by hand is no longer owed.
    #[test]
    fn reconcile_nothing_ours_clears_stale() {
        let stuck = stuck_block_all();
        let mut state = PfState::new();
        assert!(matches!(state.reconcile(&stuck), Some(Err(_))));
        assert!(state.stale);
        let pf = unstuck(stuck);
        pf.load_default().unwrap();
        assert_eq!(state.watchdog(&pf, inputs, 1), Some(Ok(())));
        assert!(!state.stale);
    }

    /// N8: pf unreadable after the restore: the remainder may still be there,
    /// so it stays owed.
    #[test]
    fn unreadable_readback_sets_stale() {
        let pf = FakePf {
            unreadable_after_default: true,
            ..left_behind(IPV6_RULESET_FULL, true)
        };
        let mut state = PfState::new();
        assert!(matches!(state.reconcile(&pf), Some(Err(_))));
        assert!(state.stale);
    }

    /// F-001: a leak block that did not take keeps no pf reference.
    #[test]
    fn ipv6_on_failure_releases_reference() {
        let pf = FakePf {
            load_lost: true,
            ..Default::default()
        };
        let mut state = PfState::new();
        assert!(state.ipv6_on(&pf).is_err());
        assert_eq!(state.token, None);
        assert!(!pf.running());
        assert_eq!(*pf.journal.borrow(), None);
    }

    /// MR-2135: no leak block up (its install failed) and another tool's
    /// ruleset in force: lifting a hold that never went in leaves theirs.
    #[test]
    fn dns_hold_off_leaves_third_party_rules() {
        let pf = left_behind(THEIRS, true);
        let mut state = PfState::new();
        assert!(state
            .dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1)
            .is_err());
        assert_eq!(state.dns_hold_off(&pf, 1), Ok(()));
        assert_eq!(pf.rules().unwrap(), pf_prints(THEIRS));
        assert_eq!(pf.loads.get(), 0);
    }

    /// MR-2135: pf unreadable at the lift. With no leak block wanted nothing
    /// is ours to load; with one wanted it is re-loaded without the hold.
    #[test]
    fn dns_hold_off_unreadable_pf() {
        let pf = left_behind(THEIRS, true);
        let mut state = PfState::new();
        assert!(state
            .dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1)
            .is_err());
        pf.unreadable.set(true);
        assert!(state.dns_hold_off(&pf, 1).is_err());
        pf.unreadable.set(false);
        assert_eq!(pf.rules().unwrap(), pf_prints(THEIRS));

        let (pf, mut state) = ipv6_only();
        assert_eq!(
            state.dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1),
            Ok(())
        );
        let loads = pf.loads.get();
        pf.unreadable.set(true);
        assert!(state.dns_hold_off(&pf, 1).is_err());
        assert!(pf.loads.get() > loads, "the leak block is re-loaded");
        pf.unreadable.set(false);
        assert!(!holds_dns(&pf) && ipv6_contained(&pf));
    }

    /// MR-2135: a hold pf refuses never costs a session its IPv6 block, also
    /// when the block goes up with the hold already set.
    #[test]
    fn ipv6_on_plain_fallback_load() {
        let pf = FakePf {
            refuses: Some(DNS_HOLD_ANCHOR),
            ..Default::default()
        };
        let mut state = PfState::new();
        assert!(state
            .dns_hold_on(&pf, exempt("203.0.113.9:51820", false), 1)
            .is_err());
        assert_eq!(state.ipv6_on(&pf), Ok(()));
        assert!(ipv6_contained(&pf) && !holds_dns(&pf));
    }

    /// A hold with its IPv4 half and a long control-plane table is longer
    /// than the minimal leak block it goes into.
    #[test]
    fn with_dns_hold_takes_a_hold_longer_than_the_baseline() {
        let control_plane: Vec<Ipv4Addr> = (1..=20).map(|i| Ipv4Addr::new(104, 16, 0, i)).collect();
        let hold =
            dns_hold_rules(&exempt("203.0.113.9:51820", true).with_ipv4_hold(control_plane, 0));
        assert!(hold.len() > IPV6_RULESET_MINIMAL.len(), "{hold}");
        let marker = format!("anchor \"{MARKER_ANCHOR}\"");
        let want: String = IPV6_RULESET_MINIMAL
            .lines()
            .map(|l| {
                if l == marker {
                    format!("{hold}{l}\n")
                } else {
                    format!("{l}\n")
                }
            })
            .collect();
        assert_eq!(with_dns_hold(IPV6_RULESET_MINIMAL, &hold), want);
    }
}

/// The macOS runner's half: pf itself parses every ruleset shape, and its own
/// printout reads back as the block. Root-only (`pfctl` opens /dev/pf even to
/// parse), so `#[ignore]`d here and run by tests.yml's "pf ruleset parse-check
/// (macOS)" step under sudo. `-n` parses without loading: the runner's own
/// firewall is never touched.
#[cfg(all(test, target_os = "macos"))]
mod pfctl_parse_tests {
    use super::*;
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// `pfctl -nvf -`: parse `rules` and print them as pf reads them — the
    /// same printer `pfctl -s rules` (the read-back) uses.
    fn pfctl_parse(rules: &str) -> String {
        let mut child = Command::new("pfctl")
            .args(["-n", "-v", "-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pfctl");
        child
            .stdin
            .take()
            .expect("pfctl stdin")
            .write_all(rules.as_bytes())
            .expect("write the ruleset to pfctl");
        let out = child.wait_with_output().expect("wait for pfctl");
        assert!(
            out.status.success(),
            "pfctl rejected the ruleset: {}\n--- ruleset ---\n{rules}",
            String::from_utf8_lossy(&out.stderr).trim()
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    #[test]
    #[ignore = "needs root and macOS pfctl; run by tests.yml's pf parse-check step"]
    fn every_block_all_shape_parses_and_reads_back_as_the_block() {
        let control_plane = [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(104, 16, 0, 1)];
        for shape in every_shape(&control_plane) {
            let rules = block_all_ruleset(&shape);
            let printed = pfctl_parse(&rules);
            println!("--- pfctl -nv printout ---\n{printed}");
            assert!(
                block_all_loaded(&printed),
                "the read-back would not recognise this block-all:\n{printed}"
            );
            assert_eq!(
                tunnel_permits(&printed),
                shape
                    .tunnel_interface
                    .map(str::to_string)
                    .into_iter()
                    .collect::<Vec<_>>(),
                "{printed}"
            );
            assert!(
                printed.contains("<birdo_control>"),
                "the control-plane permit must name the table:\n{printed}"
            );
            assert!(root_permits_are_scoped(&printed), "{printed}");
            assert!(port_443_is_scoped(&printed), "{printed}");
            // Where pf says `flags`, a connection that is open already is cut.
            for rule in printed.lines().filter(|l| l.contains(" flags ")) {
                assert!(rule.contains("<birdo_control>"), "{rule}");
            }
        }
    }

    #[test]
    #[ignore = "needs root and macOS pfctl; run by tests.yml's pf parse-check step"]
    fn the_shape_without_a_control_plane_parses() {
        let rules = block_all_ruleset(&BlockAll {
            relay: None,
            tunnel_interface: None,
            control_plane: &[],
            euid: 0,
            lan_sharing: false,
            lan_name_servers: &[],
        });
        let printed = pfctl_parse(&rules);
        assert!(block_all_loaded(&printed), "{printed}");
        assert!(!printed.contains(" user "), "{printed}");
    }

    /// pf parses the leak block with the names left to the tunnel, with and
    /// without a switch's hold, and prints the line as the read-back wants it,
    /// ahead of every filter anchor and every pass of the leak block.
    #[test]
    #[ignore = "needs root and macOS pfctl; run by tests.yml's pf parse-check step"]
    fn every_shape_of_the_names_line_parses_and_reads_back() {
        let shapes = [
            SessionNames::default(),
            SessionNames {
                relay: Some(IpAddr::from([203, 0, 113, 9])),
                lan: vec![HOME_SERVER],
                session: vec![IpAddr::from([1, 1, 1, 1]), IpAddr::from([1, 0, 0, 1])],
            },
            SessionNames {
                relay: Some("2001:db8::7".parse().unwrap()),
                ..SessionNames::default()
            },
        ];
        let hold = dns_hold_rules(&dns_hold_exempt("203.0.113.9:51820", &[], false));
        for names in &shapes {
            let line = names_rules("utun17", names);
            for baseline in [IPV6_RULESET_FULL, IPV6_RULESET_MINIMAL] {
                for held in [false, true] {
                    let before = if held { hold.as_str() } else { "" };
                    let printed = pfctl_parse(&with_dns_hold(baseline, &format!("{before}{line}")));
                    println!("--- pfctl -nv printout ---\n{printed}");
                    assert_eq!(names_tunnel(&printed).as_deref(), Some("utun17"));
                    assert_eq!(dns_hold_loaded(&printed), held, "{printed}");
                    assert!(marker_loaded(&printed), "{printed}");
                    let rules: Vec<&str> = printed.lines().map(str::trim).collect();
                    let ours: Vec<usize> = (0..rules.len())
                        .filter(|i| rules[*i].starts_with(NAMES_RULE))
                        .collect();
                    // One each for udp and tcp, on each of the two ports.
                    assert_eq!(ours.len(), 4, "{printed}");
                    for (i, rule) in rules.iter().enumerate() {
                        let anchor =
                            rule.starts_with("anchor \"") && !rule.contains(DNS_HOLD_ANCHOR);
                        if anchor || rule.starts_with("pass") {
                            assert!(i > ours[3], "{rule} is ahead:\n{printed}");
                        }
                    }
                }
            }
        }
    }

    /// MR-2135: pf parses the leak block with every shape of the DNS hold in
    /// it, the full ruleset loading the runner's real /etc/pf.anchors/com.apple
    /// as the app's does, and pf's own printout puts the hold's rules ahead of
    /// every filter anchor and every pass.
    #[test]
    #[ignore = "needs root and macOS pfctl; run by tests.yml's pf parse-check step"]
    fn every_dns_hold_shape_parses_ahead_of_every_filter_anchor() {
        let dns = [
            "192.168.1.2".to_string(),
            "fd00::53".to_string(),
            "fe80::1".to_string(),
        ];
        let dns_only = [
            crate::vpn::dns_hold::dns_hold_exempt("203.0.113.9:51820", &dns, true),
            crate::vpn::dns_hold::dns_hold_exempt("203.0.113.9:53", &dns, false),
            crate::vpn::dns_hold::dns_hold_exempt("[2001:db8::7]:51820", &dns, true),
            crate::vpn::dns_hold::dns_hold_exempt("relay.example.net:51820", &dns, false),
            // Review of #445: Stealth. The hold is built from the upstream
            // relay Xray dials (8443), never from the local proxy.
            crate::vpn::dns_hold::dns_hold_exempt("203.0.113.9:8443", &dns, false),
        ];
        // MR-2255: each again with the IPv4 half, as the manager asks for it
        // (the hostname one stays DNS only), with and without control-plane
        // addresses.
        let control_plane = vec![Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(104, 16, 0, 1)];
        let mut shapes = dns_only.to_vec();
        for exempt in &dns_only {
            shapes.push(exempt.clone().with_ipv4_hold(control_plane.clone(), 0));
            shapes.push(exempt.clone().with_ipv4_hold(Vec::new(), 0));
        }
        let hold_anchor = format!("anchor \"{DNS_HOLD_ANCHOR}\"");
        let ipv4_anchor = format!("anchor \"{IPV4_HOLD_ANCHOR}\"");
        for exempt in &shapes {
            let hold = dns_hold_rules(exempt);
            for baseline in [IPV6_RULESET_FULL, IPV6_RULESET_MINIMAL] {
                let printed = pfctl_parse(&with_dns_hold(baseline, &hold));
                println!("--- pfctl -nv printout ---\n{printed}");
                assert!(dns_hold_loaded(&printed), "{printed}");
                assert!(marker_loaded(&printed), "{printed}");
                assert!(!block_all_loaded(&printed), "{printed}");

                // Tables aside, wherever pf prints them: the hold's anchor,
                // then one rule per protocol and port, then everything else.
                let lines: Vec<&str> = printed
                    .lines()
                    .map(str::trim)
                    .filter(|l| !l.is_empty() && !l.starts_with("table "))
                    .collect();
                let at = lines
                    .iter()
                    .position(|l| l.starts_with(&hold_anchor))
                    .expect("the hold's anchor");
                let rules = 2 * exempt.held_ports().len();
                for line in &lines[at + 1..=at + rules] {
                    assert!(
                        line.starts_with("block drop out quick proto"),
                        "{line}:\n{printed}"
                    );
                    assert!(!line.contains("inet"), "{line}");
                    if exempt.addresses().next().is_some() {
                        assert!(line.contains(&format!("! <{DNS_HOLD_TABLE}>")), "{line}");
                    }
                }
                for (i, line) in lines.iter().enumerate() {
                    let filter_anchor = line.starts_with("anchor \"") && i != at;
                    if filter_anchor || line.starts_with("pass") {
                        assert!(i > at + rules, "{line} is ahead of the hold:\n{printed}");
                    }
                }

                // MR-2255: the IPv4 half, right after the DNS rules: its
                // anchor, its out permits, its closing block, and every other
                // filter anchor and pass after that.
                assert_eq!(
                    ipv4_hold_loaded(&printed),
                    exempt.ipv4.is_some(),
                    "{printed}"
                );
                if exempt.ipv4.is_none() {
                    continue;
                }
                let v4_at = lines
                    .iter()
                    .position(|l| l.starts_with(&ipv4_anchor))
                    .expect("the IPv4 hold's anchor");
                assert_eq!(v4_at, at + rules + 1, "{printed}");
                let end = lines
                    .iter()
                    .position(|l| l.starts_with("block drop out quick inet all"))
                    .expect("the IPv4 hold's closing block");
                assert!(end > v4_at + 1, "{printed}");
                for line in &lines[v4_at + 1..end] {
                    assert!(
                        line.starts_with("pass out quick inet"),
                        "{line}:\n{printed}"
                    );
                    // As in the block-all: an open connection to the relay is
                    // not cut.
                    let cuts = line.contains(" flags ") && !line.contains("<birdo_control>");
                    assert!(!cuts, "{line}");
                }
                for (i, line) in lines.iter().enumerate() {
                    let other_anchor = line.starts_with("anchor \"") && i != at && i != v4_at;
                    if other_anchor || (line.starts_with("pass") && !(v4_at..end).contains(&i)) {
                        assert!(i > end, "{line} is ahead of the IPv4 hold:\n{printed}");
                    }
                }
                assert!(root_permits_are_scoped(&printed), "{printed}");
                assert!(port_443_is_scoped(&printed), "{printed}");
                // The relay, both transports, inside the IPv4 half: the
                // WireGuard handshake and Xray's upstream (tcp, 8443 for
                // Stealth) alike.
                if let Some(relay) = exempt.ipv4.as_ref().and_then(|h| h.relay) {
                    for proto in ["udp", "tcp"] {
                        let permit =
                            format!("pass out quick inet proto {proto} from any to {relay}");
                        let found = lines[v4_at + 1..end].iter().any(|l| l.starts_with(&permit));
                        assert!(found, "no {permit} in the IPv4 half:\n{printed}");
                    }
                }
            }
        }
    }

    fn pfctl(args: &[&str]) -> std::process::Output {
        Command::new("pfctl")
            .args(args)
            .output()
            .expect("spawn pfctl")
    }

    fn pf_running() -> bool {
        parse_enabled(&String::from_utf8_lossy(&pfctl(&["-s", "info"]).stdout))
    }

    /// `pfctl -E` as the app runs it: the reference, by token and by the pid
    /// of the pfctl that took it.
    fn take_reference() -> PfRef {
        let child = Command::new("pfctl")
            .args(["-E"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn pfctl -E");
        let pid = child.id();
        let out = child.wait_with_output().expect("wait for pfctl -E");
        assert!(
            out.status.success(),
            "pfctl -E: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let printed = format!(
            "{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        PfRef {
            token: parse_token(&printed).expect("a token"),
            pid,
        }
    }

    fn listed() -> Vec<PfRef> {
        let out = pfctl(&["-s", "References"]);
        let listing = String::from_utf8_lossy(&out.stdout).into_owned();
        println!("--- pfctl -s References ---\n{listing}");
        parse_references(&listing)
    }

    /// N4/N10 against the real pfctl: a SECOND `-E` on a pf that is already
    /// running is a reference of its own, listed by its own pfctl's pid;
    /// dropping the first leaves pf running on the second; a dead token's
    /// `-X` reads as dead; dropping the last restores pf's state.
    #[test]
    #[ignore = "needs root and macOS pfctl; run by tests.yml's pf parse-check step"]
    fn a_second_reference_on_a_running_pf_is_its_own() {
        let before = pf_running();
        let first = take_reference();
        assert!(pf_running());
        let second = take_reference();
        assert_ne!(first, second);
        let refs = listed();
        assert!(refs.contains(&first) && refs.contains(&second), "{refs:?}");

        let dropped = pfctl(&["-X", &first.token.to_string()]);
        assert!(
            dropped.status.success(),
            "{}",
            String::from_utf8_lossy(&dropped.stderr)
        );
        assert!(pf_running(), "the second reference keeps pf running");
        let refs = listed();
        assert!(!refs.contains(&first) && refs.contains(&second), "{refs:?}");

        let again = pfctl(&["-X", &first.token.to_string()]);
        assert!(!again.status.success());
        let why = String::from_utf8_lossy(&again.stderr).into_owned();
        assert!(
            is_dead_token_error(&why),
            "a dead token reads as dead: {why}"
        );

        let last = pfctl(&["-X", &second.token.to_string()]);
        assert!(
            last.status.success(),
            "{}",
            String::from_utf8_lossy(&last.stderr)
        );
        assert_eq!(
            pf_running(),
            before,
            "dropping our references restores pf's state"
        );
    }

    /// P2-3 against the real pfctl: `-E` prints a token `parse_token` reads,
    /// and `-X` of exactly that token leaves pf as it was. This takes and
    /// drops one reference on the runner's pf, loading no rules.
    #[test]
    #[ignore = "needs root and macOS pfctl; run by tests.yml's pf parse-check step"]
    fn a_pf_reference_round_trips_through_its_token() {
        let before = pf_running();
        let taken = pfctl(&["-E"]);
        assert!(
            taken.status.success(),
            "pfctl -E: {}",
            String::from_utf8_lossy(&taken.stderr)
        );
        let printed = format!(
            "{}\n{}",
            String::from_utf8_lossy(&taken.stdout),
            String::from_utf8_lossy(&taken.stderr)
        );
        println!("--- pfctl -E printed ---\n{printed}");
        let token = parse_token(&printed).expect("pfctl -E printed a token parse_token reads");
        assert!(pf_running(), "a reference enables pf");
        let released = pfctl(&["-X", &token.to_string()]);
        assert!(
            released.status.success(),
            "pfctl -X {token}: {}",
            String::from_utf8_lossy(&released.stderr)
        );
        assert_eq!(
            pf_running(),
            before,
            "dropping our reference restores pf's state"
        );
    }
}
