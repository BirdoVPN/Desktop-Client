//! A name server that the session's DNS guard holds is refused by TCP
//! at once, on a machine whose lookups systemd-resolved answers.
//!
//! systemd-resolved asks the home router for names in the home network's
//! domain, whatever the tunnel's name servers are. The guard drops that. By UDP
//! the sender is told (`EPERM`), and newer versions then try the same server by
//! TCP. A connection attempt that is dropped is told to nobody, so they waited
//! ten seconds, and with them every program that looked up a name that does not
//! exist: the home network's domain is tried behind it.
//!
//! A routing rule refuses the connection before there is a packet. It is no
//! part of the guard: without it nothing leaks and names only take long, so
//! nothing here fails a connect. It comes down with the guard.

use super::general_dns::{run, Run};
use std::net::IpAddr;

/// The place of our rules among the machine's: behind its own addresses, ahead
/// of every route.
const PREF: &str = "10053";
/// DNS and DNS-over-TLS.
const PORTS: [&str; 2] = ["53", "853"];
/// The network chose the list of its servers, so it has an end here.
const MOST: usize = 8;

/// Refuse the name servers systemd-resolved knows and the guard holds. `ours`
/// are the session's own, `tun` its device and `guests` the bridges to this
/// machine's own containers and virtual machines: what is asked there answers.
/// For after the session's routes are in.
pub(super) fn refuse(ours: &[String], tun: &str, guests: &[String]) {
    refuse_with(ours, tun, guests, &mut run);
}

fn refuse_with(ours: &[String], tun: &str, guests: &[String], run: Run<'_>) {
    lift_with(run);
    let listed = run("resolvectl", &["dns"]).unwrap_or_default();
    let mut servers = servers(&listed);
    servers.retain(|ip| !ours.iter().any(|own| own.parse::<IpAddr>() == Ok(*ip)));
    for server in servers.into_iter().take(MOST) {
        let family = if server.is_ipv4() { "-4" } else { "-6" };
        let to = server.to_string();
        // No way there: a connection to it already fails at once.
        let way = run("ip", &[family, "route", "get", &to]).unwrap_or_default();
        let Some(dev) = way.split_whitespace().skip_while(|w| *w != "dev").nth(1) else {
            continue;
        };
        if dev == tun || dev == "lo" || guests.iter().any(|bridge| bridge == dev) {
            continue;
        }
        for port in PORTS {
            let mut rule = vec![family, "rule", "add"];
            rule.extend(what(port));
            rule.extend(["to", &to]);
            if let Err(e) = run("ip", &rule) {
                tracing::warn!("A name server the guard holds is not refused at once: {e}");
                return;
            }
        }
    }
}

/// What all our rules have in common, and no other program's. As the kernel's
/// own: systemd-networkd takes every other rule that is not in its files away
/// when it sets up a link again.
fn what(port: &str) -> [&str; 9] {
    [
        "protocol", "kernel", "pref", PREF, "ipproto", "tcp", "dport", port, "prohibit",
    ]
}

/// Take the rules away, whichever session put them there.
pub(super) fn lift() {
    lift_with(&mut run);
}

fn lift_with(run: Run<'_>) {
    for family in ["-4", "-6"] {
        for port in PORTS {
            let mut rule = vec![family, "rule", "del"];
            rule.extend(what(port));
            // One goes at a time. The first failure means none is left.
            for _ in 0..=MOST {
                if run("ip", &rule).is_err() {
                    break;
                }
            }
        }
    }
}

/// The addresses in what `resolvectl dns` prints: `Link 2 (lan0): 192.168.1.1
/// fe80::1%2 1.1.1.1#name`, and `Global:` likewise.
fn servers(listed: &str) -> Vec<IpAddr> {
    let mut servers = Vec::new();
    for word in listed.split_whitespace() {
        let address = word.split(['%', '#']).next().unwrap_or_default();
        if let Ok(ip) = address.parse::<IpAddr>() {
            if !servers.contains(&ip) {
                servers.push(ip);
            }
        }
    }
    servers
}

#[cfg(test)]
mod tests {
    use super::*;

    const LISTED: &str = "Global: 192.168.1.2 9.9.9.9\n\
                          Link 2 (lan0): 192.168.1.1 fe80::1%2\n               192.168.1.1\n\
                          Link 5 (br-app): 172.18.0.2 127.0.0.1\n\
                          Link 7 (corp0): 10.8.0.1#dns.corp.example\n";

    /// A machine: its rules, and the device each address is reached through.
    #[derive(Default)]
    struct Machine {
        rules: Vec<String>,
        calls: usize,
        takes_none: bool,
    }

    impl Machine {
        fn run(&mut self, program: &str, args: &[&str]) -> Result<String, String> {
            self.calls += 1;
            match (program, args) {
                ("resolvectl", ["dns"]) => Ok(LISTED.to_string()),
                ("ip", [_, "route", "get", to]) => match *to {
                    "9.9.9.9" => Ok("9.9.9.9 dev birdo0 src 10.13.13.7 uid 0\n".into()),
                    "172.18.0.2" => Ok("172.18.0.2 dev br-app src 172.18.0.1\n".into()),
                    "127.0.0.1" => Ok("local 127.0.0.1 dev lo src 127.0.0.1\n".into()),
                    "10.8.0.1" => Ok("10.8.0.1 dev corp0 src 10.8.0.9\n".into()),
                    "fe80::1" => Err("RTNETLINK answers: Network is unreachable".into()),
                    _ => Ok(format!("{to} dev lan0 src 192.168.1.50 uid 0\n")),
                },
                ("ip", [family, "rule", "add", rule @ ..]) if !self.takes_none => {
                    self.rules.push(format!("{family} {}", rule.join(" ")));
                    Ok(String::new())
                }
                ("ip", [family, "rule", "del", rule @ ..]) => {
                    let gone = format!("{family} {}", rule.join(" "));
                    let at = self.rules.iter().position(|r| r.starts_with(&gone));
                    let at = at.ok_or("RTNETLINK answers: No such file or directory")?;
                    self.rules.remove(at);
                    Ok(String::new())
                }
                _ => Err(format!("refused: {program} {args:?}")),
            }
        }

        fn refuse(&mut self, ours: &[&str]) {
            let ours: Vec<String> = ours.iter().map(|ip| ip.to_string()).collect();
            let mut run = |program: &str, args: &[&str]| self.run(program, args);
            refuse_with(&ours, "birdo0", &["br-app".to_string()], &mut run);
        }

        fn lift(&mut self) {
            lift_with(&mut |program: &str, args: &[&str]| self.run(program, args));
        }

        /// The addresses that are refused, on both ports each.
        fn refused(&self) -> Vec<&str> {
            let [dns, tls] = ["53", "853"].map(|port| {
                let rule =
                    format!("-4 protocol kernel pref 10053 ipproto tcp dport {port} prohibit to ");
                let to = self.rules.iter().filter_map(|r| r.strip_prefix(&rule));
                to.collect::<Vec<_>>()
            });
            assert_eq!(dns, tls);
            assert_eq!(dns.len() + tls.len(), self.rules.len(), "{:?}", self.rules);
            dns
        }
    }

    /// Only what the guard holds: the router and another VPN's server. Not the
    /// session's own servers, what goes through the tunnel, a container of this
    /// machine, or the machine itself.
    #[test]
    fn only_a_server_the_guard_holds_is_refused() {
        let mut machine = Machine::default();
        machine.refuse(&["192.168.1.2"]);
        assert_eq!(machine.refused(), ["192.168.1.1", "10.8.0.1"]);
        // The next session's servers, and none of the last one's.
        machine.refuse(&["192.168.1.1"]);
        assert_eq!(machine.refused(), ["192.168.1.2", "10.8.0.1"]);
    }

    /// A killed session's rules go too, and another program's stay.
    #[test]
    fn a_lift_takes_every_rule_of_ours_and_no_other() {
        let mut machine = Machine::default();
        machine.refuse(&[]);
        let twice = machine.rules.clone();
        machine.rules.extend(twice);
        let other = "-4 protocol kernel pref 10053 to 192.168.1.1 lookup 51820";
        machine.rules.push(other.to_string());
        machine.lift();
        assert_eq!(machine.rules, [other]);

        machine.calls = 0;
        machine.lift();
        assert_eq!(machine.calls, 4, "nothing of ours is there: one try each");
    }

    /// A machine that takes no such rule is asked once, not for each server.
    #[test]
    fn a_machine_without_such_rules_is_left_alone() {
        let mut machine = Machine {
            takes_none: true,
            ..Machine::default()
        };
        machine.refuse(&["192.168.1.2", "9.9.9.9"]);
        assert!(machine.rules.is_empty());
        let want = 4 + 3; // the lift; the list, one way, one rule
        assert_eq!(machine.calls, want);
    }

    /// Up once the routes say where a server is reached, before systemd-resolved
    /// is told the session's servers, and down with the guard.
    #[test]
    fn the_rules_come_and_go_with_the_guard() {
        let source = include_str!("tunnel_linux.rs").replace('\r', "");
        let from = |text: &str| &source[source.find(text).expect(text)..];
        let start = from("    pub async fn start(");
        let at = |text: &str| start.find(text).expect(text);
        let up = at("dns_refusal::refuse(");
        assert!(at("install_dns_guard(") < up && at("self.route_session(") < up);
        assert!(up < at("configure_dns("));
        let lift = from("pub(crate) fn remove_dns_guard() {");
        let lift = &lift[..lift.find("\n}\n").expect("its end")];
        assert!(lift.contains("dns_refusal::lift();"), "{lift}");
    }
}
