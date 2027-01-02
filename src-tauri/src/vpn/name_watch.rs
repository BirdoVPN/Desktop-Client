//! Who answers website names while connected.
//!
//! A connect points the computer's name lookups at the tunnel's name servers.
//! Another program, usually a second VPN, can still stand in front of them, in
//! either order of start: macOS asks an added name service with no domain of
//! its own before the network's name servers, systemd-resolved asks every link
//! that claims all names, and Windows follows a policy rule for "." before any
//! adapter. Pages then often do not open, and those lookups are not the
//! tunnel's.
//!
//! This watch reads what the system says and reports it in the status. It
//! changes nothing. It sends no lookup either: it cannot tell that names are
//! safe, and `false` only means that nothing was seen.

use std::future::Future;
use std::net::IpAddr;
use std::sync::LazyLock;
use std::time::Duration;

use tauri::Manager;
use tokio::sync::watch;
use tokio::time::Instant;

use super::manager::{ConnectionState, VpnManager};

/// Between two looks right after a connect, and while two looks disagree.
const SOON: Duration = Duration::from_secs(3);
/// How long after a connect the looks stay close together: a second VPN sets
/// its name servers again when it sees the network change.
const EARLY: Duration = Duration::from_secs(10);
/// Between two looks later on.
const LATER: Duration = Duration::from_secs(30);

static ELSEWHERE: LazyLock<watch::Sender<bool>> = LazyLock::new(|| watch::Sender::new(false));

/// Something other than BirdoVPN was seen answering website names. `false`
/// means not seen, never that the lookups are protected.
pub fn answered_elsewhere() -> bool {
    *ELSEWHERE.borrow()
}

/// Wakes at every change of [`answered_elsewhere`].
pub fn subscribe() -> watch::Receiver<bool> {
    ELSEWHERE.subscribe()
}

/// The watch, for as long as the app runs.
pub async fn run(app: tauri::AppHandle) {
    let vpn = app.state::<VpnManager>();
    let connected = || vpn.published().state == ConnectionState::Connected;
    let look = || async {
        let ours = addresses(vpn.name_servers().await.iter().map(String::as_str));
        // None: no tunnel, or one that is busy. Then there is nothing to
        // compare with.
        !ours.is_empty() && another_answers(&ours).await
    };
    follow(vpn.subscribe_status(), connected, look, &ELSEWHERE).await;
}

/// Looks while `connected`, and tells `shown` what two looks in a row agree
/// on: the system's list is rewritten in steps, by us too, and one look can
/// fall between two of them.
pub(super) async fn follow<F: Future<Output = bool>>(
    mut changes: watch::Receiver<u64>,
    connected: impl Fn() -> bool,
    look: impl Fn() -> F,
    shown: &watch::Sender<bool>,
) {
    let show = |now: bool| shown.send_if_modified(|was| std::mem::replace(was, now) != now);
    loop {
        // What was seen in one session says nothing about the next.
        show(false);
        while !connected() {
            if changes.changed().await.is_err() {
                return;
            }
        }
        let start = Instant::now();
        let mut next = start + SOON;
        let mut before = false;
        while connected() {
            tokio::select! {
                changed = changes.changed() => {
                    if changed.is_err() {
                        return;
                    }
                }
                () = tokio::time::sleep_until(next) => {
                    let now = look().await;
                    if now == before && show(now) {
                        if now {
                            tracing::warn!("Something else on this computer answers website names");
                        } else {
                            tracing::info!("Nothing else answers website names any more");
                        }
                    }
                    before = now;
                    let settled = now == *shown.borrow() && start.elapsed() >= EARLY;
                    next = Instant::now() + if settled { LATER } else { SOON };
                }
            }
        }
    }
}

/// The addresses in `words`, without what may stand behind one: the adapter
/// (`%en0`) and the server's name (`#dns.example`).
pub(super) fn addresses<'a>(words: impl Iterator<Item = &'a str>) -> Vec<IpAddr> {
    words
        .filter_map(|word| word.trim().split(['%', '#']).next()?.parse().ok())
        .collect()
}

/// What a system tool prints, or `None` when it fails or hangs.
#[cfg(any(target_os = "macos", target_os = "linux"))]
async fn printed(program: &str, args: &[&str]) -> Option<String> {
    let mut cmd = crate::utils::hidden_async_cmd(program);
    let output = crate::utils::run_bounded(cmd.args(args), Duration::from_secs(5))
        .await
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

// ── macOS ───────────────────────────────────────────────────────────────────

#[cfg(target_os = "macos")]
pub(super) async fn another_answers(ours: &[IpAddr]) -> bool {
    match printed("scutil", &["--dns"]).await {
        Some(list) => mac_asks_another(&list, ours),
        None => false,
    }
}

/// `scutil --dns`: macOS asks the first entry with name servers and no
/// `domain`. The lists after the first are for programs that name an adapter
/// or a service.
#[cfg(any(target_os = "macos", test))]
pub(super) fn mac_asks_another(list: &str, ours: &[IpAddr]) -> bool {
    let mut general = list
        .lines()
        .skip_while(|line| !line.starts_with("resolver #"))
        .take_while(|line| !line.starts_with("DNS configuration"))
        .peekable();
    while general.next().is_some() {
        let mut domain = false;
        let mut servers = Vec::new();
        while let Some(line) = general.next_if(|line| !line.starts_with("resolver #")) {
            let Some((key, value)) = line.split_once(" : ") else {
                continue;
            };
            domain |= key.trim() == "domain";
            if key.trim().starts_with("nameserver[") {
                servers.push(value);
            }
        }
        let servers = addresses(servers.into_iter());
        if !domain && !servers.is_empty() {
            return servers.iter().any(|server| !ours.contains(server));
        }
    }
    false
}

// ── Linux ───────────────────────────────────────────────────────────────────

#[cfg(target_os = "linux")]
pub(super) async fn another_answers(ours: &[IpAddr]) -> bool {
    use super::tunnel_linux::TUN_DEVICE_NAME;
    const RESOLVED: &str = "/run/systemd/resolve";
    let file = std::path::Path::new("/etc/resolv.conf");
    // resolved's own list of every link's servers is no answer: the links are.
    let resolved_wrote_it = file
        .canonicalize()
        .is_ok_and(|target| target.starts_with(RESOLVED));
    if !resolved_wrote_it
        && std::fs::read_to_string(file).is_ok_and(|text| resolv_conf_asks_another(&text, ours))
    {
        return true;
    }
    if !std::path::Path::new(RESOLVED).exists() {
        return false;
    }
    match tokio::join!(
        printed("resolvectl", &["domain"]),
        printed("resolvectl", &["dns"])
    ) {
        (Some(domains), Some(servers)) => {
            resolved_asks_another(&domains, &servers, TUN_DEVICE_NAME, is_tunnel)
        }
        _ => false,
    }
}

/// `/etc/resolv.conf`: programs ask the first name server in it. The address
/// of systemd-resolved says nothing by itself, its links do.
#[cfg(any(target_os = "linux", test))]
pub(super) fn resolv_conf_asks_another(text: &str, ours: &[IpAddr]) -> bool {
    let first = text
        .lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .map(|rest| addresses(rest.split_whitespace().take(1)))
        .find(|server| !server.is_empty());
    first.is_some_and(|server| {
        !ours.contains(&server[0])
            && server[0] != IpAddr::from([127, 0, 0, 53])
            && server[0] != IpAddr::from([127, 0, 0, 54])
    })
}

/// `resolvectl domain` and `resolvectl dns`: systemd-resolved asks every link
/// that claims all names (`~.`) and takes the first answer. Only another
/// tunnel counts here: NetworkManager claims all names for the home adapter
/// too, and that is no second VPN the user could switch off.
#[cfg(any(target_os = "linux", test))]
pub(super) fn resolved_asks_another(
    domains: &str,
    servers: &str,
    our_link: &str,
    is_tunnel: impl Fn(&str) -> bool,
) -> bool {
    /// `Link 7 (tun1): ~. example.net` as `("tun1", "~. example.net")`.
    fn links(text: &str) -> impl Iterator<Item = (&str, &str)> {
        text.lines().filter_map(|line| {
            let (link, rest) = line.trim().strip_prefix("Link ")?.split_once("):")?;
            Some((link.split_once(" (")?.1, rest))
        })
    }
    links(domains)
        .filter(|(link, claims)| {
            *link != our_link && claims.split_whitespace().any(|claim| claim == "~.")
        })
        .any(|(link, _)| {
            is_tunnel(link)
                && links(servers).any(|(with, list)| with == link && !list.trim().is_empty())
        })
}

/// A tunnel that is up. One that is down keeps its name servers in resolved's
/// list, but resolved does not ask them.
#[cfg(target_os = "linux")]
fn is_tunnel(link: &str) -> bool {
    let link = std::path::Path::new("/sys/class/net").join(link);
    let says = |file: &str, what: &str| {
        std::fs::read_to_string(link.join(file))
            .is_ok_and(|text| text.lines().any(|line| line == what))
    };
    says("carrier", "1") && (link.join("tun_flags").exists() || says("uevent", "DEVTYPE=wireguard"))
}

// ── Windows ─────────────────────────────────────────────────────────────────

/// One rule of the Windows name resolution policy table: the names it is for,
/// and the servers Windows asks for them.
#[cfg(any(target_os = "windows", test))]
pub(super) struct NameRule {
    pub names: Vec<String>,
    pub servers: String,
}

#[cfg(target_os = "windows")]
pub(super) async fn another_answers(ours: &[IpAddr]) -> bool {
    use winreg::{enums::HKEY_LOCAL_MACHINE, RegKey};
    let rules = |path: &str| -> Vec<NameRule> {
        let Ok(table) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(path) else {
            return Vec::new();
        };
        table
            .enum_keys()
            .flatten()
            .filter_map(|id| {
                let rule = table.open_subkey(id).ok()?;
                Some(NameRule {
                    names: rule.get_value("Name").ok()?,
                    servers: rule.get_value("GenericDNSServers").unwrap_or_default(),
                })
            })
            .collect()
    };
    windows_asks_another(
        &rules(r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig"),
        &rules(r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig"),
        ours,
    )
}

/// A rule for `.` is for every name, and Windows follows it before the
/// adapters. Rules from group policy, where there are any, replace the local
/// ones.
#[cfg(any(target_os = "windows", test))]
pub(super) fn windows_asks_another(
    from_policy: &[NameRule],
    local: &[NameRule],
    ours: &[IpAddr],
) -> bool {
    let rules = if from_policy.is_empty() {
        local
    } else {
        from_policy
    };
    rules
        .iter()
        .filter(|rule| rule.names.iter().any(|name| name == "."))
        .any(|rule| {
            addresses(rule.servers.split([';', ',']))
                .iter()
                .any(|server| !ours.contains(server))
        })
}
