//! A name server on the home network that the user typed in (a
//! Pi-hole), on a Linux machine whose lookups systemd-resolved answers.
//!
//! systemd-resolved asks a link's name servers through that link alone: a home
//! server set on birdo0 would be asked inside the tunnel, where it is not. So
//! it becomes the machine's GENERAL name server instead, which systemd-resolved
//! asks by the ordinary routes. The session's DNS guard lets it through and
//! holds every other lookup beside the tunnel.
//!
//! General servers come only from a file, read when systemd-resolved starts.
//! The file is its own crash record: whatever ends the session takes it back
//! ([`take_back`]), and after a killed one the next start of the app does.
//! It lies under /run, so a restart of the machine removes it as well.

use super::dns_hold::is_lan_address;
use super::dns_journal::DnsRestoreOutcome;
use std::net::IpAddr;
use std::path::Path;

const DROP_IN_DIR: &str = "/run/systemd/resolved.conf.d";
/// The files there are read in the order of their names: ours is last.
const DROP_IN: &str = "zz-birdovpn.conf";
const HEADER: &str = "# Written by BirdoVPN for one VPN session, and removed when it ends.\n";
const UNIT: &str = "systemd-resolved.service";

/// Runs a program: what it printed, or why it failed.
pub(super) type Run<'a> = &'a mut dyn FnMut(&str, &[&str]) -> Result<String, String>;

pub(super) fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let output = crate::utils::output_within(
        crate::utils::hidden_cmd(program).args(args),
        super::tunnel_linux::SUBPROCESS_TIMEOUT,
    )
    .map_err(|e| format!("{program}: {e}"))?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(format!("{program}: {}", stderr.trim()))
    }
}

/// Does this session have a name server on the local network that the USER
/// typed in? A private one the VPN supplied belongs in the tunnel.
pub(super) fn needed(dns: &[String], custom_dns: bool) -> bool {
    custom_dns && addresses(dns).any(|ip| is_lan_address(&ip))
}

fn addresses(dns: &[String]) -> impl Iterator<Item = IpAddr> + '_ {
    dns.iter().filter_map(|d| d.parse().ok())
}

/// Make `dns` the machine's general name servers. `uplink` is the interface of
/// the home network. On an error the caller ends the session, which takes back
/// what is there.
pub(super) fn set(dns: &[String], uplink: Option<&str>) -> Result<(), String> {
    set_in(Path::new(DROP_IN_DIR), dns, uplink, &mut run)
}

fn set_in(dir: &Path, dns: &[String], uplink: Option<&str>, run: Run<'_>) -> Result<(), String> {
    let servers: Vec<String> = addresses(dns).map(|ip| ip.to_string()).collect();
    let domains = uplink
        .map(|link| home_domains(link, run))
        .unwrap_or_default();
    write(dir, &drop_in(&servers, &domains))?;
    restart(run)?;
    // A file with a later name, or one systemd-resolved may not read, would
    // leave another server in charge.
    let general = run("resolvectl", &["dns"])?;
    let first = general
        .lines()
        .find_map(|line| line.strip_prefix("Global:")?.split_whitespace().next());
    if first.is_none() || first != servers.first().map(String::as_str) {
        return Err("systemd-resolved did not take the typed-in name server".to_string());
    }
    Ok(())
}

/// The file's text. The empty `DNS=` clears the servers set before it, `~.`
/// sends every name to ours.
fn drop_in(servers: &[String], domains: &[String]) -> String {
    let servers = servers.join(" ");
    let domains: String = domains.iter().map(|d| format!(" {d}")).collect();
    format!("{HEADER}[Resolve]\nDNS=\nDNS={servers}\nDomains=~.{domains}\n")
}

/// The home network's own search domains. Its link is the better match for
/// their names (`nas.home.lan`), and its server is the router, which the guard
/// holds: without them here, nobody would answer those names.
fn home_domains(uplink: &str, run: Run<'_>) -> Vec<String> {
    let listed = run("resolvectl", &["domain", uplink]).unwrap_or_default();
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_');
    listed
        .split_once("):")
        .map_or("", |(_, domains)| domains)
        .split_whitespace()
        // `~name` is no search domain, and the network chose the text.
        .filter(|d| d.len() < 254 && d.chars().all(plain))
        .map(str::to_string)
        .collect()
}

/// Take the general name servers back, if a session set them. Cheap to call
/// when none did: it looks for the file and runs nothing.
pub(super) fn take_back() -> DnsRestoreOutcome {
    take_back_in(Path::new(DROP_IN_DIR), &mut run)
}

fn take_back_in(dir: &Path, run: Run<'_>) -> DnsRestoreOutcome {
    let mut outcome = DnsRestoreOutcome::default();
    let file = dir.join(DROP_IN);
    if std::fs::symlink_metadata(&file).is_err() {
        return outcome;
    }
    // Emptied first and deleted last: killed in between, the file is still
    // there, and the next start restarts systemd-resolved once more.
    let back = write(dir, HEADER)
        .and_then(|()| restart(run))
        .and_then(|()| std::fs::remove_file(&file).map_err(|e| e.to_string()));
    match &back {
        Ok(()) => tracing::info!("systemd-resolved asks the network's own name servers again"),
        Err(e) => tracing::error!("Could not take back the general name server: {e}"),
    }
    outcome.note(back.is_ok(), || {
        "systemd-resolved could not be put back to the network's own name servers".to_string()
    });
    outcome
}

fn write(dir: &Path, contents: &str) -> Result<(), String> {
    write_readable(dir, contents).map_err(|e| format!("Failed to write {DROP_IN}: {e}"))
}

/// Readable for systemd-resolved, which is not root, whatever our umask is.
fn write_readable(dir: &Path, contents: &str) -> std::io::Result<()> {
    use std::fs::{set_permissions, Permissions};
    use std::os::unix::fs::PermissionsExt;
    if !dir.exists() {
        std::fs::create_dir_all(dir)?;
        set_permissions(dir, Permissions::from_mode(0o755))?;
    }
    // Not a name systemd-resolved reads.
    let new = dir.join("zz-birdovpn.new");
    std::fs::write(&new, contents)?;
    set_permissions(&new, Permissions::from_mode(0o644))?;
    std::fs::rename(&new, dir.join(DROP_IN))
}

/// A restart, not a reload: a reload keeps the old search domains, and older
/// versions have none. The links keep their own servers through it.
fn restart(run: Run<'_>) -> Result<(), String> {
    if run("systemctl", &["restart", UNIT]).is_ok() {
        return Ok(());
    }
    // systemd refuses a unit's sixth start within ten seconds and leaves it
    // down, until its count is reset.
    let _ = run("systemctl", &["reset-failed", UNIT]);
    run("systemctl", &["restart", UNIT])
        .map(drop)
        .map_err(|e| format!("Failed to restart systemd-resolved: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    const HOME: &str = "192.168.1.2";

    fn typed_in() -> Vec<String> {
        vec![HOME.to_string(), "9.9.9.9".to_string()]
    }

    /// A machine with systemd-resolved: it reads the folder when it starts,
    /// and only then.
    struct Machine {
        root: tempfile::TempDir,
        up: bool,
        general: Vec<String>,
        domains: Vec<String>,
        calls: Vec<String>,
        /// Starts systemd still refuses, and whether a reset helps.
        refused: usize,
        reset_helps: bool,
    }

    impl Machine {
        fn new() -> Self {
            Machine {
                root: tempfile::tempdir().expect("a folder"),
                up: true,
                general: Vec::new(),
                domains: Vec::new(),
                calls: Vec::new(),
                refused: 0,
                reset_helps: true,
            }
        }

        fn dir(&self) -> std::path::PathBuf {
            self.root.path().join("resolved.conf.d")
        }

        fn run(&mut self, program: &str, args: &[&str]) -> Result<String, String> {
            self.calls.push(format!("{program} {}", args.join(" ")));
            match (program, args) {
                ("systemctl", ["restart", UNIT]) if self.refused > 0 => {
                    self.refused -= 1;
                    self.up = false;
                    Err("start request repeated too quickly".to_string())
                }
                ("systemctl", ["restart", UNIT]) => {
                    self.start();
                    Ok(String::new())
                }
                ("systemctl", ["reset-failed", UNIT]) => {
                    if self.reset_helps {
                        self.refused = 0;
                    }
                    Ok(String::new())
                }
                ("resolvectl", ["dns"]) if self.up => {
                    let general = self.general.join(" ");
                    Ok(format!("Global: {general}\nLink 2 (lan0): 192.168.1.1\n"))
                }
                ("resolvectl", ["domain", "lan0"]) if self.up => {
                    Ok("Link 2 (lan0): home.lan ~corp.example\n        x;y second.lan\n".into())
                }
                _ => Err(format!("not expected: {program} {args:?}")),
            }
        }

        fn start(&mut self) {
            self.up = true;
            self.general.clear();
            self.domains.clear();
            let mut files: Vec<_> = std::fs::read_dir(self.dir())
                .into_iter()
                .flatten()
                .map(|entry| entry.expect("an entry").path())
                .filter(|path| path.extension().is_some_and(|e| e == "conf"))
                .collect();
            files.sort();
            for file in files {
                for line in std::fs::read_to_string(file).expect("a file").lines() {
                    let (list, value) = match line.split_once('=') {
                        Some(("DNS", value)) => (&mut self.general, value),
                        Some(("Domains", value)) => (&mut self.domains, value),
                        _ => continue,
                    };
                    if value.is_empty() {
                        list.clear();
                    }
                    list.extend(value.split_whitespace().map(str::to_string));
                }
            }
        }

        fn set(&mut self) -> Result<(), String> {
            let dir = self.dir();
            let mut run = |program: &str, args: &[&str]| self.run(program, args);
            set_in(&dir, &typed_in(), Some("lan0"), &mut run)
        }

        fn take_back(&mut self) -> DnsRestoreOutcome {
            let dir = self.dir();
            let mut run = |program: &str, args: &[&str]| self.run(program, args);
            take_back_in(&dir, &mut run)
        }

        /// `work`, killed at its `nth` program: `before` it runs, or right
        /// after it. Whether it came that far.
        fn killed_at(
            &mut self,
            nth: usize,
            before: bool,
            work: impl FnOnce(&Path, Run<'_>),
        ) -> bool {
            let dir = self.dir();
            let mut n = 0;
            let mut run = |program: &str, args: &[&str]| {
                n += 1;
                assert!(n != nth || !before, "killed");
                let done = self.run(program, args);
                assert!(n != nth, "killed");
                done
            };
            catch_unwind(AssertUnwindSafe(|| work(&dir, &mut run))).is_err()
        }

        /// Names are found as before the session, and nothing of ours is left.
        fn assert_as_before(&self, when: &str) {
            assert!(self.up, "systemd-resolved is down: {when}");
            assert_eq!(self.general, [""; 0], "a general server is left: {when}");
            assert_eq!(self.domains, [""; 0], "a general domain is left: {when}");
            let left: Vec<_> = std::fs::read_dir(self.dir())
                .into_iter()
                .flatten()
                .collect();
            assert!(left.is_empty(), "{left:?} is left: {when}");
        }
    }

    #[test]
    fn only_a_home_server_the_user_typed_in_becomes_the_general_one() {
        for (dns, custom_dns, want) in [
            (&["192.168.1.2"][..], true, true),
            (&["9.9.9.9", "10.0.0.53"], true, true),
            (&["9.9.9.9"], true, false),
            (&["10.13.13.1"], false, false),
            (&[], true, false),
        ] {
            let dns: Vec<String> = dns.iter().map(|d| d.to_string()).collect();
            assert_eq!(needed(&dns, custom_dns), want, "{dns:?}, {custom_dns}");
        }
    }

    /// All the typed-in servers, in their order and alone, for every name, and
    /// the home network's search domains beside them. What the machine's owner
    /// had set is back afterwards.
    #[test]
    fn the_typed_in_servers_become_the_general_ones() {
        let mut machine = Machine::new();
        std::fs::create_dir_all(machine.dir()).expect("the folder");
        let own = "[Resolve]\nDNS=10.0.0.1\nDomains=corp.example\n";
        std::fs::write(machine.dir().join("10-own.conf"), own).expect("a file");
        machine.set().expect("set");
        assert_eq!(machine.general, typed_in());
        let domains = ["corp.example", "~.", "home.lan", "second.lan"];
        assert_eq!(machine.domains, domains);
        machine.take_back();
        assert_eq!(machine.general, ["10.0.0.1"]);
        assert_eq!(machine.domains, ["corp.example"]);
    }

    /// systemd-resolved does not run as root.
    #[test]
    fn systemd_resolved_may_read_the_file() {
        let mut machine = Machine::new();
        machine.set().expect("set");
        let file = machine.dir().join(DROP_IN);
        for (path, want) in [(machine.dir(), 0o755), (file, 0o644)] {
            let mode = std::fs::metadata(&path).expect("is there").permissions();
            assert_eq!(mode.mode() & 0o777, want, "{}", path.display());
        }
    }

    /// Another file has the last word: the session does not go on as if the
    /// typed-in server were asked.
    #[test]
    fn a_server_that_is_not_taken_fails_the_connect() {
        let mut machine = Machine::new();
        std::fs::create_dir_all(machine.dir()).expect("the folder");
        let other = machine.dir().join("zzz.conf");
        std::fs::write(&other, "[Resolve]\nDNS=\nDNS=10.0.0.1\n").expect("a file");
        assert!(machine.set().is_err());
        std::fs::remove_file(other).expect("removed");
        machine.take_back();
        machine.assert_as_before("after the failed connect");
    }

    #[test]
    fn after_a_disconnect_names_are_found_as_before() {
        let mut machine = Machine::new();
        machine.set().expect("set");
        let outcome = machine.take_back();
        assert_eq!((outcome.restored, outcome.unverified), (1, 0));
        machine.assert_as_before("after a disconnect");

        machine.calls.clear();
        assert_eq!(machine.take_back(), DnsRestoreOutcome::default());
        assert_eq!(machine.calls, [""; 0], "nothing to take back, nothing run");
    }

    /// Killed at any step of a connect or of a disconnect, the next start of
    /// the app puts the machine right.
    #[test]
    fn after_a_kill_at_any_step_the_next_start_finds_names_again() {
        for before in [true, false] {
            for (nth, step) in [(1, "domain"), (2, "restart"), (3, "dns")] {
                let mut machine = Machine::new();
                let killed = machine.killed_at(nth, before, |dir, run| {
                    let _ = set_in(dir, &typed_in(), Some("lan0"), run);
                });
                assert!(killed, "the connect has no step {nth}");
                machine.take_back();
                machine.assert_as_before(&format!("connect, {step}, before it {before}"));
            }
            let mut machine = Machine::new();
            machine.set().expect("set");
            let killed = machine.killed_at(1, before, |dir, run| {
                take_back_in(dir, run);
            });
            assert!(killed, "the disconnect restarts systemd-resolved");
            machine.take_back();
            machine.assert_as_before(&format!("disconnect, before the restart {before}"));
        }
    }

    /// A restart of the machine empties /run, and with it our file.
    #[test]
    fn after_a_restart_of_the_machine_the_file_is_gone() {
        assert!(DROP_IN_DIR.starts_with("/run/"));
    }

    /// systemd refuses a unit's sixth start within ten seconds (reconnects in
    /// quick succession). The count is reset, and the start tried once more.
    #[test]
    fn a_refused_restart_is_tried_again() {
        let mut machine = Machine::new();
        machine.set().expect("set");
        machine.refused = 5;
        assert_eq!(machine.take_back().unverified, 0);
        machine.assert_as_before("after a refused restart");
    }

    /// What could not be taken back is reported and kept, so that the next
    /// start tries again.
    #[test]
    fn a_failed_take_back_is_reported_and_tried_again() {
        let mut machine = Machine::new();
        machine.set().expect("set");
        machine.refused = 2;
        machine.reset_helps = false;
        let outcome = machine.take_back();
        assert_eq!((outcome.unverified, outcome.problems.len()), (1, 1));
        assert_eq!(machine.take_back().restored, 1);
        machine.assert_as_before("at the next start");
    }

    /// Everything that ends a session takes them back: stop() and the cleanup
    /// of a dropped tunnel, and for a killed one the next start.
    #[test]
    fn every_end_of_a_session_takes_them_back() {
        for (file, source, times) in [
            ("tunnel_linux.rs", include_str!("tunnel_linux.rs"), 2),
            ("mod.rs", include_str!("mod.rs"), 1),
        ] {
            let calls = source.matches("general_dns::take_back()").count();
            assert_eq!(calls, times, "{file}");
        }
    }
}
