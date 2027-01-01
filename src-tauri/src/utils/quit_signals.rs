//! MR-3170: on macOS and Linux, a signal that asks the app to end is a Quit.
//!
//! The kill switch's block and the tunnel's DNS live in the system there, not
//! in the process: an app that just ends leaves them, and the computer has no
//! internet until BirdoVPN starts again as root. Quit takes them away first
//! (`teardown_for_exit` in main.rs). Closing the Terminal that the app was
//! started from, Ctrl+C in it, a `kill` and a shutdown did not: nothing
//! listened to their signals, and the system ended the process on the spot.
//!
//! SIGKILL (Force Quit, `kill -9`) cannot be listened to. The block stays
//! then, on purpose: nothing leaves outside the tunnel. The next start as root
//! removes it (setup() in main.rs), and README.md says how to get back online.

use std::task::Poll;
use std::time::Duration;
use tokio::signal::unix::{signal, SignalKind};

/// The signals that ask a program to end: its Terminal was closed, Ctrl+C,
/// and a plain `kill` or a shutdown.
const ENDS: [(libc::c_int, &str); 3] = [
    (libc::SIGHUP, "SIGHUP"),
    (libc::SIGINT, "SIGINT"),
    (libc::SIGTERM, "SIGTERM"),
];

/// Call `quit` with the signal's name when the first of [`ENDS`] arrives.
///
/// Later ones change nothing for `limit`: a closed Terminal sends SIGHUP
/// twice, and the second must not cut the teardown short. A process that is
/// still here after `limit` ends by the signal, as it did before.
///
/// On a thread and a small runtime of its own, so a wedged app runtime (the T5
/// hang, WIN-FIX-3) cannot keep a `kill` from ending the app.
pub fn quit_on_a_signal(limit: Duration, quit: impl FnOnce(&'static str) + Send + 'static) {
    let watcher = std::thread::Builder::new()
        .name("birdo-quit-signals".into())
        .spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(e) => {
                    return tracing::warn!("Not listening to the signals that end the app: {e}")
                }
            };
            let Some((number, name)) = runtime.block_on(first_signal()) else {
                return;
            };
            quit(name);
            std::thread::sleep(limit);
            end_by(number);
        });
    if let Err(e) = watcher {
        tracing::warn!("Not listening to the signals that end the app: {e}");
    }
}

/// The first of [`ENDS`] to arrive; `None` when there is none to listen to.
async fn first_signal() -> Option<(libc::c_int, &'static str)> {
    let mut listening = Vec::new();
    for (number, name) in ENDS {
        // `nohup` starts a program with SIGHUP switched off, so that it
        // outlives its Terminal. It still does.
        if switched_off(number) {
            continue;
        }
        match signal(SignalKind::from_raw(number)) {
            Ok(stream) => listening.push((number, name, stream)),
            Err(e) => tracing::warn!("Not listening to {name}: {e}"),
        }
    }
    if listening.is_empty() {
        return None;
    }
    std::future::poll_fn(|cx| {
        for (number, name, stream) in &mut listening {
            if let Poll::Ready(Some(())) = stream.poll_recv(cx) {
                return Poll::Ready(Some((*number, *name)));
            }
        }
        Poll::Pending
    })
    .await
}

/// What the process does with `signal` right now.
fn disposition(signal: libc::c_int) -> libc::sighandler_t {
    // SAFETY: `sigaction` with no new action only reads into `now`, which is
    // a plain C struct for which all zeroes is a valid value.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        libc::sigaction(signal, std::ptr::null(), &mut now);
        now.sa_sigaction
    }
}

fn switched_off(signal: libc::c_int) -> bool {
    disposition(signal) == libc::SIG_IGN
}

/// End this process by `signal`, whatever listens to it.
fn end_by(signal: libc::c_int) {
    // SAFETY: both calls take plain integers, and this process is to end here.
    unsafe {
        libc::signal(signal, libc::SIG_DFL);
        libc::raise(signal);
    }
}

/// For a test process: all of [`ENDS`] as a Terminal hands them on, also when
/// the test run itself was started with one switched off.
#[cfg(test)]
pub(crate) fn as_from_a_terminal() {
    for (number, _) in ENDS {
        // SAFETY: plain integers, in a process that runs one test.
        unsafe { libc::signal(number, libc::SIG_DFL) };
    }
}

/// For a test process that says when a signal may be sent to it.
#[cfg(test)]
pub(crate) fn wait_until_listening() {
    while ENDS.iter().any(|(n, _)| disposition(*n) == libc::SIG_DFL) {
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read};
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Child, ChildStdout, Command, ExitStatus, Stdio};

    const CHILD: &str = "BIRDO_QUIT_SIGNALS_CHILD";

    /// The app's part, as a process of its own: a signal sent to the test
    /// process itself would reach every test in it.
    #[test]
    #[ignore = "a child process of the tests below"]
    fn the_listening_process() {
        let role = std::env::var(CHILD).expect("started by the tests below");
        as_from_a_terminal();
        if role == "nohup" {
            // SAFETY: plain integers; this process runs this one test.
            unsafe { libc::signal(libc::SIGHUP, libc::SIG_IGN) };
        }
        if role == "hangs" {
            quit_on_a_signal(Duration::from_millis(300), |_| {});
        } else {
            quit_on_a_signal(Duration::from_secs(60), |name| {
                // Long enough for a second signal to arrive in between.
                std::thread::sleep(Duration::from_millis(500));
                println!("quit by {name}");
                std::process::exit(0);
            });
        }
        wait_until_listening();
        println!("listening");
        std::thread::sleep(Duration::from_secs(30));
        std::process::exit(9);
    }

    fn start(role: &str) -> (Child, BufReader<ChildStdout>) {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "--nocapture"])
            .arg("utils::quit_signals::tests::the_listening_process")
            .env(CHILD, role)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("listening") {
            line.clear();
            assert_ne!(out.read_line(&mut line).unwrap(), 0, "it ended early");
        }
        (child, out)
    }

    fn send(child: &Child, signal: libc::c_int) {
        // SAFETY: the child has not been waited for, so the number is its own.
        assert_eq!(unsafe { libc::kill(child.id() as libc::pid_t, signal) }, 0);
    }

    fn ended((mut child, mut out): (Child, BufReader<ChildStdout>)) -> (ExitStatus, String) {
        let mut said = String::new();
        out.read_to_string(&mut said).unwrap();
        (child.wait().unwrap(), said)
    }

    /// MR-3170: a closed Terminal, Ctrl+C and a plain `kill` run the quit.
    /// Without a listener each ends the process on the spot, and the kill
    /// switch's block stays.
    #[test]
    fn each_signal_runs_the_quit() {
        // Named here, not read from ENDS: one missing there has to show.
        for (number, name) in [
            (libc::SIGHUP, "SIGHUP"),
            (libc::SIGINT, "SIGINT"),
            (libc::SIGTERM, "SIGTERM"),
        ] {
            let app = start("quits");
            send(&app.0, number);
            let (status, said) = ended(app);
            assert!(
                said.contains(&format!("quit by {name}")),
                "{name}: {status}"
            );
            assert_eq!(status.code(), Some(0), "{name}");
        }
    }

    /// A closed Terminal sends SIGHUP twice: from the shell, and from the
    /// system when the shell ends. The second leaves the quit alone.
    #[test]
    fn a_second_signal_does_not_cut_the_quit_short() {
        let app = start("quits");
        send(&app.0, libc::SIGHUP);
        std::thread::sleep(Duration::from_millis(100));
        send(&app.0, libc::SIGHUP);
        send(&app.0, libc::SIGTERM);
        let (status, said) = ended(app);
        assert!(said.contains("quit by SIGHUP"), "{status}");
        assert_eq!(status.code(), Some(0));
    }

    /// An app started with `nohup` outlives its Terminal, as before.
    #[test]
    fn a_hangup_that_the_start_switched_off_stays_off() {
        let app = start("nohup");
        send(&app.0, libc::SIGHUP);
        std::thread::sleep(Duration::from_millis(200));
        send(&app.0, libc::SIGTERM);
        let (status, said) = ended(app);
        assert!(said.contains("quit by SIGTERM"), "{status}: {said}");
    }

    /// A quit that never ends the process does not make it unkillable. But it
    /// has its time first: the app's quit only asks for the teardown, and
    /// ended before that has run, the app leaves the block and the DNS behind.
    #[test]
    fn a_quit_that_hangs_ends_by_the_signal() {
        let app = start("hangs");
        let asked = std::time::Instant::now();
        send(&app.0, libc::SIGTERM);
        assert_eq!(ended(app).0.signal(), Some(libc::SIGTERM));
        let took = asked.elapsed();
        assert!(took >= Duration::from_millis(300), "{took:?}");
    }

    /// main.rs listens once the teardown has all it needs, and ends the app the
    /// way the tray's Quit does: `exit(0)` raises ExitRequested, which runs the
    /// teardown before the process ends.
    #[test]
    fn the_app_quits_on_them_once_it_can_tear_down() {
        let main = include_str!("../main.rs").replace('\r', "");
        let at = |what: &str| main.find(what).unwrap_or_else(|| panic!("no {what}"));
        let listens = at("utils::quit_signals::quit_on_a_signal(");
        assert!(at("app.manage(auto_reconnect);") < listens);
        assert!(listens < at("crate::vpn::network_events::start();"));
        let call = &main[listens..][..400];
        assert!(call.contains("handle.exit(0);"), "{call}");
    }
}
