//! Whether a BirdoVPN is running on this machine (macOS: MR-3329; Linux).
//!
//! WHY THIS EXISTS. `--reconcile-and-exit` removes what a dead run left
//! behind, the kill switch's block included. Beside a live session that block
//! is the session's: removing it opens the machine under a user who is
//! connected. So it must know, and where it cannot know it must refuse.
//!
//! HOW. The app holds a lock on a file in the root-only directory of the
//! route record (`route_journal`) for as long as it runs. The kernel drops the
//! lock with the process, however that ends, so there is no stale answer and
//! no process id that something else has since been given. A build from before
//! the lock is found by the socket of its single-instance plugin instead. That
//! one is in /tmp, where any user can make one: a false one makes this refuse,
//! never act.
//!
//! LINUX. Every start takes the lock before it changes anything, and the
//! crash clean-up asks for it too ([`is_the_only_copy`]): one copy at a time
//! runs, and only that copy cleans up. No ordinary user can reach the file:
//! the directory is root's, mode 0700, in /run, and a file there that is not
//! root's alone is refused, a link included.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
#[cfg(any(target_os = "macos", test))]
use std::os::unix::net::UnixStream;
use std::path::Path;
#[cfg(any(target_os = "linux", test))]
use std::sync::Mutex;
#[cfg(any(target_os = "linux", test))]
use std::time::{Duration, Instant};

use crate::utils::root_state;

const LOCK_FILE: &str = "running.lock";

fn open_lock(dir: &Path) -> io::Result<File> {
    root_state::ensure_private_dir(dir)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(LOCK_FILE))?;
    root_state::check_private_file(&file.metadata()?)?;
    Ok(file)
}

/// The lock, if no running copy has it: held until the file is dropped.
fn lock_in(dir: &Path) -> io::Result<Option<File>> {
    let file = open_lock(dir)?;
    match file.try_lock() {
        Ok(()) => Ok(Some(file)),
        Err(TryLockError::WouldBlock) => Ok(None),
        Err(TryLockError::Error(e)) => Err(e),
    }
}

/// [`lock_in`], asked again until `patience` is over: a copy that is just
/// ending has the lock for a moment more.
#[cfg(any(target_os = "linux", test))]
fn lock_within(dir: &Path, patience: Duration) -> io::Result<Option<File>> {
    let deadline = Instant::now() + patience;
    loop {
        if let Some(lock) = lock_in(dir)? {
            return Ok(Some(lock));
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// This process's hold on the lock, from the first time it gets it.
#[cfg(any(target_os = "linux", test))]
struct OwnLock(Mutex<Option<File>>);

#[cfg(any(target_os = "linux", test))]
impl OwnLock {
    const fn new() -> Self {
        Self(Mutex::new(None))
    }

    /// Whether this process has the lock, taking it if nobody else has.
    fn hold(&self, dir: &Path, patience: Duration) -> io::Result<bool> {
        let mut held = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if held.is_none() {
            *held = lock_within(dir, patience)?;
        }
        Ok(held.is_some())
    }
}

/// Whether this process is the only copy of the app on this machine, waiting
/// at most `patience` for one that is just ending. Once true, it stays true:
/// the lock is held until the process ends.
///
/// Where it cannot be told, the answer is yes, with a line in the log: a
/// process that is not root cannot reach the lock, and cannot change the
/// firewall, the DNS or the routes either; and root without a usable /run must
/// still be able to undo what a killed run left.
#[cfg(target_os = "linux")]
pub fn is_the_only_copy(patience: Duration) -> bool {
    static OWN: OwnLock = OwnLock::new();
    let dir = Path::new(crate::vpn::route_journal::RECORD_DIR);
    OWN.hold(dir, patience).unwrap_or_else(|e| {
        tracing::warn!("The lock of the running copy was not taken: {e}");
        true
    })
}

/// The lock, if no copy runs, one from before the lock included. `Err`: that
/// cannot be told.
#[cfg(any(target_os = "macos", test))]
fn alone_in(dir: &Path, socket: &Path) -> io::Result<Option<File>> {
    let Some(lock) = lock_in(dir)? else {
        return Ok(None);
    };
    match UnixStream::connect(socket) {
        Ok(_) => Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused
            ) =>
        {
            Ok(Some(lock))
        }
        Err(e) => Err(e),
    }
}

#[cfg(target_os = "macos")]
mod live {
    use super::*;
    use crate::vpn::route_journal::RECORD_DIR;

    /// `tauri-plugin-single-instance`'s socket for `identifier` in
    /// tauri.conf.json.
    const SOCKET: &str = "/tmp/uk_birdo_vpn_desktop_si.sock";

    /// This process is the running copy, until it ends. Best-effort: without
    /// the lock the app runs as before, and `--reconcile-and-exit` cannot use
    /// the directory either, so it refuses.
    pub fn note_running() {
        static HELD: std::sync::OnceLock<File> = std::sync::OnceLock::new();
        match lock_in(Path::new(RECORD_DIR)) {
            Ok(Some(lock)) => {
                let _ = HELD.set(lock);
            }
            Ok(None) => tracing::warn!("Another BirdoVPN holds the lock of the running copy"),
            Err(e) => tracing::warn!("The lock of the running copy was not taken: {e}"),
        }
    }

    /// [`alone_in`] this machine's directory. Keep what it returns for as long
    /// as no other command may start its work.
    pub fn alone() -> io::Result<Option<File>> {
        alone_in(Path::new(RECORD_DIR), Path::new(SOCKET))
    }
}

#[cfg(target_os = "macos")]
pub use live::{alone, note_running};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_running_copy_is_seen_until_it_ends() {
        let root = tempfile::tempdir().unwrap();
        let (dir, socket) = (root.path().join("birdovpn"), root.path().join("s"));
        let running = lock_in(&dir).unwrap().expect("nobody has it yet");
        assert!(alone_in(&dir, &socket).unwrap().is_none());
        drop(running);
        assert!(alone_in(&dir, &socket).unwrap().is_some());
    }

    /// No second command starts its work before the first has ended.
    #[test]
    fn the_answer_holds_the_lock() {
        let root = tempfile::tempdir().unwrap();
        let (dir, socket) = (root.path().join("birdovpn"), root.path().join("s"));
        let alone = alone_in(&dir, &socket).unwrap().unwrap();
        assert!(lock_in(&dir).unwrap().is_none());
        drop(alone);
        assert!(lock_in(&dir).unwrap().is_some());
    }

    /// A build from before the lock answers on its plugin's socket; one that
    /// died leaves the socket behind, and nobody answers there.
    #[test]
    fn an_older_copy_is_seen_by_its_socket() {
        let root = tempfile::tempdir().unwrap();
        let (dir, socket) = (root.path().join("birdovpn"), root.path().join("s"));
        let older = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(alone_in(&dir, &socket).unwrap().is_none());
        drop(older);
        assert!(socket.exists());
        assert!(alone_in(&dir, &socket).unwrap().is_some());
    }

    /// A directory others can write, or a link in the lock's place, is no
    /// answer: the caller refuses.
    #[test]
    fn a_place_that_is_not_ours_alone_gives_no_answer() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let (dir, socket) = (root.path().join("birdovpn"), root.path().join("s"));
        root_state::ensure_private_dir(&dir).unwrap();
        std::os::unix::fs::symlink(root.path().join("x"), dir.join(LOCK_FILE)).unwrap();
        assert!(alone_in(&dir, &socket).is_err());
        std::fs::remove_file(dir.join(LOCK_FILE)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(alone_in(&dir, &socket).is_err());
    }

    /// A file in the lock's place that others can write, or that is no file,
    /// is refused too, and nobody has the lock then.
    #[test]
    fn a_lock_file_that_is_not_ours_alone_gives_no_answer() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("birdovpn");
        let own = OwnLock::new();
        root_state::ensure_private_dir(&dir).unwrap();
        let file = dir.join(LOCK_FILE);
        std::fs::write(&file, "").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(own.hold(&dir, Duration::ZERO).is_err());
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert!(own.hold(&dir, Duration::ZERO).is_err());
        std::fs::remove_dir(&file).unwrap();
        assert!(own.hold(&dir, Duration::ZERO).unwrap());
    }

    /// The first copy keeps the lock and is told so again; a second one is
    /// turned away for as long as the first runs.
    #[test]
    fn one_copy_at_a_time_has_the_lock() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("birdovpn");
        let (first, second) = (OwnLock::new(), OwnLock::new());
        assert!(first.hold(&dir, Duration::ZERO).unwrap());
        assert!(!second.hold(&dir, Duration::from_millis(250)).unwrap());
        assert!(first.hold(&dir, Duration::ZERO).unwrap());
        drop(first);
        assert!(second.hold(&dir, Duration::ZERO).unwrap());
    }

    /// A copy that is just ending is waited for.
    #[test]
    fn a_start_waits_for_a_copy_that_is_ending() {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("birdovpn");
        let ending = lock_in(&dir).unwrap().expect("nobody has it yet");
        let next = OwnLock::new();
        assert!(!next.hold(&dir, Duration::ZERO).unwrap());
        let end = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(1));
            drop(ending);
        });
        assert!(next.hold(&dir, Duration::from_secs(60)).unwrap());
        end.join().unwrap();
    }

    const HOLDER: &str = "BIRDO_TEST_HOLD_THE_LOCK_IN";

    /// Not a test: the other process of the one below, which starts it.
    #[test]
    #[ignore = "started by a_killed_copy_leaves_the_lock_free"]
    fn hold_the_lock_until_killed() {
        let dir = std::env::var_os(HOLDER).expect("started by the test below");
        let _lock = lock_in(Path::new(&dir)).unwrap().expect("nobody has it");
        println!("\nholding");
        std::thread::sleep(Duration::from_secs(60));
    }

    /// However the process ends, its lock ends with it: here by SIGKILL.
    #[test]
    fn a_killed_copy_leaves_the_lock_free() {
        use std::io::BufRead;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("birdovpn");
        let (_, module) = module_path!().split_once("::").unwrap();
        let mut copy = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "--ignored", "--nocapture"])
            .arg(format!("{module}::hold_the_lock_until_killed"))
            .env(HOLDER, &dir)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let said = std::io::BufReader::new(copy.stdout.take().unwrap())
            .lines()
            .map_while(Result::ok)
            .any(|line| line == "holding");
        let own = OwnLock::new();
        let beside_it = own.hold(&dir, Duration::ZERO);
        copy.kill().unwrap();
        copy.wait().unwrap();
        assert!(said, "the other process never had the lock");
        assert!(!beside_it.unwrap());
        assert!(own.hold(&dir, Duration::ZERO).unwrap());
    }

    /// Linux: a start asks before it does anything else in setup(), and ends
    /// there beside another copy; the crash clean-up asks first as well. Only
    /// the program itself has that code, so its text is read.
    #[test]
    fn a_start_and_a_crash_ask_before_they_change_anything() {
        let main = include_str!("../main.rs").replace('\r', "");
        let (_, setup) = main.split_once(".setup(|app| {\n").expect("setup()");
        let (before, after) = setup
            .split_once("if !crate::utils::running_copy::is_the_only_copy(")
            .expect("setup() asks");
        let statements: Vec<&str> = before
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .collect();
        assert_eq!(
            statements,
            [
                "info!(\"Setting up Birdo VPN application...\");",
                "#[cfg(target_os = \"linux\")]",
            ]
        );
        let (refused, _) = after.split_once("\n            }\n").expect("its block");
        assert!(refused.contains("eprintln!("), "{refused}");
        // It sends the user to two entries of the tray's menu, by their names.
        for (id, name) in [("show", "Show Window"), ("quit", "Quit BirdoVPN")] {
            assert!(refused.contains(&format!("\\\"{name}\\\"")), "{refused}");
            let entry = format!("MenuItem::with_id(app, \"{id}\", \"{name}\", ");
            assert!(main.contains(&entry), "{entry}");
        }
        assert!(
            refused.ends_with("std::process::exit(ALREADY_RUNNING_EXIT);"),
            "{refused}"
        );

        let (_, crash) = main
            .split_once("\nfn cleanup_on_crash() {\n")
            .expect("the crash clean-up");
        let (_, off_windows) = crash
            .split_once("    #[cfg(not(target_os = \"windows\"))]\n    {\n")
            .expect("its part off Windows");
        let first: Vec<&str> = off_windows
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with("//"))
            .take(2)
            .collect();
        assert_eq!(
            first,
            [
                "#[cfg(target_os = \"linux\")]",
                "if !crate::utils::running_copy::is_the_only_copy(std::time::Duration::ZERO) {",
            ]
        );
        let (asked, _) = off_windows
            .split_once("clean_up_the_system()")
            .expect("the clean-up");
        assert!(
            asked.contains("            return;\n        }\n"),
            "{asked}"
        );
    }

    /// The socket's name is the plugin's own rule (`socket_path` in its
    /// platform_impl/macos.rs) for our identifier.
    #[test]
    fn the_socket_is_the_plugins_for_our_identifier() {
        let conf: serde_json::Value =
            serde_json::from_str(include_str!("../../tauri.conf.json")).unwrap();
        let name = conf["identifier"]
            .as_str()
            .unwrap()
            .replace(['.', '-'], "_");
        let source = include_str!("running_copy.rs");
        assert!(
            source.contains(&format!("\"/tmp/{name}_si.sock\"")),
            "{name}"
        );
    }
}
