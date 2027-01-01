//! MR-3329: whether a BirdoVPN is running on this machine (macOS).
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

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::utils::root_state;

const LOCK_FILE: &str = "running.lock";

fn open_lock(dir: &Path) -> io::Result<File> {
    root_state::ensure_private_dir(dir)?;
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join(LOCK_FILE))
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

/// The lock, if no copy runs, one from before the lock included. `Err`: that
/// cannot be told.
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
