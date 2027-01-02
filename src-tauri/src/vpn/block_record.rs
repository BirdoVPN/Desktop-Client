//! MR-3329: the record that the kill switch's block was up, and how the run
//! that put it up ended (macOS).
//!
//! WHY THIS EXISTS. pf's rules live in the kernel and survive the process. A
//! run that is killed leaves its block behind; one that panics restores
//! `/etc/pf.conf` on its way out. The next start puts the block back and asks
//! (`PfState::hold_over`), and traffic is held until the user is connected again
//! or says so. It does that only on proof that a protected connection did not
//! end normally. This file is that proof.
//!
//! WHAT. The OS and the boot id, nothing else: no server, no account, no
//! address, no time.
//!
//! WHERE. Beside the route record (`route_journal`), in the root-only
//! directory the OS clears at boot, which is also pf's own lifetime. The boot
//! id is in the record as well: one from another boot proves nothing.
//!
//! WHEN. Written just before a session's block goes up and removed just before
//! any lift, so a run that dies between the two steps is cleaned up after, not
//! held. The panic hook renames it ([`note_crash`]). A start takes it
//! ([`take`]): read, then deleted, BEFORE anything is decided on it, and a
//! record that cannot be deleted decides nothing. The block a start puts back
//! writes none; only the next protected connection does. So one end that went
//! wrong is answered by one held block at most, and starting the app twice
//! always gives the internet back.

use serde::{Deserialize, Serialize};
use std::io::{self, Read, Write};
use std::path::Path;

use crate::utils::root_state;
use crate::vpn::pf_policy::LastEnd;

/// The block of a protected connection is up, or about to be.
const UP_FILE: &str = "kill-switch-up";

/// The same record, renamed by the panic hook of the run that wrote it.
const CRASHED_FILE: &str = "kill-switch-up.crashed";

/// Where a new record is staged before it takes its name.
const STAGING_FILE: &str = "kill-switch-up.tmp";

/// Two short fields; a larger file is not ours.
const MAX_RECORD_BYTES: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    /// `std::env::consts::OS` of the writer.
    os: String,
    /// The boot the block went up in (`route_journal::current_boot`).
    boot: String,
}

/// Remove `path`; one that is not there is removed.
fn remove(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Write the record. Without a boot id there is nothing to bind it to, so
/// there is no record either. Staged and renamed: never part of one.
fn write_in(dir: &Path, boot: Option<&str>) -> io::Result<()> {
    let boot = boot.ok_or_else(|| io::Error::other("this boot has no id"))?;
    root_state::ensure_private_dir(dir)?;
    let record = Record {
        os: std::env::consts::OS.to_string(),
        boot: boot.to_string(),
    };
    let bytes = serde_json::to_vec(&record).map_err(io::Error::other)?;
    let staging = dir.join(STAGING_FILE);
    let mut file = root_state::create_new_private(&staging)?;
    file.write_all(&bytes)?;
    file.sync_all()?;
    std::fs::rename(&staging, dir.join(UP_FILE))
}

/// Remove the record, under both its names.
fn clear_in(dir: &Path) -> io::Result<()> {
    let up = remove(&dir.join(UP_FILE));
    remove(&dir.join(CRASHED_FILE)).and(up)
}

/// The panic hook's mark on the record of its own run, if there is one.
fn note_crash_in(dir: &Path) -> io::Result<()> {
    root_state::check_private_dir(dir)?;
    std::fs::rename(dir.join(UP_FILE), dir.join(CRASHED_FILE))
}

/// Whether the file at `path` is a record of the boot `now`.
fn is_this_boots(path: &Path, now: Option<&str>) -> bool {
    let Ok(file) = root_state::open_private(path) else {
        return false;
    };
    let mut bytes = Vec::new();
    if file.take(MAX_RECORD_BYTES).read_to_end(&mut bytes).is_err() {
        return false;
    }
    serde_json::from_slice::<Record>(&bytes)
        .is_ok_and(|record| record.os == std::env::consts::OS && now == Some(record.boot.as_str()))
}

/// Take the last run's record out of `dir`: how that run ended, `None` for a
/// run that lifted its block, another boot's record, or none that can be
/// trusted. Deleted before this answers, for every process that looks from
/// then on (a crash of the system itself ends the boot, and the record with
/// it). A deletion that failed answers `None`, or the same end would be
/// answered again at the next start.
fn take_in(dir: &Path, now: Option<&str>) -> Option<LastEnd> {
    match root_state::check_private_dir(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(e) => {
            tracing::warn!("The kill switch's record was not read: {e}");
            return None;
        }
    }
    let ended = if is_this_boots(&dir.join(CRASHED_FILE), now) {
        Some(LastEnd::Crashed)
    } else if is_this_boots(&dir.join(UP_FILE), now) {
        Some(LastEnd::Killed)
    } else {
        None
    };
    if let Err(e) = clear_in(dir) {
        tracing::warn!("The kill switch's record could not be deleted ({e}); it is not acted on");
        return None;
    }
    ended
}

#[cfg(target_os = "macos")]
mod live {
    use super::*;
    use crate::vpn::route_journal::{current_boot, RECORD_DIR};

    /// The kill switch's block goes up (`true`), or is about to be lifted.
    /// Best-effort: a record that cannot be written costs the next start its
    /// answer, never this session its block.
    pub(crate) fn set(up: bool) {
        let dir = Path::new(RECORD_DIR);
        let done = if up {
            write_in(dir, current_boot().as_deref())
        } else {
            clear_in(dir)
        };
        if let Err(e) = done {
            tracing::warn!(
                "The kill switch's record was not {}: {e}",
                if up { "written" } else { "removed" }
            );
        }
    }

    /// [`take_in`] this machine's directory.
    pub(crate) fn take() -> Option<LastEnd> {
        take_in(Path::new(RECORD_DIR), current_boot().as_deref())
    }

    /// The panic hook: one rename, which waits for nothing.
    pub fn note_crash() {
        let _ = note_crash_in(Path::new(RECORD_DIR));
    }
}

#[cfg(target_os = "macos")]
pub use live::note_crash;
#[cfg(target_os = "macos")]
pub(crate) use live::{set, take};

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: Option<&str> = Some("6B1E8F0A-1111-2222-3333-444455556666");
    const NEXT_BOOT: Option<&str> = Some("0F0F0F0F-1111-2222-3333-444455556666");

    /// The record directory of a machine, not made yet.
    fn machine() -> (tempfile::TempDir, std::path::PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("birdovpn");
        (root, dir)
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_run_that_was_killed_is_told_from_one_that_crashed() {
        let (_root, dir) = machine();
        write_in(&dir, BOOT).unwrap();
        assert_eq!(take_in(&dir, BOOT), Some(LastEnd::Killed));

        write_in(&dir, BOOT).unwrap();
        note_crash_in(&dir).unwrap();
        assert_eq!(take_in(&dir, BOOT), Some(LastEnd::Crashed));
    }

    /// One end is answered once: whatever a start does next, dying included,
    /// the start after it finds nothing.
    #[test]
    fn a_record_is_gone_once_it_was_taken() {
        let (_root, dir) = machine();
        for crash in [false, true] {
            write_in(&dir, BOOT).unwrap();
            if crash {
                note_crash_in(&dir).unwrap();
            }
            assert!(take_in(&dir, BOOT).is_some());
            assert_eq!(names(&dir), Vec::<String>::new());
            assert_eq!(take_in(&dir, BOOT), None);
        }
    }

    /// The deletion failed: nothing may be decided on a record that the next
    /// start would find again.
    #[test]
    fn a_record_that_cannot_be_deleted_decides_nothing() {
        let (_root, dir) = machine();
        write_in(&dir, BOOT).unwrap();
        // A folder in the other name's place cannot be unlinked, by root either.
        std::fs::create_dir(dir.join(CRASHED_FILE)).unwrap();
        assert_eq!(take_in(&dir, BOOT), None);
    }

    #[test]
    fn a_lifted_block_leaves_no_record() {
        let (_root, dir) = machine();
        write_in(&dir, BOOT).unwrap();
        clear_in(&dir).unwrap();
        assert_eq!(take_in(&dir, BOOT), None);
        // Nothing there, and no directory: a lift that has nothing to remove.
        clear_in(&dir).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        clear_in(&dir).unwrap();
        assert_eq!(take_in(&dir, BOOT), None);
    }

    #[test]
    fn a_record_of_another_boot_or_of_none_proves_nothing() {
        let (_root, dir) = machine();
        for now in [NEXT_BOOT, None] {
            write_in(&dir, BOOT).unwrap();
            assert_eq!(take_in(&dir, now), None, "{now:?}");
            // Deleted all the same.
            assert_eq!(names(&dir), Vec::<String>::new());
        }
        assert!(write_in(&dir, None).is_err());
        assert_eq!(names(&dir), Vec::<String>::new());
    }

    #[test]
    fn a_file_that_is_not_our_record_proves_nothing() {
        let (_root, dir) = machine();
        for text in ["", "{}", "yes", r#"{"os":"plan9","boot":"x"}"#] {
            root_state::ensure_private_dir(&dir).unwrap();
            let mut file = root_state::create_new_private(&dir.join(UP_FILE)).unwrap();
            file.write_all(text.as_bytes()).unwrap();
            assert_eq!(take_in(&dir, Some("x")), None, "{text}");
        }
    }

    /// Another user's process must not be able to block this machine: a
    /// directory or a file others can write is not read.
    #[test]
    fn a_record_that_others_could_have_written_proves_nothing() {
        use std::os::unix::fs::PermissionsExt;
        let open = |path: &Path, mode| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap()
        };
        let (_root, dir) = machine();
        write_in(&dir, BOOT).unwrap();
        open(&dir, 0o777);
        assert_eq!(take_in(&dir, BOOT), None);
        open(&dir, 0o700);
        open(&dir.join(UP_FILE), 0o666);
        assert_eq!(take_in(&dir, BOOT), None);
    }

    /// The panic hook runs in every run, also one that never had the block up.
    #[test]
    fn a_crash_without_a_block_leaves_no_record() {
        let (_root, dir) = machine();
        assert!(note_crash_in(&dir).is_err());
        root_state::ensure_private_dir(&dir).unwrap();
        assert!(note_crash_in(&dir).is_err());
        assert_eq!(take_in(&dir, BOOT), None);
    }

    /// It says that a block was up, and in which boot.
    #[test]
    fn the_record_holds_nothing_about_the_connection() {
        let (_root, dir) = machine();
        write_in(&dir, BOOT).unwrap();
        let text = std::fs::read_to_string(dir.join(UP_FILE)).unwrap();
        let record: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut keys: Vec<_> = record.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["boot", "os"]);
    }
}
